"""Central host registry and bounded, recoverable concurrent scan execution."""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor, as_completed
from hashlib import sha256
from dataclasses import dataclass, asdict, replace as dc_replace, field
from .config import Settings
from pathlib import Path
import logging
import json
import os
import signal
import subprocess
import sys
import threading
import tempfile
import time
import re
from sqlalchemy import text, bindparam
from sqlalchemy.dialects.postgresql import JSONB
from .ssh_inventory import SSHTarget, collect, run
from . import ssh_password
from .installed_integrity import audit_inventory
from .repository_inventory import RepositoryReport
from .linux_storage import save_inventory
from .linux_assessment import assess_snapshot
from .assessment_history import persist_assessment
from .notification_events import record_events
from .release_policy import supported_release
from .scan_diagnostics import partial_reasons, saved_reasons, display_status

LOG=logging.getLogger(__name__)
# Dedicated session lock, distinct from feed synchronization locks.
LOCK=0x504154434853434E
DEFAULT_POLICY=Path("/etc/patchbeacon/repository-trust.toml")

class SchedulerBusy(RuntimeError):
    pass

@contextmanager
def scheduler_lock(engine, lock_id=LOCK):
    """No transaction is held across SSH/network operations."""
    with engine.connect() as conn:
        acquired=conn.execute(text("SELECT pg_try_advisory_lock(:id)"),{"id":lock_id}).scalar_one()
        conn.commit()
        if not acquired:
            raise SchedulerBusy("Another managed scan or configuration operation is active")
        try:
            yield conn
        finally:
            try:
                if conn.in_transaction():
                    conn.rollback()
                released=conn.execute(text("SELECT pg_advisory_unlock(:id)"),{"id":lock_id}).scalar_one()
                conn.commit()
                if not released:
                    conn.invalidate()
            except Exception:
                # A session lock must never be returned to the connection pool.
                conn.invalidate()

@dataclass(frozen=True)
class HostConfig:
    host_key: str
    hostname: str
    username: str
    identity_file: str | None
    known_hosts: str | None
    port: int = 22
    interval_minutes: int = 30
    cache_only: bool = False
    live_policy: str | None = None
    verify_installed: int | None = None
    upstream_release: str | None = None
    scan_timeout_seconds: int | None = None
    auth_method: str = 'key'
    password_ciphertext: str | None = field(default=None,repr=False)
    host_fingerprint: str | None = None

    def password_scope(self):
        return ssh_password.context(self.host_key,self.hostname,self.username,self.port,self.host_fingerprint)

    def validate(self):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",self.host_key):
            raise ValueError("Invalid host identifier")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}",self.hostname):
            raise ValueError("Invalid hostname")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}",self.username) or self.username=="root":
            raise ValueError("A non-root SSH account is required")
        if type(self.port) is not int or not 1<=self.port<=65535:
            raise ValueError("Invalid port")
        if type(self.interval_minutes) is not int or not 5<=self.interval_minutes<=10080:
            raise ValueError("Invalid scan interval")
        if type(self.cache_only) is not bool or (self.cache_only and self.live_policy):
            raise ValueError("Incompatible live repository settings")
        if self.verify_installed is not None and (type(self.verify_installed) is not int or not 1<=self.verify_installed<=1000):
            raise ValueError("Invalid integrity limit")
        if self.upstream_release is not None and not supported_release("debian",self.upstream_release):
            raise ValueError("Invalid Kali reference release")
        if self.scan_timeout_seconds is not None and (type(self.scan_timeout_seconds) is not int or not 30<=self.scan_timeout_seconds<=3600):
            raise ValueError('Host timeout must be 30..3600 seconds')
        for value in (self.identity_file,self.known_hosts,self.live_policy):
            if value is None:
                continue
            # OpenSSH expands special tokens in paths; accept literal safe paths only.
            if not re.fullmatch(r"/[A-Za-z0-9_./-]+",value) or not Path(value).is_file():
                raise ValueError("Absolute existing local file required")
        if self.auth_method=='key':
            if not self.identity_file or not self.known_hosts or self.password_ciphertext is not None or self.host_fingerprint is not None:
                raise ValueError('Key authentication requires key and known_hosts files only')
            if Path(self.identity_file).stat().st_mode & 0o077:
                raise ValueError('SSH private key must not be group/world accessible')
        elif self.auth_method=='password':
            if self.identity_file is not None or self.known_hosts is not None or not self.password_ciphertext:
                raise ValueError('Password and verified host fingerprint required')
            ssh_password.validate_fingerprint(self.host_fingerprint)
        else:
            raise ValueError('Unsupported SSH authentication method')

    def target(self):
        if self.auth_method=='password':
            return SSHTarget(self.hostname,self.username,None,None,self.port,
                password=ssh_password.unseal(self.password_ciphertext,self.password_scope()),host_fingerprint=self.host_fingerprint)
        return SSHTarget(self.hostname,self.username,Path(self.known_hosts),Path(self.identity_file),self.port)

def host_lock_id(host_key):
    return int.from_bytes(sha256(('patchbeacon:host:'+host_key).encode()).digest()[:8], 'big', signed=True)

def audit_host_change(conn,actor,action,target):
    if actor is not None:
        from .api_auth import require_admin, audit
        require_admin(conn,actor)
        audit(conn,actor,action,target)

def register_host(engine,config,*,replace=False,actor=None):
    with scheduler_lock(engine,host_lock_id(config.host_key)) as conn, conn.begin():
        audit_host_change(conn,actor,"host.update" if replace else "host.create",config.host_key)
        current=conn.execute(text("SELECT * FROM managed_hosts WHERE host_key=:host_key"),
                             {"host_key":config.host_key}).mappings().one_or_none()
        if current and not replace:
            raise ValueError("Host already registered")
        if replace and not current:
            raise ValueError("Host not registered")
        if config.auth_method=="password" and config.password_ciphertext is None and current:
            fields=("auth_method","hostname","username","port","host_fingerprint")
            if all(getattr(config,k)==current[k] for k in fields):
                config=dc_replace(config,password_ciphertext=current["password_ciphertext"])
        config.validate()
        if current:
            # Preserve identity/history and enabled state. Explicit replacement
            # means the administrator asserts this is the same logical host.
            conn.execute(text("""
                UPDATE managed_hosts SET hostname=:hostname,username=:username,port=:port,
                    identity_file=:identity_file,known_hosts=:known_hosts,interval_minutes=:interval_minutes,
                    auth_method=:auth_method,password_ciphertext=:password_ciphertext,host_fingerprint=:host_fingerprint,
                    cache_only=:cache_only,live_policy=:live_policy,verify_installed=:verify_installed,
                    upstream_release=:upstream_release,scan_timeout_seconds=:scan_timeout_seconds,updated_at=now(),next_scan_at=now()
                WHERE host_key=:host_key
            """),asdict(config))
        else:
            conn.execute(text("""
                INSERT INTO managed_hosts(host_key,hostname,username,port,identity_file,known_hosts,
                    interval_minutes,cache_only,live_policy,verify_installed,upstream_release,scan_timeout_seconds,
                    auth_method,password_ciphertext,host_fingerprint)
                VALUES (:host_key,:hostname,:username,:port,:identity_file,:known_hosts,
                    :interval_minutes,:cache_only,:live_policy,:verify_installed,:upstream_release,:scan_timeout_seconds,
                    :auth_method,:password_ciphertext,:host_fingerprint)
            """),asdict(config))

def set_enabled(engine,host_key,enabled,*,actor=None):
    with scheduler_lock(engine,host_lock_id(host_key)) as conn, conn.begin():
        audit_host_change(conn,actor,"host.enable" if enabled else "host.disable",host_key)
        if conn.execute(text("""
            UPDATE managed_hosts SET enabled=:enabled,updated_at=now(),
                scan_requested=CASE WHEN :enabled THEN scan_requested ELSE false END,
                next_scan_at=CASE WHEN :enabled THEN now() ELSE next_scan_at END
            WHERE host_key=:host
        """),dict(host=host_key,enabled=enabled)).rowcount!=1:
            raise ValueError("Unknown host")

def list_hosts(engine,*,limit=None,offset=0):
    with engine.connect() as conn:
        rows=[dict(row) for row in conn.execute(text("""
            SELECT h.host_key,h.hostname,h.username,h.port,h.enabled,h.interval_minutes,
                h.auth_method,h.next_scan_at,h.cache_only,h.verify_installed,h.upstream_release,h.scan_timeout_seconds,h.scan_requested,
                r.id AS last_run_id,r.status AS last_status,r.stage AS last_stage,r.started_at AS last_started_at,
                r.error_code AS last_error_code,r.finished_at AS last_finished_at,
                r.snapshot_id AS last_snapshot_id,a.id AS last_assessment_id,
                i.id AS latest_inventory_id,
                a.status_counts AS last_assessment_counts,a.assessed_at AS last_assessed_at,
                CASE WHEN r.status='PARTIAL' THEN sr.summary END AS diagnostic_summary,
                sr.status_counts AS diagnostic_counts
            FROM managed_hosts h
            LEFT JOIN LATERAL (SELECT id,status,stage,started_at,error_code,finished_at,snapshot_id FROM host_scan_runs
                WHERE host_key=h.host_key ORDER BY id DESC LIMIT 1) r ON true
            LEFT JOIN host_assessments sr ON sr.scan_run_id=r.id
            LEFT JOIN LATERAL (SELECT id,status_counts,assessed_at FROM host_assessments
                WHERE host_key=h.host_key ORDER BY id DESC LIMIT 1) a ON true
            LEFT JOIN LATERAL (SELECT id FROM linux_inventory_snapshots
                WHERE host_key=h.host_key ORDER BY collected_at DESC,id DESC LIMIT 1) i ON true
            ORDER BY h.host_key LIMIT :limit OFFSET :offset
        """),dict(limit=limit,offset=offset)).mappings()]
    for row in rows:
        row["partial_reasons"]=saved_reasons(row["last_status"],row.pop("diagnostic_summary"),row.pop("diagnostic_counts"))
        row["last_display_status"]=display_status(row["last_status"],row["partial_reasons"])
    return rows

def recover_abandoned(conn,host_key):
    # Only called under the scheduler lock. A prior process may have died
    # after persisting an inventory but before completing the assessment.
    with conn.begin():
        conn.execute(text("""
            WITH abandoned AS (
                UPDATE host_scan_runs SET status='ABANDONED',finished_at=now(),error_code='worker_interrupted'
                WHERE status='RUNNING' AND host_key=:host RETURNING host_key
            )
            UPDATE managed_hosts SET next_scan_at=now()
            WHERE host_key IN (SELECT host_key FROM abandoned)
        """),{'host':host_key})

def claim(conn,host,trigger):
    config=HostConfig(**{k:host[k] for k in HostConfig.__dataclass_fields__})
    settings={k:v for k,v in asdict(config).items() if k not in ("identity_file","known_hosts","live_policy","password_ciphertext","host_fingerprint")}
    with conn.begin():
        conn.execute(text('UPDATE managed_hosts SET scan_requested=false WHERE host_key=:host'),{'host':config.host_key})
        rid=conn.execute(text("""
            INSERT INTO host_scan_runs(host_key,trigger,status,stage,settings)
            VALUES (:host,:trigger,'RUNNING','inventory',:settings) RETURNING id
        """).bindparams(bindparam("settings",type_=JSONB)),
            dict(host=config.host_key,trigger=trigger,settings=settings)).scalar_one()
    return rid,config

def finish(conn,run_id,host,status,stage,error=None):
    if conn.execute(text("""
        UPDATE host_scan_runs SET status=:status,stage=:stage,error_code=:error,finished_at=now()
        WHERE id=:id AND status='RUNNING'
    """),dict(id=run_id,status=status,stage=stage,error=error)).rowcount!=1:
        raise RuntimeError("Scan ownership lost")
    interval=min(5,host.interval_minutes) if status=="FAILED" else host.interval_minutes
    conn.execute(text("""
        UPDATE managed_hosts SET next_scan_at=now()+make_interval(mins=>:interval) WHERE host_key=:host
    """),dict(interval=interval,host=host.host_key))

def bounded_live(inventory,host,settings,policy,budget):
    """Keep the original cache evidence on optional live-stage failure."""
    report=inventory.repository_report
    reason="live_repository_worker_failed"
    try:
        if budget<=0:
            raise subprocess.TimeoutExpired("live repository worker",budget)
        with tempfile.TemporaryDirectory(prefix="patchbeacon-live-") as tmp:
            path=Path(tmp)/"report.json"
            payload=json.dumps(dict(parent_pid=os.getpid(),parent_thread=threading.get_native_id(),
                distribution=asdict(inventory.distro),packages=[asdict(p) for p in inventory.packages],
                report=asdict(report),policy=str(policy) if policy else None,architecture=inventory.architecture,
                host_key=host.host_key,timeout=min(settings.timeout_seconds,budget),rate=settings.requests_per_second)).encode()
            code=run_with_deadline([sys.executable,"-m","patchbeacon.live_scan_worker",str(path)],payload,budget)
            if code==0 and path.is_file() and path.stat().st_size<=128*1024*1024:
                with path.open(encoding="utf-8") as stream:
                    result=RepositoryReport(**json.load(stream))
                if result.mode!="cache_and_live":
                    raise ValueError("Incomplete live worker result")
                return dc_replace(inventory,repository_report=result)
    except subprocess.TimeoutExpired:
        reason="live_repository_timeout"
    except (OSError,ValueError,TypeError):
        pass
    report.mode="cache_and_live"
    report.issues=sorted(set(report.issues+[reason]))
    for repo in report.repositories:
        if repo.get("enabled") is True and repo.get("kind")!="deb-src":
            repo["live_index_status"]="LIVE_CHECK_TIMEOUT" if reason=="live_repository_timeout" else "LIVE_CHECK_ERROR"
    return inventory

def collect_managed(host,settings,*,progress=None):
    started=time.monotonic()
    progress=progress or (lambda stage:None)
    host.validate()
    target=host.target()
    # User aliases can still resolve to UID 0; refuse those too.
    uid=run(target,("id","-u")).strip()
    if not uid.isdecimal() or int(uid)==0:
        raise ValueError("Refusing privileged SSH account")
    inventory=collect(target)
    report=inventory.repository_report
    if host.verify_installed is not None:
        progress("installed_integrity")
        report.installed_integrity=audit_inventory(lambda command:run(target,command),
            inventory.distro,inventory.packages,host.verify_installed)
    if not host.cache_only:
        policy=Path(host.live_policy) if host.live_policy else DEFAULT_POLICY if DEFAULT_POLICY.is_file() else None
        progress("live_repositories")
        deadline=host.scan_timeout_seconds or getattr(settings,"scan_timeout_seconds",600)
        remaining=deadline-(time.monotonic()-started)
        budget=min(120,max(0,remaining/2-5))
        inventory=bounded_live(inventory,host,settings,policy,budget)
    return inventory

def scan_status(report):
    """Completed processing does not mean complete vulnerability coverage."""
    return "PARTIAL" if partial_reasons(report) else "COMPLETED"

def execute_scan(engine,conn,host,trigger,settings,*,collector=collect_managed):
    from .storage_policy import guard_storage, StorageLimitReached
    rid,config=claim(conn,host,trigger)
    # Claim the queued request before preflight. Otherwise a blocked job is
    # never represented in history and the UI indefinitely says "queued".
    try:
        with conn.begin():
            guard_storage(settings,conn)
    except (StorageLimitReached,OSError) as exc:
        code=type(exc).__name__
        LOG.warning("Managed scan %s blocked during storage preflight (%s)",rid,code)
        with conn.begin():
            finish(conn,rid,config,"FAILED","storage_preflight",code)
        return dict(run_id=rid,host_key=config.host_key,status="FAILED",
                    stage="storage_preflight",error_code=code,snapshot_id=None,assessment_id=None)
    if collector is collect_managed:
        return supervised_scan(conn,rid,config,settings)
    return execute_claimed(engine,conn,rid,config,settings,collector=collector)

def execute_claimed(engine,conn,rid,config,settings,*,collector=collect_managed):
    from .storage_policy import guard_storage
    stage="inventory"
    snapshot_id=None
    def progress(value):
        nonlocal stage
        stage=value
        with conn.begin():
            if conn.execute(text("UPDATE host_scan_runs SET stage=:stage WHERE id=:id AND status='RUNNING'"),
                            dict(stage=value,id=rid)).rowcount!=1:
                raise RuntimeError("Scan ownership lost")
    try:
        with engine.connect() as check:
            guard_storage(settings,check)
        inventory=collector(config,settings,progress=progress) if collector is collect_managed else collector(config,settings)
        progress("persist_inventory")
        with engine.connect() as check:
            guard_storage(settings,check)
        snapshot_id=save_inventory(engine,config.host_key,inventory,scan_run_id=rid)
        stage="assessment"
        report=assess_snapshot(engine,snapshot_id,upstream_release=config.upstream_release)
        progress("persist_assessment")
        reasons=partial_reasons(report)
        status="PARTIAL" if reasons else "COMPLETED"
        report["partial_reasons"]=reasons
        report["scan_display_status"]=display_status(status,reasons)
        report["known_limitation_rule_observations"]=sum(r["count"] for r in reasons if r["code"]=="known_limitations")
        with conn.begin():
            guard_storage(settings,conn)
            aid=persist_assessment(conn,report,scan_run_id=rid,settings=settings)
            events=record_events(conn,aid,config.host_key,report)
            finish(conn,rid,config,status,"done")
        return dict(run_id=rid,host_key=config.host_key,status=status,snapshot_id=snapshot_id,assessment_id=aid,notification_events=events,partial_reasons=reasons,display_status=report["scan_display_status"])
    except Exception as exc:
        # Never expose credentials, command lines or remote output in history.
        code=type(exc).__name__
        LOG.warning("Managed scan %s failed at %s (%s)",rid,stage,code)
        with conn.begin():
            finish(conn,rid,config,"FAILED",stage,code)
        return dict(run_id=rid,host_key=config.host_key,status="FAILED",stage=stage,error_code=code,
                    snapshot_id=snapshot_id)

def scan_one(engine,settings,host_key,trigger,collector):
    try:
        with scheduler_lock(engine,host_lock_id(host_key)) as conn:
            recover_abandoned(conn,host_key)
            with conn.begin():
                row=conn.execute(text("""
                    SELECT * FROM managed_hosts WHERE host_key=:host
                      AND (:manual OR (enabled AND (scan_requested OR next_scan_at<=now())))
                """),dict(host=host_key,manual=trigger=="manual")).mappings().one_or_none()
            if row is None:
                if trigger=="manual":
                    raise ValueError("Unknown host")
                return None
            return execute_scan(engine,conn,row,'manual' if row['scan_requested'] else trigger,settings,collector=collector)
    except SchedulerBusy:
        LOG.info("Managed host %s skipped: host lock busy",host_key)
        if trigger=="manual":
            raise
        return None

def scan_hosts(engine,settings,*,host_key=None,limit=None,workers=None,collector=collect_managed):
    limit=limit if limit is not None else getattr(settings,"scan_batch_size",100)
    workers=workers if workers is not None else getattr(settings,"scan_workers",4)
    if type(limit) is not int or not 1<=limit<=10000:
        raise ValueError("Scan limit must be 1..10000")
    if type(workers) is not int or not 1<=workers<=8:
        raise ValueError("Worker count must be 1..8")
    if host_key is not None:
        return [scan_one(engine,settings,host_key,"manual",collector)]
    # Only one scheduled batch per database; independent host locks also
    # protect against concurrent manual scans and administrative changes.
    with scheduler_lock(engine) as conn:
        with conn.begin():
            keys=conn.execute(text("""
                SELECT h.host_key FROM managed_hosts h
                WHERE (h.enabled AND (h.scan_requested OR h.next_scan_at<=now())) OR EXISTS (
                    SELECT 1 FROM host_scan_runs r WHERE r.host_key=h.host_key AND r.status='RUNNING')
                ORDER BY h.scan_requested DESC,h.next_scan_at,h.host_key LIMIT :limit
            """),{"limit":limit}).scalars().all()
        # Each worker owns a separate database session. Reserve capacity
        # for the short-lived inventory/assessment transactions as well.
        results=[]
        if not keys:
            LOG.info("No enabled managed hosts due for a scan")
            return results
        parallel=min(workers,len(keys))
        worker_settings=dc_replace(settings,requests_per_second=settings.requests_per_second/parallel) if isinstance(settings,Settings) else settings
        with ThreadPoolExecutor(max_workers=parallel,thread_name_prefix="pb-scan") as pool:
            futures={pool.submit(scan_one,engine,worker_settings,key,"scheduled",collector):key for key in keys}
            for future in as_completed(futures):
                try:
                    result=future.result()
                    if result is not None:
                        results.append(result)
                except Exception as exc:
                    LOG.warning("Worker failed (%s)",type(exc).__name__)
                    results.append(dict(host_key=futures[future],status="FAILED",stage="worker",
                                        error_code=type(exc).__name__))
        return sorted(results,key=lambda r:r["host_key"])


def run_with_deadline(argv,payload,timeout):
    """Kill the entire local process group, not just a Future or SSH parent."""
    with subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,start_new_session=True) as proc:
        try:
            proc.communicate(payload,timeout=timeout)
            return proc.returncode
        except BaseException:
            try:
                os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise

def supervised_scan(conn,rid,host,settings):
    # The supervising session retains the per-host advisory lock until the
    # child has stopped and the final database state has been reconciled.
    timeout=host.scan_timeout_seconds or settings.scan_timeout_seconds
    payload=json.dumps(dict(run_id=rid,host=asdict(host),settings=asdict(settings),
                            parent_pid=os.getpid(),parent_thread=threading.get_native_id())).encode()
    error="worker_exit"
    try:
        run_with_deadline([sys.executable,"-m","patchbeacon.scan_worker"],payload,timeout)
    except subprocess.TimeoutExpired:
        error="host_timeout"
    except OSError:
        error="worker_launch_error"
    with conn.begin():
        # A killed client may leave a PostgreSQL statement executing until the
        # server notices disconnect. Terminate only sessions tagged with this
        # exact run ID, owned by this database role in this database.
        conn.execute(text("SET LOCAL statement_timeout = '10s'"))
        conn.execute(text("SET LOCAL lock_timeout = '5s'"))
        conn.execute(text("""
            SELECT pg_terminate_backend(pid,1000) FROM pg_stat_activity
            WHERE datname=current_database() AND usename=current_user
              AND application_name=:application AND pid<>pg_backend_pid()
              AND backend_type='client backend'
        """),dict(application=f"patchbeacon-scan-{rid}")).all()
        row=conn.execute(text("""
            SELECT r.status,r.stage,r.error_code,r.snapshot_id,a.id AS assessment_id
            FROM host_scan_runs r LEFT JOIN host_assessments a ON a.scan_run_id=r.id
            WHERE r.id=:id FOR UPDATE OF r
        """),dict(id=rid)).mappings().one()
        result=dict(row,host_key=host.host_key,run_id=rid)
        if row["status"]=="RUNNING":
            finish(conn,rid,host,"FAILED",row["stage"],error)
            result.update(status="FAILED",error_code=error)
    return result
