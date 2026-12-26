"""Linux inventory and feed persistence, independent of CSAF synchronization."""
from dataclasses import asdict
from datetime import datetime, timezone
import gzip
import hashlib
import logging
import json
import tarfile
import zipfile
import lzma
import httpx
from sqlalchemy import text, bindparam
from sqlalchemy.dialects.postgresql import JSONB
from .database import make_engine
from .linux_sources import SOURCES
from .transport import PublicClient
from .validation import strict_json
from .package_matching import Rule
from .release_policy import supported_release, require_supported
from .repository_intelligence import save_report
from .feed_scope import LOCK_ID, host_releases, required_scopes, source_scopes, rule_needed, prune_rules
from .storage_policy import guard_storage, StorageLimitReached

LOG = logging.getLogger(__name__)
MAX_FEED_BYTES = 256 * 1024 * 1024
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024

# Only fixed internal messages are permitted in logs, not URLs, SQL parameters
# or arbitrary input-derived exception text.
SAFE_ERRORS = {
    'Response exceeds configured safety limit','OSV archive exceeds expansion limits',
    'OSV archive contains too many entries','OSV entry exceeds size limit',
    'Invalid OSV archive member','Invalid OSV record','Invalid VEX record','Vendor feed contains no usable rules',
    'Duplicate JSON key','Non-standard JSON number','Non-public destination rejected',
    'No public destination found','Unexpected 304','Invalid public HTTPS URL','Too many redirects',
}

def feed_error(exc):
    from .osv_sources import ArchiveLimitExceeded
    if isinstance(exc,ArchiveLimitExceeded):
        return str(exc)
    if isinstance(exc,httpx.HTTPStatusError):
        return f'HTTP {exc.response.status_code}'
    if isinstance(exc,json.JSONDecodeError):
        return f'Invalid JSON at line {exc.lineno}, column {exc.colno}'
    if isinstance(exc,(tarfile.TarError,zipfile.BadZipFile,lzma.LZMAError)):
        return 'Invalid or corrupt compressed archive'
    if isinstance(exc,ValueError) and str(exc) in SAFE_ERRORS:
        return str(exc)
    return type(exc).__name__


def save_inventory(engine, host_key, inventory, *, scan_run_id=None):
    require_supported(inventory.distro)
    with engine.begin() as conn:
        distro = inventory.distro
        rid = conn.execute(text("""
            INSERT INTO linux_inventory_snapshots
            (host_key, distribution, release, family, architecture, running_kernel, details)
            VALUES (:host, :distribution, :release, :family, :arch, :kernel, :details)
            RETURNING id
        """).bindparams(bindparam("details", type_=JSONB)),
            dict(host=host_key, distribution=distro.id, release=distro.release,
                 family=distro.family, arch=inventory.architecture, kernel=inventory.running_kernel,
                 details=asdict(distro))).scalar_one()
        query = text("""
            INSERT INTO linux_inventory_packages (snapshot_id, ordinal, name, version,
                architecture, source_name, source_version, vendor)
            VALUES (:snapshot_id, :ordinal, :name, :version, :architecture,
                :source_name, :source_version, :vendor)
        """)
        for offset in range(0, len(inventory.packages), 1000):
            conn.execute(query, [dict(asdict(p), snapshot_id=rid, ordinal=i)
                          for i, p in enumerate(inventory.packages[offset:offset+1000], offset)])
        if inventory.repository_report is not None:
            save_report(conn, rid, inventory.repository_report, distro.id)
        if scan_run_id is not None:
            if conn.execute(text("""
                UPDATE host_scan_runs SET snapshot_id=:snapshot,stage='assessment'
                WHERE id=:run AND host_key=:host AND status='RUNNING' AND snapshot_id IS NULL
            """),dict(snapshot=rid,run=scan_run_id,host=host_key)).rowcount!=1:
                raise RuntimeError("Scan ownership lost")
    return rid

def refresh_source(engine, client, name, url, parser, *, archive=False, scopes=None, managed=False, settings=None):
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": LOCK_ID})
        guard_storage(settings,conn)
        if managed:
            scopes=source_scopes(name,required_scopes(host_releases(conn)))
        if scopes is not None and not scopes:
            LOG.info("Linux feed %s skipped: no matching host release",name)
            return 0
        scope_filter=None if scopes is None else [list(s) for s in sorted(scopes)]
        state = conn.execute(text("""
            SELECT s.snapshot_id, s.etag, s.last_modified, f.sha256, f.url,s.scope_filter
            FROM linux_feed_state s JOIN linux_feed_snapshots f ON f.id=s.snapshot_id
            WHERE s.source=:source
        """), {"source": name}).mappings().one_or_none()
        headers = {}
        same_scope=state is not None and state["scope_filter"]==scope_filter
        if state and state["url"]==url and same_scope:
            if state["etag"]:
                headers["If-None-Match"] = state["etag"]
            if state["last_modified"]:
                headers["If-Modified-Since"] = state["last_modified"]
        limit=MAX_ARCHIVE_BYTES if archive else MAX_FEED_BYTES
        LOG.info('Linux feed %s: downloading (limit %d MiB; host releases %s)',name,limit//1024**2,
                 scope_filter if scope_filter is not None else "unrestricted")
        response = client.get(url, headers=headers, max_bytes=limit)
        now = datetime.now(timezone.utc)
        if response.status_code == 304:
            if not state or not headers:
                raise ValueError("Unexpected 304")
            conn.execute(text("UPDATE linux_feed_state SET checked_at=:now WHERE source=:source"),
                         {"now": now, "source": name})
            return 0
        LOG.info('Linux feed %s: received %d bytes; validating and importing',name,len(response.content))
        digest = hashlib.sha256(response.content).hexdigest()
        if state and digest == state["sha256"] and same_scope:
            sid = state["snapshot_id"]
            count = 0
        else:
            data = response.content if archive else strict_json(response.content)
            # OSV can skip unrelated affected-package entries before expanding rules.
            parsed=parser(data,scopes=scopes) if managed and (name.startswith('osv-') or name=='vex-ubuntu') else parser(data)
            rows = (item for item in parsed if supported_release(item.rule.distribution,
                item.rule.release, variant=item.rule.variant or "")
                and (scopes is None or rule_needed(item.rule,scopes)))
            first = next(rows, None)
            if first is None:
                raise ValueError("Vendor feed contains no usable rules")
            guard_storage(settings,conn)
            retain=getattr(settings,"retain_linux_feed_payloads",False)
            sid = conn.execute(text("""
                INSERT INTO linux_feed_snapshots (source, url, sha256, compressed_payload)
                VALUES (:source, :url, :digest, :payload)
                ON CONFLICT (source, sha256) DO NOTHING
                RETURNING id
            """), dict(source=name, url=url, digest=digest,
                       payload=gzip.compress(response.content, compresslevel=1 if archive else 3) if retain else None)).scalar_one_or_none()
            if sid is None:
                sid=conn.execute(text("SELECT id FROM linux_feed_snapshots WHERE source=:source AND sha256=:digest"),
                                 dict(source=name,digest=digest)).scalar_one()
            conn.execute(text("DELETE FROM linux_package_rules WHERE source=:source"), {"source": name})
            query = text("""
                INSERT INTO linux_package_rules (source, snapshot_id, distribution, release,
                    package, cve, package_kind, rule, details)
                VALUES (:source, :snapshot_id, :distribution, :release, :package,
                    :cve, :package_kind, :rule, :details)
            """).bindparams(bindparam("rule", type_=JSONB), bindparam("details", type_=JSONB))
            from itertools import chain
            batch, count = [], 0
            for item in chain((first,), rows):
                rule = item.rule
                batch.append(dict(source=name, snapshot_id=sid, distribution=rule.distribution,
                                  release=rule.release, package=rule.package, cve=rule.cve,
                                  package_kind=rule.package_kind, rule=asdict(rule), details=item.raw))
                if len(batch) == 1000:
                    guard_storage(settings,conn)
                    conn.execute(query, batch)
                    count += len(batch)
                    batch.clear()
            if batch:
                guard_storage(settings,conn)
                conn.execute(query, batch)
                count += len(batch)
        guard_storage(settings,conn)
        conn.execute(text("""
            INSERT INTO linux_feed_state (source, snapshot_id, etag, last_modified, checked_at,scope_filter)
            VALUES (:source, :snapshot_id, :etag, :modified, :now,:scope_filter)
            ON CONFLICT (source) DO UPDATE SET snapshot_id=EXCLUDED.snapshot_id,
                etag=EXCLUDED.etag, last_modified=EXCLUDED.last_modified, checked_at=EXCLUDED.checked_at,
                scope_filter=EXCLUDED.scope_filter
        """).bindparams(bindparam("scope_filter",type_=JSONB(none_as_null=True))), dict(source=name, snapshot_id=sid, etag=response.headers.get("etag"),
                   modified=response.headers.get("last-modified"), now=now,scope_filter=scope_filter))
        return count

def synchronize_linux(settings, sources=None, *, archive=False):
    engine = make_engine(settings.database_url)
    errors = 0
    try:
        with engine.connect() as conn:
            guard_storage(settings,conn)
        prune_rules(engine,apply=True)
        with engine.connect() as conn:
            wanted=required_scopes(host_releases(conn))
        with PublicClient(settings.timeout_seconds, settings.requests_per_second) as client:
            for name, (url, parser) in (SOURCES if sources is None else sources).items():
                if not source_scopes(name,wanted):
                    LOG.info("Linux feed %s skipped: no matching host release",name)
                    continue
                try:
                    count = refresh_source(engine, client, name, url, parser, archive=archive,managed=True,settings=settings)
                    LOG.info("Linux feed %s refreshed: %d inserted rules", name, count)
                except StorageLimitReached:
                    LOG.error("Linux synchronization paused by storage guard")
                    return errors+1
                except Exception as exc:
                    errors += 1
                    LOG.warning("Linux feed %s failed (%s): %s", name, type(exc).__name__, feed_error(exc))
    finally:
        engine.dispose()
    return errors

def rules_for(connection, distro, package):
    rows = connection.execute(text("""
        SELECT r.rule, s.checked_at FROM linux_package_rules r
        JOIN linux_feed_state s ON s.source=r.source AND s.snapshot_id=r.snapshot_id
        WHERE r.distribution=:distribution AND r.release=:release
          AND ((r.package_kind='binary' AND r.package=:binary)
            OR (r.package_kind='source' AND r.package=:source))
    """), dict(distribution=distro.id, release=distro.release,
               binary=package.name, source=package.source_name)).mappings()
    for row in rows:
        yield Rule(**row["rule"]), row["checked_at"]
