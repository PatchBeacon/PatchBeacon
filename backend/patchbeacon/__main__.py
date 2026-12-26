"""PatchBeacon command-line entry point."""
import argparse
import logging
import json
import getpass
from pathlib import Path
from .config import load_settings
from .sync import synchronize
from .database import make_engine
from .linux_storage import synchronize_linux, save_inventory
from .linux_assessment import assess_snapshot
from .osv_sources import OSV_SOURCES
from .fedora_sources import synchronize_fedora, synchronize_managed_fedora
from .feed_scope import prune_rules
from .storage_policy import guard_storage,storage_report,prune_storage
from .ssh_inventory import SSHTarget, collect, run
from .installed_integrity import audit_inventory
from .repository_intelligence import load_report
from .repository_live import collect_live, load_policy
from .repository_trust import KeyVerifier
from .release_policy import supported_release
from .managed_hosts import HostConfig, register_host, set_enabled, list_hosts, scan_hosts, SchedulerBusy
from .assessment_history import assess_and_store, history, assessment_details, cve_history, STATUSES
from .notifications import dispatch, load_channels, list_events

def main():
    parser = argparse.ArgumentParser(prog="patchbeacon")
    parser.add_argument("--config", help="Path to TOML configuration")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sync", help="Synchronize CSAF providers")
    commands.add_parser("sync-linux", help="Synchronize needed Debian, Arch and Fedora security feeds")
    prune=commands.add_parser("prune-linux-rules",help="Preview Linux rules not required by registered host releases")
    prune.add_argument("--apply",action="store_true",help="Delete the listed unnecessary current rules")
    commands.add_parser("storage-report",help="Report database, table, archive and local filesystem sizes")
    cleanup=commands.add_parser("prune-storage",help="Preview obsolete Linux archive payloads and optional old scan history")
    cleanup.add_argument("--apply",action="store_true",help="Apply irreversible cleanup after reviewing preview")
    cleanup.add_argument("--history-days",type=int,help="Also prune older scan observations; stop monitoring first")
    osv = commands.add_parser("sync-osv", help="Download and import public OSV archives locally")
    osv.add_argument("--source", choices=sorted(OSV_SOURCES), action="append",
                     help="Restrict vendor sources; only registered host releases are imported")
    fedora = commands.add_parser("sync-fedora", help="Import Fedora repository security metadata")
    fedora.add_argument("--release", required=True)
    fedora.add_argument("--arch", default="x86_64")
    fedora.add_argument("--archived", action="store_true")
    fedora.add_argument("--repo-url")
    scan = commands.add_parser("scan-host", help="Collect a read-only SSH package inventory")
    scan.add_argument("--host", required=True)
    scan.add_argument("--user", required=True)
    scan.add_argument("--port", type=int, default=22)
    scan.add_argument("--identity-file", type=Path, required=True)
    scan.add_argument("--known-hosts", type=Path, required=True)
    live = scan.add_mutually_exclusive_group()
    live.add_argument("--live-policy", type=Path, help="Local approved repository trust policy")
    live.add_argument("--cache-only", action="store_true", help="Disable live repository requests for this scan")
    scan.add_argument("--verify-installed", type=int, metavar="LIMIT", help="Optional native integrity checks for up to LIMIT installed packages (1–1000)")
    scan.add_argument("--host-key", required=True, help="Stable local identifier for this managed host")
    assess = commands.add_parser("assess-host", help="Match a stored inventory against Linux vendor rules")
    assess.add_argument("--snapshot-id", type=int, required=True)
    assess.add_argument("--store", action="store_true", help="Append an immutable assessment observation")
    assess.add_argument("--notify", action="store_true", help="Record notifications for the current registered-host snapshot; requires --store")
    assess.add_argument("--evidence-file", type=Path, help="Optional verified per-package provenance and candidate evidence (JSON)")
    assess.add_argument("--upstream-release", help="Explicit Debian release for Kali reference-only cross-check")
    repositories = commands.add_parser("repositories", help="Show repository observations for an inventory snapshot")
    repositories.add_argument("--snapshot-id", type=int, required=True)
    trust = commands.add_parser("check-repository-policy", help="Validate local repository trust configuration without networking")
    trust.add_argument("--policy", type=Path, default=Path("/etc/patchbeacon/repository-trust.toml"))
    add = commands.add_parser("host-add", help="Register a managed SSH host")
    add.add_argument("--host-key", required=True)
    add.add_argument("--host", required=True)
    add.add_argument("--user", required=True)
    add.add_argument("--port", type=int, default=22)
    add.add_argument("--identity-file", required=True)
    add.add_argument("--known-hosts", required=True)
    add.add_argument("--interval-minutes", type=int, default=30)
    add.add_argument("--timeout-seconds", type=int, help="Override the hard host scan deadline (30–3600)")
    add.add_argument("--verify-installed", type=int)
    add.add_argument("--upstream-release")
    add.add_argument("--replace", action="store_true", help="Explicitly replace settings for the same logical host")
    mode = add.add_mutually_exclusive_group()
    mode.add_argument("--cache-only", action="store_true")
    mode.add_argument("--live-policy")
    commands.add_parser("host-list", help="List managed hosts and latest status")
    for action in ("host-enable","host-disable"):
        entry = commands.add_parser(action)
        entry.add_argument("--host-key", required=True)
    managed = commands.add_parser("scan-managed", help="Scan due hosts or one explicitly selected host")
    managed.add_argument("--host-key")
    managed.add_argument("--limit", type=int, help="Override configured batch size")
    managed.add_argument("--workers", type=int, help="Override configured parallel worker count (1–8)")
    hist = commands.add_parser("host-history", help="List scan attempts and historical assessments")
    hist.add_argument("--host-key", required=True)
    hist.add_argument("--limit", type=int, default=50)
    hist.add_argument("--offset", type=int, default=0)
    timeline = commands.add_parser("host-cve-history", help="Show observations of a specific CVE over time")
    timeline.add_argument("--host-key", required=True)
    timeline.add_argument("--cve", required=True)
    timeline.add_argument("--limit", type=int, default=50)
    timeline.add_argument("--offset", type=int, default=0)
    detail = commands.add_parser("assessment-show", help="Read stored assessment and paginated findings")
    detail.add_argument("--assessment-id", type=int, required=True)
    detail.add_argument("--cve")
    detail.add_argument("--status", choices=STATUSES)
    detail.add_argument("--limit", type=int, default=100)
    detail.add_argument("--offset", type=int, default=0)
    delivery = commands.add_parser("notification-dispatch", help="Deliver pending notification events")
    delivery.add_argument("--policy", type=Path)
    delivery.add_argument("--limit", type=int, default=100)
    events = commands.add_parser("notification-list", help="List event and delivery history")
    events.add_argument("--host-key")
    events.add_argument("--limit", type=int, default=100)
    bootstrap = commands.add_parser("api-bootstrap-admin", help="Create the first administrator interactively")
    bootstrap.add_argument("--username", required=True)
    reset = commands.add_parser("api-reset-password", help="Reset a local API password interactively")
    reset.add_argument("--username", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        if args.command == "check-repository-policy":
            policies,budget,builtin,official = load_policy(args.policy)
            summary=[]
            for policy in policies:
                status="REMOTE_KEY_NOT_FETCHED"
                if policy.get("keyring"):
                    with KeyVerifier(policy["keyring"],policy["fingerprints"]):
                        status="LOCAL_KEY_VERIFIED"
                if policy["visibility"]=="internal":
                    from .internal_transport import InternalClient
                    with InternalClient(policy):
                        pass
                summary.append(dict(repository_id=policy["repository_id"],visibility=policy["visibility"],
                                    key_status=status,distribution=policy["distribution"],release=policy["release"]))
            print(json.dumps(dict(policies=summary,max_artifacts=budget,builtin_docker=builtin,
                                  builtin_distribution=official),indent=2))
            return 0
        settings = load_settings(args.config)
        if args.command in ("storage-report","prune-storage"):
            engine=make_engine(settings.database_url)
            try:
                result=storage_report(engine,settings) if args.command=="storage-report" else prune_storage(engine,apply=args.apply,history_days=args.history_days)
                print(json.dumps(result,indent=2,default=str))
                return 0
            finally:
                engine.dispose()
        if args.command in ("sync","sync-linux","sync-osv","sync-fedora","scan-host") or (args.command=="assess-host" and args.store):
            engine=make_engine(settings.database_url)
            try:
                with engine.connect() as conn:
                    guard_storage(settings,conn)
            finally:
                engine.dispose()
        if args.command in ("api-bootstrap-admin","api-reset-password"):
            from .api_auth import create_user, update_user
            import sys
            if not sys.stdin.isatty():
                raise ValueError("Interactive terminal required")
            password=getpass.getpass("Password: ")
            if password!=getpass.getpass("Repeat password: "):
                raise ValueError("Passwords differ")
            engine=make_engine(settings.database_url)
            try:
                if args.command=="api-bootstrap-admin":
                    create_user(engine,args.username,password,"admin",bootstrap=True)
                else:
                    update_user(engine,args.username,password=password)
                print(json.dumps({"username":args.username,"updated":True}))
            finally:
                engine.dispose()
            return 0
        if args.command in ("notification-dispatch","notification-list"):
            engine=make_engine(settings.database_url)
            try:
                if args.command=="notification-list":
                    result=list_events(engine,host_key=args.host_key,limit=args.limit)
                else:
                    try:
                        result=dispatch(engine,load_channels(args.policy),limit=args.limit)
                    except SchedulerBusy:
                        result={"skipped":"dispatcher_busy"}
                print(json.dumps(result,indent=2,default=str))
                return 1 if args.command=="notification-dispatch" and (result.get("retry") or result.get("failed")) else 0
            finally:
                engine.dispose()
        if args.command in ("host-add","host-list","host-enable","host-disable","scan-managed","host-history","host-cve-history","assessment-show"):
            engine=make_engine(settings.database_url)
            try:
                if args.command=="host-add":
                    config=HostConfig(args.host_key,args.host,args.user,args.identity_file,args.known_hosts,
                        args.port,args.interval_minutes,args.cache_only,args.live_policy,args.verify_installed,args.upstream_release,args.timeout_seconds)
                    register_host(engine,config,replace=args.replace)
                    result={"host_key":args.host_key,"registered":True}
                elif args.command=="host-list":
                    result=list_hosts(engine)
                elif args.command in ("host-enable","host-disable"):
                    enabled=args.command=="host-enable"
                    set_enabled(engine,args.host_key,enabled)
                    result={"host_key":args.host_key,"enabled":enabled}
                elif args.command=="scan-managed":
                    try:
                        result=scan_hosts(engine,settings,host_key=args.host_key,limit=args.limit,workers=args.workers)
                    except SchedulerBusy:
                        if args.host_key:
                            raise
                        logging.getLogger(__name__).info("Scheduled scan batch skipped: scheduler lock busy")
                        print(json.dumps({"skipped":"scheduler_busy"}))
                        return 0
                    print(json.dumps(result,indent=2,default=str))
                    return 1 if any(r["status"]=="FAILED" for r in result) else 0
                elif args.command=="host-history":
                    result=history(engine,args.host_key,limit=args.limit,offset=args.offset)
                elif args.command=="host-cve-history":
                    result=cve_history(engine,args.host_key,args.cve,limit=args.limit,offset=args.offset)
                else:
                    result=assessment_details(engine,args.assessment_id,cve=args.cve,status=args.status,
                                              limit=args.limit,offset=args.offset)
                print(json.dumps(result,indent=2,default=str))
                return 0
            finally:
                engine.dispose()
        if args.command == "sync":
            return 1 if synchronize(settings).errors else 0
        if args.command == "prune-linux-rules":
            engine=make_engine(settings.database_url)
            try:
                print(json.dumps(prune_rules(engine,apply=args.apply),indent=2))
            finally:
                engine.dispose()
            return 0
        if args.command == "sync-linux":
            errors=synchronize_linux(settings)
            errors+=synchronize_managed_fedora(settings)
            return 1 if errors else 0
        if args.command == "sync-osv":
            sources = {key: OSV_SOURCES[key] for key in args.source} if args.source else OSV_SOURCES
            return 1 if synchronize_linux(settings, sources, archive=True) else 0
        if args.command == "repositories":
            engine = make_engine(settings.database_url)
            try:
                with engine.connect() as conn:
                    report = load_report(conn, args.snapshot_id)
                if report is None:
                    raise ValueError("No repository observation; scan the host again")
                print(json.dumps(report, indent=2))
            finally:
                engine.dispose()
            return 0
        if args.command == "sync-fedora":
            if not supported_release("fedora", args.release):
                raise ValueError("Unsupported Fedora release")
            synchronize_fedora(settings, args.release, args.arch, args.archived, args.repo_url)
            return 0
        if args.command == "assess-host":
            evidence = json.loads(args.evidence_file.read_text()) if args.evidence_file else {}
            if not isinstance(evidence, dict):
                raise ValueError("Evidence must be a JSON object")
            engine = make_engine(settings.database_url)
            try:
                if args.notify and not args.store:
                    raise ValueError("--notify requires --store")
                assessor = assess_and_store if args.store else assess_snapshot
                options={"notify":args.notify} if args.store else {}
                print(json.dumps(assessor(engine, args.snapshot_id, evidence, upstream_release=args.upstream_release, **options), indent=2))
            finally:
                engine.dispose()
            return 0
        target = SSHTarget(args.host, args.user, args.known_hosts, args.identity_file, args.port)
        if args.verify_installed is not None and not 1<=args.verify_installed<=1000:
            raise ValueError("Invalid installed integrity limit")
        inventory = collect(target)
        if args.verify_installed is not None:
            inventory.repository_report.installed_integrity = audit_inventory(lambda command: run(target,command),
                inventory.distro, inventory.packages, args.verify_installed)
        default_policy = Path('/etc/patchbeacon/repository-trust.toml')
        policy = args.live_policy or (default_policy if default_policy.is_file() else None)
        if not args.cache_only:
            collect_live(inventory.distro, inventory.packages, inventory.repository_report, policy,
                         architecture=inventory.architecture, host_key=args.host_key, timeout=settings.timeout_seconds,
                         rate=settings.requests_per_second)
        engine = make_engine(settings.database_url)
        try:
            snapshot_id = save_inventory(engine, args.host_key, inventory)
        finally:
            engine.dispose()
        logging.getLogger(__name__).info("Stored snapshot %d: %s %s, %d packages",
                snapshot_id, inventory.distro.id, inventory.distro.release, len(inventory.packages))
        if inventory.repository_report is not None:
            report = inventory.repository_report
            logging.getLogger(__name__).info("Repositories: %d; cached candidates: %d; issues: %d",
                len(report.repositories), len(report.candidates), len(report.issues))
        return 0
    except Exception as exc:
        logging.getLogger(__name__).error("Command aborted (%s)", type(exc).__name__)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
