"""PatchBeacon command-line entry point."""
import argparse
import logging
import json
from pathlib import Path
from .config import load_settings
from .sync import synchronize
from .database import make_engine
from .linux_storage import synchronize_linux, save_inventory
from .linux_assessment import assess_snapshot
from .osv_sources import OSV_SOURCES
from .fedora_sources import synchronize_fedora
from .ssh_inventory import SSHTarget, collect, run
from .installed_integrity import audit_inventory
from .repository_intelligence import load_report
from .repository_live import collect_live, load_policy
from .repository_trust import KeyVerifier
from .release_policy import supported_release

def main():
    parser = argparse.ArgumentParser(prog="patchbeacon")
    parser.add_argument("--config", help="Path to TOML configuration")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sync", help="Synchronize CSAF providers")
    commands.add_parser("sync-linux", help="Synchronize Debian and Arch security feeds")
    osv = commands.add_parser("sync-osv", help="Download and import public OSV archives locally")
    osv.add_argument("--source", choices=sorted(OSV_SOURCES), action="append",
                     help="Select one or more vendor archives; default: all")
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
    assess.add_argument("--evidence-file", type=Path, help="Optional verified per-package provenance and candidate evidence (JSON)")
    assess.add_argument("--upstream-release", help="Explicit Debian release for Kali reference-only cross-check")
    repositories = commands.add_parser("repositories", help="Show repository observations for an inventory snapshot")
    repositories.add_argument("--snapshot-id", type=int, required=True)
    trust = commands.add_parser("check-repository-policy", help="Validate local repository trust configuration without networking")
    trust.add_argument("--policy", type=Path, default=Path("/etc/patchbeacon/repository-trust.toml"))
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
        if args.command == "sync":
            return 1 if synchronize(settings).errors else 0
        if args.command == "sync-linux":
            return 1 if synchronize_linux(settings) else 0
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
                print(json.dumps(assess_snapshot(engine, args.snapshot_id, evidence, upstream_release=args.upstream_release), indent=2))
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
