"""PatchBeacon command-line entry point."""
import argparse
import logging
from pathlib import Path
from .config import load_settings
from .sync import synchronize
from .database import make_engine
from .linux_storage import synchronize_linux, save_inventory
from .ssh_inventory import SSHTarget, collect

def main():
    parser = argparse.ArgumentParser(prog="patchbeacon")
    parser.add_argument("--config", help="Path to TOML configuration")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sync", help="Synchronize CSAF providers")
    commands.add_parser("sync-linux", help="Synchronize supported Linux security feeds")
    scan = commands.add_parser("scan-host", help="Collect a read-only SSH package inventory")
    scan.add_argument("--host", required=True)
    scan.add_argument("--user", required=True)
    scan.add_argument("--port", type=int, default=22)
    scan.add_argument("--identity-file", type=Path, required=True)
    scan.add_argument("--known-hosts", type=Path, required=True)
    scan.add_argument("--host-key", required=True, help="Stable local identifier for this managed host")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        settings = load_settings(args.config)
        if args.command == "sync":
            return 1 if synchronize(settings).errors else 0
        if args.command == "sync-linux":
            return 1 if synchronize_linux(settings) else 0
        target = SSHTarget(args.host, args.user, args.known_hosts, args.identity_file, args.port)
        inventory = collect(target)
        engine = make_engine(settings.database_url)
        try:
            snapshot_id = save_inventory(engine, args.host_key, inventory)
        finally:
            engine.dispose()
        logging.getLogger(__name__).info("Stored snapshot %d: %s %s, %d packages",
                snapshot_id, inventory.distro.id, inventory.distro.release, len(inventory.packages))
        return 0
    except Exception as exc:
        logging.getLogger(__name__).error("Command aborted (%s)", type(exc).__name__)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
