"""PatchBeacon command-line entry point."""
import argparse
import logging
from .config import load_settings
from .sync import synchronize

def main():
    parser = argparse.ArgumentParser(prog="patchbeacon")
    parser.add_argument("--config", help="Path to TOML configuration")
    parser.add_argument("command", choices=["sync"])
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        counts = synchronize(load_settings(args.config))
        return 1 if counts.errors else 0
    except Exception as exc:
        logging.getLogger(__name__).error("Synchronization aborted (%s)", type(exc).__name__)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
