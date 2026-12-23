"""Runtime configuration for PatchBeacon."""
from dataclasses import dataclass
from pathlib import Path
import os
import tomllib

@dataclass(frozen=True)
class Settings:
    database_url: str
    provider_metadata_url: str
    aggregator_url: str
    timeout_seconds: float = 60.0
    requests_per_second: float = 5.0
    scan_workers: int = 4
    scan_batch_size: int = 100
    scan_timeout_seconds: int = 600

def load_settings(path: str | None = None) -> Settings:
    config_path = Path(path or os.environ.get("PATCHBEACON_CONFIG", "/etc/patchbeacon/config.toml"))
    with config_path.open("rb") as stream:
        config = tomllib.load(stream)
    database_url = os.environ.get("PATCHBEACON_DATABASE_URL") or config.get("database", {}).get("url")
    if not database_url or not database_url.startswith("postgresql+psycopg://"):
        raise ValueError("A PostgreSQL psycopg database URL is required")
    csaf = config.get("csaf", {})
    timeout = float(csaf.get("timeout_seconds", 60))
    if not 0 < timeout <= 600:
        raise ValueError("HTTP timeout must be between 0 and 600 seconds")
    rate = float(csaf.get("requests_per_second", 5))
    if not 0 < rate <= 20:
        raise ValueError("HTTP request rate must be between 0 and 20 per second")
    scheduling = config.get('scheduler', {})
    workers = scheduling.get('workers', 4)
    batch = scheduling.get('batch_size', 100)
    if type(workers) is not int or not 1 <= workers <= 8:
        raise ValueError('Scheduler workers must be 1..8')
    if type(batch) is not int or not 1 <= batch <= 10000:
        raise ValueError('Scheduler batch size must be 1..10000')
    deadline = scheduling.get('host_timeout_seconds', 600)
    if type(deadline) is not int or not 30 <= deadline <= 3600:
        raise ValueError('Host timeout must be 30..3600 seconds')
    return Settings(
        database_url=database_url,
        provider_metadata_url=csaf["provider_metadata_url"],
        aggregator_url=csaf["aggregator_url"],
        timeout_seconds=timeout,
        requests_per_second=rate, scan_workers=workers, scan_batch_size=batch, scan_timeout_seconds=deadline,
    )
