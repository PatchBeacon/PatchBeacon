"""Linux inventory and feed persistence, independent of CSAF synchronization."""
from dataclasses import asdict
from datetime import datetime, timezone
import gzip
import hashlib
import logging
from sqlalchemy import text, bindparam
from sqlalchemy.dialects.postgresql import JSONB
from .database import make_engine
from .linux_sources import SOURCES
from .transport import PublicClient
from .validation import strict_json
from .package_matching import Rule
from .release_policy import supported_release, require_supported
from .repository_intelligence import save_report

LOG = logging.getLogger(__name__)
LOCK_ID = 0x50415443484C4E58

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

def refresh_source(engine, client, name, url, parser, *, archive=False):
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": LOCK_ID})
        state = conn.execute(text("""
            SELECT s.snapshot_id, s.etag, s.last_modified, f.sha256
            FROM linux_feed_state s JOIN linux_feed_snapshots f ON f.id=s.snapshot_id
            WHERE s.source=:source
        """), {"source": name}).mappings().one_or_none()
        headers = {}
        if state:
            if state["etag"]:
                headers["If-None-Match"] = state["etag"]
            if state["last_modified"]:
                headers["If-Modified-Since"] = state["last_modified"]
        response = client.get(url, headers=headers, max_bytes=256 * 1024 * 1024)
        now = datetime.now(timezone.utc)
        if response.status_code == 304:
            if not state or not headers:
                raise ValueError("Unexpected 304")
            conn.execute(text("UPDATE linux_feed_state SET checked_at=:now WHERE source=:source"),
                         {"now": now, "source": name})
            return 0
        digest = hashlib.sha256(response.content).hexdigest()
        if state and digest == state["sha256"]:
            sid = state["snapshot_id"]
            count = 0
        else:
            data = response.content if archive else strict_json(response.content)
            rows = (item for item in parser(data) if supported_release(item.rule.distribution,
                item.rule.release, variant=item.rule.variant or ""))
            first = next(rows, None)
            if first is None:
                raise ValueError("Vendor feed contains no usable rules")
            sid = conn.execute(text("""
                INSERT INTO linux_feed_snapshots (source, url, sha256, compressed_payload)
                VALUES (:source, :url, :digest, :payload)
                ON CONFLICT (source, sha256) DO UPDATE SET sha256=EXCLUDED.sha256
                RETURNING id
            """), dict(source=name, url=url, digest=digest,
                       payload=gzip.compress(response.content, compresslevel=3))).scalar_one()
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
                    conn.execute(query, batch)
                    count += len(batch)
                    batch.clear()
            if batch:
                conn.execute(query, batch)
                count += len(batch)
        conn.execute(text("""
            INSERT INTO linux_feed_state (source, snapshot_id, etag, last_modified, checked_at)
            VALUES (:source, :snapshot_id, :etag, :modified, :now)
            ON CONFLICT (source) DO UPDATE SET snapshot_id=EXCLUDED.snapshot_id,
                etag=EXCLUDED.etag, last_modified=EXCLUDED.last_modified, checked_at=EXCLUDED.checked_at
        """), dict(source=name, snapshot_id=sid, etag=response.headers.get("etag"),
                   modified=response.headers.get("last-modified"), now=now))
        return count

def synchronize_linux(settings, sources=None, *, archive=False):
    engine = make_engine(settings.database_url)
    errors = 0
    try:
        with PublicClient(settings.timeout_seconds, settings.requests_per_second) as client:
            for name, (url, parser) in (SOURCES if sources is None else sources).items():
                try:
                    count = refresh_source(engine, client, name, url, parser, archive=archive)
                    LOG.info("Linux feed %s refreshed: %d inserted rules", name, count)
                except Exception as exc:
                    errors += 1
                    LOG.warning("Linux feed %s failed (%s)", name, type(exc).__name__)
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
