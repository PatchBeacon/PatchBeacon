"""Synchronize public advisories and retain every observed revision."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
from sqlalchemy import text
from sqlalchemy.orm import Session
from .database import make_engine
from .discovery import discover_providers, fetch_provider
from .downloader import distributions, directory_documents, rolie_documents
from .integrity import ProviderIntegrity
from .persistence import store_document
from .transport import PublicClient, RateLimited
from .validation import DocumentValidator
from .storage_policy import guard_storage,StorageLimitReached

LOG = logging.getLogger(__name__)
LOCK_ID = 0x5041544348424541
RECHECK = timedelta(days=7)

@dataclass
class Counts:
    imported: int = 0
    unchanged: int = 0
    errors: int = 0

def import_document(engine, client, validator, integrity, provider_url, name, ref):
    params = {"provider": provider_url, "source": ref.url}
    now = datetime.now(timezone.utc)
    with Session(engine) as session:
        state = session.execute(text("""
            SELECT updated_marker, etag, last_modified, checked_at
            FROM document_sync_state WHERE provider_url=:provider AND source_url=:source
        """), params).mappings().one_or_none()
    fresh = state is not None and now - state["checked_at"] < RECHECK
    if fresh and ref.updated and state["updated_marker"] == ref.updated:
        return False
    headers = {}
    if fresh and (not ref.updated or ref.updated == state["updated_marker"]):
        if state["etag"]:
            headers["If-None-Match"] = state["etag"]
        if state["last_modified"]:
            headers["If-Modified-Since"] = state["last_modified"]
    response = client.get(ref.url, headers=headers, max_bytes=32 * 1024 * 1024)
    if response.status_code == 304 and (not state or not headers):
        raise ValueError("Unexpected HTTP 304")
    with Session(engine) as session, session.begin():
        inserted = False
        if response.status_code != 304:
            evidence = integrity.verify(ref, response.content)
            validator.validate(response.content)
            inserted = store_document(session, provider_url, name, ref.url, response.content, evidence)
        session.execute(text("""
            INSERT INTO document_sync_state
                (provider_url, source_url, updated_marker, etag, last_modified, checked_at)
            VALUES (:provider, :source, :marker, :etag, :modified, :checked)
            ON CONFLICT (provider_url, source_url) DO UPDATE SET
                updated_marker=EXCLUDED.updated_marker, etag=EXCLUDED.etag,
                last_modified=EXCLUDED.last_modified, checked_at=EXCLUDED.checked_at
        """), dict(params, marker=ref.updated,
                   etag=response.headers.get("etag") or (state["etag"] if response.status_code == 304 else None),
                   modified=response.headers.get("last-modified") or (state["last_modified"] if response.status_code == 304 else None),
                   checked=now if response.status_code != 304 else state["checked_at"]))
    return inserted

def sync_provider(engine, client, validator, provider_url, counts,settings=None):
    metadata = fetch_provider(client, provider_url)
    name = metadata["publisher"]["name"]
    sources = list(distributions(metadata))
    if not sources:
        raise ValueError("No supported public distribution")
    seen = set()
    with ProviderIntegrity(client, metadata) as integrity:
        for kind, url in sources:
            try:
                iterator = directory_documents if kind == "directory" else rolie_documents
                for ref in iterator(client, url):
                    if ref.url in seen:
                        continue
                    seen.add(ref.url)
                    try:
                        with engine.connect() as conn:
                            guard_storage(settings,conn)
                        if import_document(engine, client, validator, integrity, provider_url, name, ref):
                            counts.imported += 1
                        else:
                            counts.unchanged += 1
                    except (RateLimited,StorageLimitReached):
                        raise
                    except Exception as exc:
                        counts.errors += 1
                        LOG.warning("Advisory import failed: %s (%s)", ref.url, type(exc).__name__)
            except StorageLimitReached:
                raise
            except Exception as exc:
                counts.errors += 1
                LOG.warning("Distribution failed: %s (%s)", url, type(exc).__name__)

def synchronize(settings):
    engine = make_engine(settings.database_url)
    counts = Counts()
    try:
        with engine.connect() as lock:
            guard_storage(settings,lock)
            acquired = lock.execute(text("SELECT pg_try_advisory_lock(:id)"), {"id": LOCK_ID}).scalar_one()
            lock.commit()
            if not acquired:
                LOG.info("Another synchronization is already running")
                return counts
            run_id = None
            try:
                with engine.begin() as conn:
                    conn.execute(text("UPDATE sync_runs SET status='interrupted', finished_at=now() WHERE status='running'"))
                    run_id = conn.execute(text("INSERT INTO sync_runs (status) VALUES ('running') RETURNING id")).scalar_one()
                with PublicClient(settings.timeout_seconds, settings.requests_per_second) as client:
                    validator = DocumentValidator(client)
                    try:
                        urls = discover_providers(client, settings.provider_metadata_url, settings.aggregator_url)
                    except Exception as exc:
                        counts.errors += 1
                        LOG.warning("Aggregator unavailable (%s); continuing with direct BSI provider", type(exc).__name__)
                        urls = [settings.provider_metadata_url]
                    for url in urls:
                        try:
                            sync_provider(engine, client, validator, url, counts,settings)
                        except StorageLimitReached:
                            raise
                        except Exception as exc:
                            counts.errors += 1
                            LOG.warning("Provider failed: %s (%s)", url, type(exc).__name__)
            except Exception:
                counts.errors += 1
                raise
            finally:
                try:
                    if run_id is not None:
                        with engine.begin() as conn:
                            conn.execute(text("""
                                UPDATE sync_runs SET finished_at=now(), status=:status,
                                    imported=:imported, unchanged=:unchanged, errors=:errors WHERE id=:id
                            """), dict(vars(counts), id=run_id, status="partial" if counts.errors else "success"))
                finally:
                    lock.execute(text("SELECT pg_advisory_unlock(:id)"), {"id": LOCK_ID})
                    lock.commit()
    finally:
        engine.dispose()
    LOG.info("Sync finished: imported=%d unchanged=%d errors=%d", counts.imported, counts.unchanged, counts.errors)
    return counts
