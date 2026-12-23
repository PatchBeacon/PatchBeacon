"""Opt-in live smoke test; imports exactly one public BSI advisory."""
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from patchbeacon.config import load_settings
from patchbeacon.database import make_engine, AdvisoryRevision
from patchbeacon.discovery import discover_providers, fetch_provider
from patchbeacon.downloader import distributions, rolie_documents
from patchbeacon.integrity import ProviderIntegrity
from patchbeacon.sync import import_document
from patchbeacon.transport import PublicClient
from patchbeacon.validation import DocumentValidator
from patchbeacon.normalization_v1 import products, statuses, scores, remediations
from patchbeacon.product_identifiers import identifiers

def main():
    settings = load_settings()
    engine = make_engine(settings.database_url)
    try:
        with PublicClient(settings.timeout_seconds, settings.requests_per_second) as client:
            providers = discover_providers(client, settings.provider_metadata_url, settings.aggregator_url)
            assert settings.provider_metadata_url in providers and len(providers) > 1
            print(f"Discovered {len(providers)} providers", flush=True)
            metadata = fetch_provider(client, settings.provider_metadata_url)
            feeds = [url for kind, url in distributions(metadata) if kind == "rolie"]
            # The coordinated disclosure feed is much smaller than the WID feed.
            feed = next((url for url in feeds if "cvd" in url), feeds[0])
            ref = next(rolie_documents(client, feed))
            print(f"Selected public BSI document: {ref.url}", flush=True)
            validator = DocumentValidator(client)
            with ProviderIntegrity(client, metadata) as integrity:
                args = (engine, client, validator, integrity, settings.provider_metadata_url,
                        metadata["publisher"]["name"], ref)
                assert import_document(*args), "Expected one new revision in an empty test database"
                assert not import_document(*args), "Duplicate revision was accepted"
            with Session(engine) as session:
                revision = session.scalars(select(AdvisoryRevision)).one()
                assert revision.checksum_algorithm and revision.signing_fingerprint and revision.primary_fingerprint
                raw = revision.raw_document
                vulnerabilities = raw.get("vulnerabilities", [])
                expected = {
                    statuses: sum(len(set(ids)) for v in vulnerabilities for ids in v.get("product_status", {}).values()),
                    remediations: sum(len(v.get("remediations", [])) for v in vulnerabilities),
                    scores: sum(sum(k in m for k in ("cvss_v2", "cvss_v3", "cvss_v4"))
                                for v in vulnerabilities for m in v.get("scores", []))
                            + sum(sum(k in m["content"] for k in ("cvss_v2", "cvss_v3", "cvss_v4"))
                                  for v in vulnerabilities for m in v.get("metrics", [])),
                }
                for table in (products, identifiers, statuses, scores, remediations):
                    count = session.execute(select(func.count()).select_from(table)
                                            .where(table.c.revision_id == revision.id)).scalar_one()
                    if table in expected:
                        assert count == expected[table], (table.name, count, expected[table])
                    if table is products:
                        assert count > 0
                    print(f"{table.name}: {count}", flush=True)
                print(f"Stored and verified CSAF revision {revision.version}", flush=True)
    finally:
        engine.dispose()

if __name__ == "__main__":
    main()
