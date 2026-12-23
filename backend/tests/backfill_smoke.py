"""Seed a pre-0004 revision, then verify the migration backfills it."""
import argparse
import hashlib
import json
from sqlalchemy import text
from sqlalchemy.orm import Session
from patchbeacon.config import load_settings
from patchbeacon.database import make_engine
from test_normalization import example

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["seed", "verify"])
    args = parser.parse_args()
    engine = make_engine(load_settings().database_url)
    try:
        with engine.begin() as conn:
            if args.phase == "seed":
                doc = example(tracking_id="backfill-test")
                payload = json.dumps(doc).encode()
                provider = conn.execute(text("""
                    INSERT INTO providers (metadata_url, name)
                    VALUES ('https://example.org/backfill', 'Migration test') RETURNING id
                """)).scalar_one()
                advisory = conn.execute(text("""
                    INSERT INTO advisories (provider_id, tracking_id)
                    VALUES (:provider, 'backfill-test') RETURNING id
                """), {"provider": provider}).scalar_one()
                rid = conn.execute(text("""
                    INSERT INTO advisory_revisions (advisory_id, version, sha256, source_url,
                        release_date, raw_document, original_bytes)
                    VALUES (:aid, '1', :hash, 'https://example.org/advisory.json',
                        '2026-01-01T00:00:00Z', CAST(:doc AS jsonb), :payload) RETURNING id
                """), {"aid": advisory, "hash": hashlib.sha256(payload).hexdigest(),
                       "doc": payload.decode(), "payload": payload}).scalar_one()
                for ordinal, vuln in enumerate(doc["vulnerabilities"]):
                    conn.execute(text("""
                        INSERT INTO revision_vulnerabilities (revision_id, ordinal, cve_id, details)
                        VALUES (:rid, :ordinal, :cve, CAST(:details AS jsonb))
                    """), {"rid": rid, "ordinal": ordinal, "cve": vuln.get("cve"),
                           "details": json.dumps(vuln)})
                print("Seeded revision before normalization migration")
            else:
                rid = conn.execute(text("""
                    SELECT r.id FROM advisory_revisions r JOIN advisories a ON r.advisory_id=a.id
                    WHERE a.tracking_id='backfill-test'
                """)).scalar_one()
                for table, expected in (("revision_products", 3), ("revision_product_identifiers", 2), ("revision_product_statuses", 2),
                                        ("revision_cvss_scores", 1), ("revision_remediations", 2),
                                        ("revision_remediation_products", 2)):
                    count = conn.execute(text(f"SELECT count(*) FROM {table} WHERE revision_id=:rid"),
                                         {"rid": rid}).scalar_one()
                    assert count == expected, (table, count, expected)
                print("Historical revision backfill verified")
    finally:
        engine.dispose()

if __name__ == "__main__":
    main()
