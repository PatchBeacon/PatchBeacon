"""Integration test against a disposable migrated PostgreSQL database."""
import json
import os
import unittest
from uuid import uuid4
from sqlalchemy import select
from sqlalchemy.orm import Session
from patchbeacon.database import make_engine, Provider, Advisory, AdvisoryRevision, RevisionVulnerability
from patchbeacon.persistence import store_document

@unittest.skipUnless(os.environ.get("PATCHBEACON_TEST_DATABASE_URL"),
                     "A disposable PostgreSQL test database is required")
class PersistenceTests(unittest.TestCase):
    def test_revision_history(self):
        engine = make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        key = str(uuid4())
        source = f"https://example.org/{key}.json"
        metadata = f"https://example.org/{key}/provider.json"
        def payload(version):
            return json.dumps({"document": {"tracking": {
                "id": key, "version": version, "current_release_date": "2026-01-01T00:00:00Z"}},
                "vulnerabilities": [{"cve": "CVE-2026-1234"}]}).encode()
        try:
            with Session(engine) as session:
                self.assertTrue(store_document(session, metadata, "Example", source, payload("1"), {"checksum_algorithm": "sha256", "checksum_bytes": b"test"}))
                self.assertFalse(store_document(session, metadata, "Example", source, payload("1")))
                self.assertTrue(store_document(session, metadata, "Example", source, payload("2")))
                session.flush()
                rows = session.scalars(select(AdvisoryRevision).join(Advisory).join(Provider)
                    .where(Provider.metadata_url == metadata).order_by(AdvisoryRevision.version)).all()
                self.assertEqual([r.version for r in rows], ["1", "2"])
                self.assertEqual(rows[0].original_bytes, payload("1"))
                self.assertEqual(rows[0].checksum_algorithm, "sha256")
                findings = session.scalars(select(RevisionVulnerability)
                    .where(RevisionVulnerability.revision_id.in_([r.id for r in rows]))).all()
                self.assertEqual(len(findings), 2)
                session.rollback()
        finally:
            engine.dispose()
