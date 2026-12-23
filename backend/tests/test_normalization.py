"""Projection tests; synthetic documents exercise parser semantics, not schema conformance."""
import json
import os
import unittest
from uuid import uuid4
from decimal import Decimal
from sqlalchemy import select, text
from sqlalchemy.orm import Session
from patchbeacon.database import make_engine, AdvisoryRevision, Advisory, Provider
from patchbeacon.persistence import store_document
from patchbeacon.normalization_v1 import extract, products, statuses, scores, remediations
from patchbeacon.product_identifiers import extract_identifiers, identifiers

def example(version="2.0", revision="1", tracking_id="test-advisory"):
    product = {"product_id": "pkg", "name": "Example package 1.0",
               "product_identification_helper": {"purl": "pkg:rpm/example@1.0", "cpe": "cpe:/a:example:package:1.0"}}
    compound = {"product_id": "compound", "name": "Example package on Linux"}
    tree = {"branches": [{"category": "vendor", "name": "Example", "branches": [
        {"category": "product_version", "name": "1.0", "product": product}]}],
        "full_product_names": [{"product_id": "os", "name": "Linux"}],
        "product_groups": [{"group_id": "g1", "product_ids": ["pkg", "compound"]}]}
    cvss3 = {"version": "3.1", "baseScore": 8.8, "baseSeverity": "HIGH",
             "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}
    vuln = {"cve": "CVE-2026-1234", "product_status": {
        "known_affected" if revision == "1" else "fixed": ["compound"], "recommended": ["pkg"]},
        "remediations": [{"category": "vendor_fix", "details": "Update package",
                          "group_ids": ["g1"], "product_ids": ["pkg"],
                          "date": "2026-01-02T00:00:00Z", "url": "https://example.org/fix",
                          "restart_required": {"category": "service"}},
                         {"category": "workaround", "details": "Unscoped", "group_ids": ["missing"]}]}
    if version == "2.0":
        tree["relationships"] = [{"full_product_name": compound, "category": "installed_on",
                                  "product_reference": "pkg", "relates_to_product_reference": "os"}]
        vuln["scores"] = [{"products": ["compound"], "cvss_v3": cvss3}]
    else:
        helper = product["product_identification_helper"]
        helper["purls"] = [helper.pop("purl"), "pkg:rpm/example@1.0?arch=x86_64"]
        tree["product_paths"] = [{"full_product_name": compound, "beginning_product_reference": "pkg",
                                 "subpaths": [{"category": "installed_on", "next_product_reference": "os"}]}]
        vuln["metrics"] = [{"products": ["compound"], "source": "https://example.org",
                            "content": {"cvss_v3": cvss3, "cvss_v4": {"version": "4.0", "baseScore": 9.0}}}]
    return {"document": {"csaf_version": version, "tracking": {"id": tracking_id,
            "version": revision, "current_release_date": f"2026-01-0{revision}T00:00:00Z"}},
            "product_tree": tree, "vulnerabilities": [vuln, {"title": "No CVE assigned"}]}

class NormalizationTests(unittest.TestCase):
    def test_20(self):
        rows = extract(1, example())
        by_id = {p["product_id"]: p for p in rows["revision_products"]}
        self.assertEqual(len(by_id), 3)
        self.assertEqual(by_id["pkg"]["branch_path"][-1]["name"], "1.0")
        self.assertEqual(by_id["pkg"]["purl"], "pkg:rpm/example@1.0")
        self.assertEqual(by_id["compound"]["relationship"]["relates_to_product_reference"], "os")
        self.assertEqual(rows["revision_cvss_scores"][0]["base_score"], 8.8)
        self.assertEqual(len(rows["revision_product_statuses"]), 2)
        self.assertEqual(len(rows["revision_remediation_targets"]), 3)
        self.assertEqual(rows["revision_remediations"][0]["restart_category"], "service")

    def test_21(self):
        rows = extract(2, example("2.1"))
        self.assertEqual({s["cvss_type"] for s in rows["revision_cvss_scores"]}, {"cvss_v3", "cvss_v4"})
        self.assertEqual(rows["revision_cvss_scores"][0]["source"], "https://example.org")
        self.assertEqual(len(rows["revision_cvss_products"]), 2)
        self.assertTrue(any(p["relationship"] and "subpaths" in p["relationship"]
                            for p in rows["revision_products"]))

    def test_multiple_product_identifiers(self):
        helper = example("2.1")["product_tree"]["branches"][0]["branches"][0]["product"]["product_identification_helper"]
        values = list(extract_identifiers(7, "pkg", helper))
        self.assertEqual(len(values), 3)
        self.assertEqual({v["value"] for v in values if v["kind"] == "purl"},
                         {"pkg:rpm/example@1.0", "pkg:rpm/example@1.0?arch=x86_64"})

    def test_empty_and_unresolved_references(self):
        self.assertTrue(all(not values for values in extract(3, {}).values()))
        rows = extract(4, {"vulnerabilities": [{"product_status": {"unknown": ["missing"]},
                                               "remediations": [{"category": "none_available", "details": "Unknown scope"}]}]})
        self.assertEqual(rows["revision_product_statuses"][0]["product_id"], "missing")
        self.assertEqual(rows["revision_remediation_targets"], [])

@unittest.skipUnless(os.environ.get("PATCHBEACON_TEST_DATABASE_URL"), "Requires PostgreSQL")
class NormalizationDatabaseTests(unittest.TestCase):
    def test_revision_isolation_and_group_expansion(self):
        engine = make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        key = str(uuid4())
        provider = "https://example.org/" + key
        try:
            with Session(engine) as session:
                for revision in ("2", "1"):  # Older revision arrives later.
                    data = json.dumps(example("2.1", revision, key)).encode()
                    self.assertTrue(store_document(session, provider, "Example", provider, data))
                    self.assertFalse(store_document(session, provider, "Example", provider, data))
                ids = dict(session.execute(select(AdvisoryRevision.version, AdvisoryRevision.id)
                    .join(Advisory).join(Provider).where(Provider.metadata_url == provider)).all())
                old, new = ids["1"], ids["2"]
                self.assertEqual(len(session.execute(select(identifiers).where(identifiers.c.revision_id == new)).all()), 3)
                self.assertEqual(session.execute(select(statuses.c.status).where(
                    statuses.c.revision_id == old, statuses.c.product_id == "compound")).scalar_one(), "known_affected")
                self.assertEqual(session.execute(select(statuses.c.status).where(
                    statuses.c.revision_id == new, statuses.c.product_id == "compound")).scalar_one(), "fixed")
                self.assertEqual(session.execute(select(scores.c.base_score).where(
                    scores.c.revision_id == new, scores.c.cvss_type == "cvss_v4")).scalar_one(), Decimal("9.0"))
                self.assertEqual(set(session.execute(text("""
                    SELECT product_id FROM revision_remediation_products
                    WHERE revision_id=:id AND remediation_ordinal=0
                """), {"id": new}).scalars()), {"pkg", "compound"})
                self.assertEqual(session.execute(text("""
                    SELECT count(*) FROM revision_remediation_products
                    WHERE revision_id=:id AND remediation_ordinal=1
                """), {"id": new}).scalar_one(), 0)
                self.assertEqual(session.execute(text("""
                    SELECT revision_id FROM latest_advisory_revisions
                    WHERE revision_id IN (:old, :new)
                """), {"old": old, "new": new}).scalar_one(), new)
                session.rollback()
        finally:
            engine.dispose()
