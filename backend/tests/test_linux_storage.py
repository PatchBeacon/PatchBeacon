"""Integration tests against a migrated disposable PostgreSQL database."""
from dataclasses import asdict
import json
import os
import unittest
from uuid import uuid4
import httpx
from sqlalchemy import text
from patchbeacon.database import make_engine
from patchbeacon.linux_inventory import detect_distribution, Package
from patchbeacon.ssh_inventory import Inventory
from patchbeacon.repository_inventory import RepositoryReport, candidate, endpoint
from patchbeacon.linux_storage import save_inventory, refresh_source
from patchbeacon.linux_sources import debian_rules
from patchbeacon.linux_assessment import assess_snapshot

class Client:
    def __init__(self, value):
        self.value = value
        self.headers = {}
    def get(self, url, *, headers, max_bytes):
        self.headers = headers
        return httpx.Response(200, json=self.value, headers={"etag": "test"},
                              request=httpx.Request("GET", url))

@unittest.skipUnless(os.environ.get("PATCHBEACON_TEST_DATABASE_URL"), "Requires PostgreSQL")
class LinuxStorageTests(unittest.TestCase):
    def test_inventory_and_atomic_feed_refresh(self):
        engine = make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        name = "test-" + str(uuid4())
        pkg = Package(name, "1.0-1", "amd64", name, "1.0-1")
        report = RepositoryReport(repositories=[{"id":"test-external","enabled":True,"endpoints":[endpoint("https://packages.example/repo")]}],
            candidates=[candidate(name,"amd64","1.0-2","test-external",True,name,"1.0-2")])
        inv = Inventory(detect_distribution("ID=debian\nVERSION_ID=12"), "x86_64", "6.1", [pkg], report)
        snapshot = None
        try:
            snapshot = save_inventory(engine, name, inv)
            data = {name: {"CVE-2025-1234": {"releases": {"bookworm": {"status":"resolved","fixed_version":"1.0-2"}}}}}
            client = Client(data)
            self.assertEqual(refresh_source(engine, client, name, "https://example.org", debian_rules), 1)
            self.assertEqual(refresh_source(engine, client, name, "https://example.org", debian_rules), 0)
            self.assertEqual(client.headers["If-None-Match"], "test")
            automatic = assess_snapshot(engine, snapshot)["findings"][0]
            self.assertEqual(automatic["status"], "UNKNOWN")
            self.assertEqual(automatic["repository_fix"], "UNKNOWN")
            self.assertEqual(automatic["repository_intelligence"]["status"], "FIX_VERSION_IN_CACHE")
            self.assertEqual(automatic["repository_intelligence"]["matching_candidates"][0]["repository_id"], "test-external")
            result = assess_snapshot(engine, snapshot, {"0": {"origin_verified": True,
                "repository_checked": True, "source_candidate_scope_verified": True,
                "source_candidate_version": "1.0-2"}})
            self.assertEqual(result["findings"][0]["status"], "VULNERABLE")
            self.assertEqual(result["findings"][0]["repository_fix"], "AVAILABLE")
            with self.assertRaises(ValueError):
                refresh_source(engine, Client({}), name, "https://example.org", debian_rules)
            self.assertEqual(assess_snapshot(engine, snapshot)["packages_with_rules"], 1)
            data[name]["CVE-2025-1234"]["releases"]["bookworm"]["fixed_version"] = "0"
            self.assertEqual(refresh_source(engine, client, name, "https://example.org", debian_rules), 1)
            self.assertEqual(assess_snapshot(engine, snapshot, {"0": {"origin_verified": True}})["findings"][0]["status"], "NOT_AFFECTED")
            with engine.connect() as conn:
                self.assertEqual(conn.execute(text("SELECT count(*) FROM linux_feed_snapshots WHERE source=:name"),
                                             {"name": name}).scalar_one(), 2)
        finally:
            with engine.begin() as conn:
                for table in ("linux_package_rules", "linux_feed_state", "linux_feed_snapshots"):
                    conn.execute(text(f"DELETE FROM {table} WHERE source=:name"), {"name": name})
                if snapshot:
                    conn.execute(text("DELETE FROM linux_inventory_packages WHERE snapshot_id=:id"), {"id": snapshot})
                    conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE id=:id"), {"id": snapshot})
            engine.dispose()
