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
            self.assertEqual(automatic["repository_intelligence"]["status"], "FIX_VERSION_IN_TRUSTED_CACHE")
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

    def test_scoped_refresh_add_release_without_changed_archive_and_prune(self):
        from patchbeacon.feed_scope import host_releases,required_scopes,source_scopes,prune_rules,rule_needed
        from patchbeacon.linux_sources import SourceRule
        from patchbeacon.package_matching import Rule
        engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        prefix="scope-"+str(uuid4())
        source=prefix
        h26,h24,unknown,unregistered=(prefix+"-"+s for s in ("26","24","unknown","unregistered"))
        hosts=(h26,h24,unknown,unregistered)
        def add_host(key,enabled=True):
            with engine.begin() as conn:
                conn.execute(text("""
                    INSERT INTO managed_hosts(host_key,hostname,username,identity_file,known_hosts,enabled,port,interval_minutes)
                    VALUES (:key,'example.org','monitor','fixture','fixture',:enabled,22,30)
                """),dict(key=key,enabled=enabled))
        def inv(key,release):
            return save_inventory(engine,key,Inventory(detect_distribution("ID=ubuntu\nVERSION_ID="+release),
                "x86_64","6.17",[]))
        def parse(data):
            for release in data["releases"]:
                yield SourceRule(Rule("CVE-2099-1234","ubuntu",release,"openssl","source","fixed","2"),{})
        def releases():
            with engine.connect() as conn:
                return conn.execute(text("SELECT release FROM linux_package_rules WHERE source=:s ORDER BY release"),{"s":source}).scalars().all()
        def filter_state():
            with engine.connect() as conn:
                return conn.execute(text("SELECT scope_filter FROM linux_feed_state WHERE source=:s"),{"s":source}).scalar_one()
        try:
            add_host(h26)
            add_host(unknown)
            inv(h26,"26.04")
            inv(unregistered,"22.04")
            with engine.connect() as conn:
                scopes=required_scopes(host_releases(conn))
            self.assertIn(("ubuntu","26.04"),scopes)
            self.assertEqual(source_scopes("osv-ubuntu",{("ubuntu","26.04")}),{("ubuntu","26.04")})
            self.assertFalse(source_scopes("osv-rhel",{("ubuntu","26.04")}))
            self.assertTrue(rule_needed(Rule("CVE-2099-1234","rhel","9","x","binary","fixed","2",release_scope="major"),{("rhel","9.5")}))
            self.assertFalse(rule_needed(Rule("CVE-2099-1234","rhel","9","x","binary","fixed","2"),{("rhel","9.5")}))
            client=Client({"releases":["22.04","24.04","26.04"]})
            url="https://example.org"
            self.assertEqual(refresh_source(engine,client,source,url,parse,scopes=set()),0)
            self.assertEqual(refresh_source(engine,client,source,url,parse,scopes={("ubuntu","26.04")}),1)
            self.assertEqual(releases(),["26.04"])
            self.assertEqual(refresh_source(engine,client,source,url,parse,scopes={("ubuntu","26.04")}),0)
            self.assertIn("If-None-Match",client.headers)
            add_host(h24,False)
            inv(h24,"24.04")
            with engine.connect() as conn:
                own_hosts=[h for h in host_releases(conn) if h["host_key"].startswith(prefix)]
                scopes=required_scopes(own_hosts)
            self.assertEqual(scopes,{("ubuntu","26.04"),("ubuntu","24.04")})
            self.assertEqual(refresh_source(engine,client,source,url,parse,scopes=scopes),1)
            self.assertNotIn("If-None-Match",client.headers)
            self.assertEqual(releases(),["24.04","26.04"])
            self.assertEqual(filter_state(),[["ubuntu","24.04"],["ubuntu","26.04"]])
            # A release upgrade changes the latest scope, not the historical inventory.
            inv(h24,"26.04")
            preview=prune_rules(engine)
            self.assertTrue(any(r["source"]==source and r["release"]=="24.04" for r in preview["removable"]))
            self.assertEqual(releases(),["24.04","26.04"])
            result=prune_rules(engine,apply=True)
            self.assertGreaterEqual(result["deleted"],1)
            self.assertEqual(releases(),["26.04"])
            self.assertIsNone(filter_state())
            with engine.connect() as conn:
                self.assertEqual(conn.execute(text("SELECT count(*) FROM linux_inventory_snapshots WHERE host_key=:h"),{"h":h24}).scalar_one(),2)
                self.assertEqual(conn.execute(text("SELECT count(*) FROM linux_feed_snapshots WHERE source=:s"),{"s":source}).scalar_one(),1)
            # If a new host needs the pruned version, the same archive must restore it.
            self.assertEqual(refresh_source(engine,client,source,url,parse,scopes=scopes),1)
            self.assertEqual(releases(),["24.04","26.04"])
        finally:
            with engine.begin() as conn:
                for table in ("linux_package_rules","linux_feed_state","linux_feed_snapshots"):
                    conn.execute(text(f"DELETE FROM {table} WHERE source=:s"),{"s":source})
                conn.execute(text("DELETE FROM managed_hosts WHERE host_key=ANY(:hosts)"),{"hosts":list(hosts)})
                conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE host_key=ANY(:hosts)"),{"hosts":list(hosts)})
            engine.dispose()

    def test_vex_overlay_exact_version_and_freshness(self):
        from patchbeacon.ubuntu_vex import record_rules
        from patchbeacon.osv_sources import record_rules as osv_rules
        from test_ubuntu_vex import record,osv_record,VERSION
        engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        name="vex-test-"+str(uuid4())
        sources=(name,"vex-ubuntu")
        snapshots=[]
        try:
            self.assertEqual(refresh_source(engine,Client(osv_record()),name,"https://example.org/osv",
                lambda d:osv_rules(d,"ubuntu")),1)
            self.assertEqual(refresh_source(engine,Client(record()),"vex-ubuntu","https://example.org/vex",
                record_rules,scopes={("ubuntu","26.04")}),1)
            for version,expected in ((VERSION,"VENDOR_INVESTIGATING"),("1.0-1","VENDOR_STATUS_UNCLEAR")):
                sid=save_inventory(engine,name,Inventory(detect_distribution("ID=ubuntu\nVERSION_ID=26.04"),
                    "x86_64","6.17",[Package("amd64-microcode",version,"amd64","amd64-microcode",version)]))
                snapshots.append(sid)
                findings=assess_snapshot(engine,sid)["findings"]
                self.assertEqual(len(findings),1)
                self.assertEqual(findings[0]["version_match"],expected)
                self.assertEqual(findings[0]["status"],"UNKNOWN")
                self.assertEqual(bool(findings[0]["vendor_status_evidence"]),version==VERSION)
            with engine.begin() as conn:
                conn.execute(text("UPDATE linux_feed_state SET checked_at=now()-interval '2 days' WHERE source='vex-ubuntu'"))
            self.assertEqual(assess_snapshot(engine,snapshots[0])["findings"][0]["version_match"],"VENDOR_STATUS_UNCLEAR")
        finally:
            with engine.begin() as conn:
                for table in ("linux_package_rules","linux_feed_state","linux_feed_snapshots"):
                    conn.execute(text(f"DELETE FROM {table} WHERE source=ANY(:sources)"),{"sources":list(sources)})
                conn.execute(text("DELETE FROM linux_inventory_packages WHERE snapshot_id=ANY(:ids)"),{"ids":snapshots})
                conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE id=ANY(:ids)"),{"ids":snapshots})
            engine.dispose()

    def test_ubuntu_pro_assessment_channel_and_counts(self):
        from test_ubuntu_channels import fixture,RECORD,FIXED
        from patchbeacon.osv_sources import record_rules
        from patchbeacon.repository_inventory import apt_sources
        engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        name="pro-test-"+str(uuid4())
        distro,package,_=fixture()
        snapshots=[]
        try:
            self.assertEqual(refresh_source(engine,Client(RECORD),name,"https://example.org/osv",
                lambda d:record_rules(d,"ubuntu")),1)
            for url,suite,expected in (
                ("https://archive.ubuntu.com/ubuntu","resolute-updates","FIX_REQUIRES_UBUNTU_PRO"),
                ("https://esm.ubuntu.com/apps/ubuntu","resolute-apps-security","FIX_NEEDED_UBUNTU_PRO")):
                repo=next(apt_sources(f"deb {url} {suite} main"))
                report=RepositoryReport(repositories=[repo],candidates=[
                    candidate(package.name,"all",FIXED,repo["id"],True,"python-pip",FIXED)])
                sid=save_inventory(engine,name,Inventory(distro,"x86_64","6.17",[package],report))
                snapshots.append(sid)
                result=assess_snapshot(engine,sid)
                self.assertEqual(len(result["findings"]),1)
                f=result["findings"][0]
                self.assertEqual(f["version_match"],expected)
                self.assertEqual(f["fix_channel"],"UBUNTU_ESM_APPS")
                self.assertEqual(f["status"],"UNKNOWN")
                self.assertEqual(result["fix_needed_cves"],1)
                self.assertEqual(result["pro_fix_needed_cves"],1)
        finally:
            with engine.begin() as conn:
                for table in ("linux_package_rules","linux_feed_state","linux_feed_snapshots"):
                    conn.execute(text(f"DELETE FROM {table} WHERE source=:name"),{"name":name})
                conn.execute(text("DELETE FROM linux_inventory_packages WHERE snapshot_id=ANY(:ids)"),{"ids":snapshots})
                conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE id=ANY(:ids)"),{"ids":snapshots})
            engine.dispose()

    def test_ubuntu_work_in_progress_exact_and_reference_version(self):
        from patchbeacon.ubuntu_vex import record_rules
        from patchbeacon.osv_sources import record_rules as osv_rules
        cve="CVE-2026-139137"
        version="7.0.0-56.56"
        product="pkg:deb/ubuntu/linux@"+version+"?arch=source&distro=resolute"
        osv={"id":"UBUNTU-"+cve,"affected":[{"package":{"ecosystem":"Ubuntu:26.04:LTS",
            "name":"linux","purl":product},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}
        vex={"@id":"https://example.org/"+cve,"author":"Canonical Ltd.","statements":[{
            "vulnerability":{"name":cve},"status":"affected",
            "action_statement":"This package (for the given release) is vulnerable to the CVE, needs fixing, and it is being actively worked on.",
            "products":[{"@id":product}]}]}
        engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        name="wip-test-"+str(uuid4())
        sources=("osv-ubuntu","vex-ubuntu")
        snapshots=[]
        try:
            self.assertEqual(refresh_source(engine,Client(osv),sources[0],"https://example.org/osv",
                lambda d:osv_rules(d,"ubuntu")),1)
            self.assertEqual(refresh_source(engine,Client(vex),sources[1],"https://example.org/vex",record_rules,
                scopes={("ubuntu","26.04")}),1)
            for installed,scope in ((version,"installed_version"),("7.0.0-53.53","vendor_reference_version")):
                sid=save_inventory(engine,name,Inventory(detect_distribution("ID=ubuntu\nVERSION_ID=26.04"),
                    "x86_64",installed,[Package("linux-image-unsigned-7.0.0-generic",installed,"amd64","linux",installed)]))
                snapshots.append(sid)
                findings=assess_snapshot(engine,sid)["findings"]
                self.assertEqual(len(findings),1)
                f=findings[0]
                self.assertEqual(f["version_match"],"FIX_IN_PROGRESS")
                self.assertEqual(f["vendor_status_scope"],scope)
                self.assertEqual(f["status"],"UNKNOWN")
                self.assertIsNone(f["fixed_version"])
                self.assertEqual(f["repository_intelligence"]["matching_candidates"],[])
                if scope=="vendor_reference_version":
                    self.assertEqual(f["version_match_reason"],"vendor_status_reference_version")
            # A different publisher channel cannot supply the WIP state.
            with engine.begin() as conn:
                conn.execute(text("UPDATE linux_package_rules SET details=jsonb_set(details,'{product}',to_jsonb(CAST(:p AS text))) WHERE source='vex-ubuntu'"),{"p":product.replace("resolute","esm-apps/resolute")})
            self.assertEqual(assess_snapshot(engine,snapshots[1])["findings"][0]["version_match"],"VENDOR_STATUS_UNCLEAR")
            with engine.begin() as conn:
                conn.execute(text("UPDATE linux_feed_state SET checked_at=now()-interval '2 days' WHERE source='vex-ubuntu'"))
            self.assertEqual(assess_snapshot(engine,snapshots[0])["findings"][0]["version_match"],"VENDOR_STATUS_UNCLEAR")
        finally:
            with engine.begin() as conn:
                for table in ("linux_package_rules","linux_feed_state","linux_feed_snapshots"):
                    conn.execute(text(f"DELETE FROM {table} WHERE source=ANY(:sources)"),{"sources":list(sources)})
                conn.execute(text("DELETE FROM linux_inventory_packages WHERE snapshot_id=ANY(:ids)"),{"ids":snapshots})
                conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE id=ANY(:ids)"),{"ids":snapshots})
            engine.dispose()

    def test_ubuntu_needs_evaluation_exact_reference_and_missing_feed(self):
        from patchbeacon.ubuntu_vex import record_rules
        from patchbeacon.osv_sources import record_rules as osv_rules
        cve="CVE-2026-40668"
        version="3.20251202.1ubuntu2"
        product="pkg:deb/ubuntu/amd64-microcode@"+version+"?arch=source&distro=resolute"
        osv={"id":"UBUNTU-"+cve,"affected":[{"package":{"ecosystem":"Ubuntu:26.04:LTS",
            "name":"amd64-microcode","purl":product},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}
        vex={"@id":"https://example.org/"+cve,"author":"Canonical Ltd.","statements":[{
            "vulnerability":{"name":cve},"status":"under_investigation",
            "status_notes":"Ubuntu Security Team classified this CVE as of Medium priority.",
            "products":[{"@id":product}]}]}
        engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        name="triage-test-"+str(uuid4())
        sources=("osv-ubuntu","vex-ubuntu")
        snapshots=[]
        try:
            self.assertEqual(refresh_source(engine,Client(osv),sources[0],"https://example.org/osv",
                lambda d:osv_rules(d,"ubuntu")),1)
            for installed in (version,"3.20251202.1ubuntu1"):
                snapshots.append(save_inventory(engine,name,Inventory(detect_distribution("ID=ubuntu\nVERSION_ID=26.04"),
                    "x86_64","6.17",[Package("amd64-microcode",installed,"amd64","amd64-microcode",installed)])))
            f=assess_snapshot(engine,snapshots[0])["findings"][0]
            self.assertEqual(f["version_match_reason"],"vendor_vex_feed_missing")
            self.assertEqual(refresh_source(engine,Client(vex),sources[1],"https://example.org/vex",record_rules,
                scopes={("ubuntu","26.04")}),1)
            for sid,scope in zip(snapshots,("installed_version","vendor_reference_version")):
                f=assess_snapshot(engine,sid)["findings"][0]
                self.assertEqual(f["version_match"],"VENDOR_INVESTIGATING")
                self.assertEqual(f["vendor_status_scope"],scope)
                self.assertEqual(f["status"],"UNKNOWN")
                self.assertIsNone(f["fixed_version"])
                if scope=="vendor_reference_version":
                    self.assertEqual(f["version_match_reason"],"vendor_status_reference_version")
            # No status can be borrowed from another channel.
            with engine.begin() as conn:
                conn.execute(text("UPDATE linux_package_rules SET details=jsonb_set(details,'{product}',to_jsonb(CAST(:p AS text))) WHERE source='vex-ubuntu'"),{"p":product.replace("resolute","esm-apps/resolute")})
            self.assertEqual(assess_snapshot(engine,snapshots[1])["findings"][0]["version_match_reason"],"vendor_vex_no_matching_statement")
            with engine.begin() as conn:
                conn.execute(text("UPDATE linux_feed_state SET checked_at=now()-interval '2 days' WHERE source='vex-ubuntu'"))
            self.assertEqual(assess_snapshot(engine,snapshots[0])["findings"][0]["version_match_reason"],"vendor_vex_feed_stale")
        finally:
            with engine.begin() as conn:
                for table in ("linux_package_rules","linux_feed_state","linux_feed_snapshots"):
                    conn.execute(text(f"DELETE FROM {table} WHERE source=ANY(:sources)"),{"sources":list(sources)})
                conn.execute(text("DELETE FROM linux_inventory_packages WHERE snapshot_id=ANY(:ids)"),{"ids":snapshots})
                conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE id=ANY(:ids)"),{"ids":snapshots})
            engine.dispose()

    def test_incremental_projection_and_archive_policy(self):
        from types import SimpleNamespace
        from patchbeacon.storage_policy import prune_storage,storage_report
        engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        source="delta-"+str(uuid4())
        snapshot=None
        url="https://example.org"
        def data(version,extra=False):
            out={"openssl":{"CVE-2099-1111":{"releases":{"bookworm":{"status":"resolved","fixed_version":version}}},
                            "CVE-2099-1112":{"releases":{"bookworm":{"status":"resolved","fixed_version":"2"}}}}}
            if extra:
                out["openssl"]["CVE-2099-1113"]={"releases":{"bookworm":{"status":"resolved","fixed_version":"3"}}}
            return out
        def rows():
            with engine.connect() as conn:
                return {r["cve"]:dict(r) for r in conn.execute(text("SELECT id,cve,snapshot_id FROM linux_package_rules WHERE source=:s"),{"s":source}).mappings()}
        try:
            settings=SimpleNamespace(retain_linux_feed_payloads=True,storage_min_free_mib=0,storage_min_free_percent=0)
            self.assertEqual(refresh_source(engine,Client(data("1")),source,url,debian_rules,settings=settings),2)
            old=rows()
            self.assertEqual(refresh_source(engine,Client(data("4",True)),source,url,debian_rules),2)
            new=rows()
            self.assertEqual(old["CVE-2099-1112"],new["CVE-2099-1112"])
            self.assertNotEqual(old["CVE-2099-1111"]["id"],new["CVE-2099-1111"]["id"])
            snapshot=save_inventory(engine,source,Inventory(detect_distribution("ID=debian\nVERSION_ID=12"),"x86_64","6.1",[Package("openssl","1","amd64","openssl","1")]))
            findings={f["cve"]:f for f in assess_snapshot(engine,snapshot)["findings"]}
            self.assertEqual(len(findings),3)
            self.assertEqual(findings["CVE-2099-1112"]["rule_id"],old["CVE-2099-1112"]["id"])
            self.assertEqual(findings["CVE-2099-1112"]["feed_snapshot_id"],new["CVE-2099-1111"]["snapshot_id"])
            with engine.connect() as conn:
                payloads=conn.execute(text("SELECT compressed_payload IS NOT NULL FROM linux_feed_snapshots WHERE source=:s ORDER BY id"),{"s":source}).scalars().all()
                self.assertEqual(payloads,[True,False])
                self.assertEqual(conn.execute(text("SELECT count(*) FROM linux_package_rules r JOIN linux_feed_state s ON s.source=r.source WHERE r.source=:s"),{"s":source}).scalar_one(),3)
            preview=prune_storage(engine)
            self.assertGreaterEqual(preview["obsolete_feed_payloads"]["payloads"],1)
            prune_storage(engine,apply=True)
            with engine.connect() as conn:
                self.assertEqual(conn.execute(text("SELECT count(*) FROM linux_feed_snapshots WHERE source=:s"),{"s":source}).scalar_one(),2)
                self.assertEqual(conn.execute(text("SELECT count(compressed_payload) FROM linux_feed_snapshots WHERE source=:s"),{"s":source}).scalar_one(),0)
            self.assertEqual(rows(),new)
            report=storage_report(engine,settings)
            self.assertGreater(report["database_bytes"],0)
            self.assertTrue(report["filesystems"])
            # Removal of a rule does not rewrite either retained rule.
            delta=data("4",True)
            del delta["openssl"]["CVE-2099-1111"]
            self.assertEqual(refresh_source(engine,Client(delta),source,url,debian_rules),0)
            self.assertEqual(rows(),{k:v for k,v in new.items() if k!="CVE-2099-1111"})
        finally:
            with engine.begin() as conn:
                if snapshot is not None:
                    conn.execute(text("DELETE FROM linux_inventory_packages WHERE snapshot_id=:id"),{"id":snapshot})
                    conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE id=:id"),{"id":snapshot})
                for table in ("linux_package_rules","linux_feed_state","linux_feed_snapshots"):
                    conn.execute(text(f"DELETE FROM {table} WHERE source=:s"),{"s":source})
            engine.dispose()
