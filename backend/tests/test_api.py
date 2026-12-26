"""REST integration tests against migrated PostgreSQL and actual Argon2id."""
from pathlib import Path
from uuid import uuid4
import os
import tempfile
import unittest
from fastapi.testclient import TestClient
from sqlalchemy import text
from patchbeacon.api import create_app
from patchbeacon.api_auth import create_user, digest
from patchbeacon.database import make_engine

@unittest.skipUnless(os.environ.get("PATCHBEACON_TEST_DATABASE_URL"),"Requires PostgreSQL")
class APITests(unittest.TestCase):
    def setUp(self):
        self.engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        self.root=tempfile.TemporaryDirectory()
        path=Path(self.root.name)
        (path/"key").write_text("test-only")
        (path/"key").chmod(0o600)
        (path/"known").write_text("test-only")
        (path/"link").symlink_to("/etc/passwd")
        self.name="api-"+uuid4().hex[:12]
        self.admin=self.name+"-admin"
        self.operator=self.name+"-operator"
        self.viewer=self.name+"-viewer"
        self.host=self.name+"-host"
        self.password="test-only-strong-password"
        create_user(self.engine,self.admin,self.password,"admin",bootstrap=True)
        self.client=TestClient(create_app(self.engine,ssh_root=path,policy_root=path))
        self.client.__enter__()
        self.base="/api/v1"
        self.a=self.login(self.admin)
        for name,role in ((self.operator,"operator"),(self.viewer,"viewer")):
            r=self.client.post(self.base+"/users",json=dict(username=name,password=self.password,role=role),headers=self.a)
            self.assertEqual(r.status_code,201,r.text)
        self.o=self.login(self.operator)
        self.v=self.login(self.viewer)

    def tearDown(self):
        self.client.__exit__(None,None,None)
        try:
            with self.engine.begin() as conn:
                conn.execute(text("DELETE FROM managed_hosts WHERE host_key=:h"),{"h":self.host})
                conn.execute(text("DELETE FROM api_users WHERE username LIKE :p"),{"p":self.name+"%"})
                conn.execute(text("DELETE FROM api_audit WHERE actor LIKE :p OR target LIKE :p"),{"p":self.name+"%"})
                conn.execute(text("DELETE FROM api_login_limits WHERE bucket='global' OR bucket LIKE :p"),{"p":"user:"+self.name+"%"})
        finally:
            self.engine.dispose()
            self.root.cleanup()

    def login(self,name,password=None):
        r=self.client.post(self.base+"/auth/login",json=dict(username=name,password=password or self.password))
        self.assertEqual(r.status_code,200,r.text)
        self.assertEqual(r.headers["cache-control"],"no-store")
        return {"Authorization":"Bearer "+r.json()["access_token"]}

    def add_host(self):
        body=dict(hostname="lab.example",username="monitor",identity_file="key",known_hosts="known",
                  cache_only=True,scan_timeout_seconds=120)
        endpoint=self.base+"/hosts/"+self.host
        self.assertEqual(self.client.post(endpoint,json=body,headers=self.o).status_code,403)
        self.assertEqual(self.client.post(endpoint,json=dict(body,identity_file="../key"),headers=self.a).status_code,400)
        self.assertEqual(self.client.post(endpoint,json=dict(body,identity_file="link"),headers=self.a).status_code,400)
        self.assertEqual(self.client.post(endpoint,json=body,headers=self.a).status_code,201)
        return endpoint

    def test_scan_presentation_api_preserves_coverage_and_counts(self):
        from datetime import datetime, timezone
        from patchbeacon.assessment_history import persist_assessment
        from patchbeacon.scan_diagnostics import partial_reasons, display_status
        endpoint=self.add_host()
        sid=None
        try:
            before=self.client.get(self.base+"/overview",headers=self.v).json()
            with self.engine.begin() as conn:
                sid=conn.execute(text("""
                    INSERT INTO linux_inventory_snapshots(host_key,distribution,release,family,architecture,running_kernel,details)
                    VALUES (:h,'ubuntu','26.04','deb','x86_64','7.0','{}'::jsonb) RETURNING id
                """),{"h":self.host}).scalar_one()
                rid=conn.execute(text("""
                    INSERT INTO host_scan_runs(host_key,trigger,status,stage,snapshot_id,settings)
                    VALUES (:h,'manual','RUNNING','assessment',:s,'{}'::jsonb) RETURNING id
                """),dict(h=self.host,s=sid)).scalar_one()
                f=dict(package_ordinal=0,package="openssl",architecture="amd64",cve="CVE-2099-8765",
                    status="UNKNOWN",vendor_source="fixture",reason="unverified_vendor_product_stream",
                    version_match="FIX_IN_PROGRESS")
                report=dict(snapshot_id=sid,assessed_at=datetime.now(timezone.utc).isoformat(),
                    distribution="ubuntu",release="26.04",scope_rule_sources=["osv-ubuntu"],
                    feed_versions=[dict(source="osv-ubuntu",recently_checked=True)],findings=[f],
                    repository_observation=dict(mode="cache_only",issues=[],repositories=[]))
                reasons=partial_reasons(report)
                report.update(partial_reasons=reasons,scan_display_status=display_status("PARTIAL",reasons),
                              known_limitation_rule_observations=1)
                aid=persist_assessment(conn,report,scan_run_id=rid)
                conn.execute(text("UPDATE host_scan_runs SET status='PARTIAL',stage='done',finished_at=now() WHERE id=:r"),{"r":rid})
            host=next(h for h in self.client.get(self.base+"/hosts",headers=self.v).json() if h["host_key"]==self.host)
            self.assertEqual(host["last_status"],"PARTIAL")
            self.assertEqual(host["last_display_status"],"OK_WITH_LIMITATIONS")
            history=self.client.get(endpoint+"/history",headers=self.v).json()["scan_runs"][0]
            self.assertEqual(history["status"],"PARTIAL")
            self.assertEqual(history["display_status"],"OK_WITH_LIMITATIONS")
            self.assertEqual(self.client.get(self.base+"/assessments/"+str(aid),headers=self.v).json()["findings"][0],f)
            after=self.client.get(self.base+"/overview",headers=self.v).json()
            self.assertEqual(after["limited_hosts"],before["limited_hosts"]+1)
            self.assertEqual(after["incomplete_hosts"],before["incomplete_hosts"])
            self.assertEqual(after["unknown_rule_observations"],before["unknown_rule_observations"]+1)
            self.assertEqual(after["unresolved_rule_observations"],before["unresolved_rule_observations"])
        finally:
            if sid is not None:
                with self.engine.begin() as conn:
                    conn.execute(text("DELETE FROM host_assessment_findings WHERE assessment_id IN (SELECT id FROM host_assessments WHERE host_key=:h)"),{"h":self.host})
                    conn.execute(text("DELETE FROM host_assessments WHERE host_key=:h"),{"h":self.host})
                    conn.execute(text("DELETE FROM host_scan_runs WHERE host_key=:h"),{"h":self.host})
                    conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE id=:s"),{"s":sid})

    def test_manual_repository_trust_and_classification(self):
        from patchbeacon.linux_inventory import detect_distribution, Package
        from patchbeacon.ssh_inventory import Inventory
        from patchbeacon.linux_storage import save_inventory
        from patchbeacon.repository_inventory import RepositoryReport, apt_sources, candidate, endpoint
        from patchbeacon.repository_intelligence import RepositoryIntelligence, load_report
        from patchbeacon.package_matching import Rule
        self.add_host()
        distro=detect_distribution("ID=ubuntu\nVERSION_ID=26.04")
        package=Package("openssl","1.0-1","amd64","openssl","1.0-1")
        repos=list(apt_sources("deb http://de.archive.ubuntu.com/ubuntu/ resolute main"))
        repos.append(dict(id="third-party",enabled=True,endpoints=[endpoint("https://example.org/repo")]))
        rid=repos[0]["id"]
        report=RepositoryReport(repositories=repos,candidates=[candidate("openssl","amd64","1.0-2",rid,True,"openssl","1.0-2")])
        inv=Inventory(distro,"x86_64","6.17",[package],report)
        sid=save_inventory(self.engine,self.host,inv)
        route=self.base+"/snapshots/"+str(sid)+"/repositories"
        rule=Rule("CVE-2099-1234","ubuntu","26.04","openssl","source","fixed","1.0-2")
        def result(snapshot):
            with self.engine.connect() as conn:
                return RepositoryIntelligence(distro,load_report(conn,snapshot)).inspect(package,rule)
        try:
            rows=self.client.get(route,headers=self.v).json()["repositories"]
            self.assertEqual(rows[0]["repository_classification"],"distribution")
            self.assertEqual(rows[1]["repository_classification"],"unclassified")
            self.assertEqual(rows[0]["manual_trust"],"trusted")
            self.assertEqual(rows[1]["manual_trust"],"trusted")
            self.assertEqual(rows[0]["manual_trust_source"],"default")
            self.assertIsNone(rows[0]["manual_trust_actor"])
            self.assertNotIn("live_trust_source",rows[0])
            self.assertEqual(result(sid)["status"],"FIX_VERSION_IN_TRUSTED_CACHE")
            self.assertEqual(result(sid)["matching_candidates"][0]["manual_trust_source"],"default")
            for headers in (self.v,self.o):
                self.assertEqual(self.client.put(route+"/0/trust",headers=headers,json={"decision":"untrusted"}).status_code,403)
            r=self.client.put(route+"/0/trust",headers=self.a,json={"decision":"trusted"})
            self.assertEqual(r.status_code,200,r.text)
            self.assertEqual(result(sid)["status"],"FIX_VERSION_IN_MANUALLY_TRUSTED_CACHE")
            self.assertEqual(result(sid)["matching_candidates"][0]["manual_trust"],"trusted")
            sid2=save_inventory(self.engine,self.host,inv)
            route2=self.base+"/snapshots/"+str(sid2)+"/repositories"
            self.assertEqual(result(sid2)["status"],"FIX_VERSION_IN_MANUALLY_TRUSTED_CACHE")
            self.assertEqual(self.client.put(route+"/0/trust",headers=self.a,json={"decision":"untrusted"}).status_code,409)
            self.assertEqual(self.client.put(route2+"/0/trust",headers=self.a,json={"decision":"untrusted"}).status_code,200)
            self.assertEqual(result(sid2)["matching_candidates"],[])
            sid3=save_inventory(self.engine,self.host,inv)
            route3=self.base+"/snapshots/"+str(sid3)+"/repositories"
            self.assertEqual(result(sid3)["matching_candidates"],[])
            self.assertEqual(self.client.put(route3+"/0/trust",headers=self.a,json={"decision":"trusted"}).status_code,200)
            self.assertEqual(result(sid3)["status"],"FIX_VERSION_IN_MANUALLY_TRUSTED_CACHE")
            self.assertEqual(self.client.put(route3+"/0/trust",headers=self.a,json={"decision":"automatic"}).status_code,200)
            self.assertEqual(result(sid3)["status"],"FIX_VERSION_IN_TRUSTED_CACHE")
            with self.engine.connect() as conn:
                self.assertEqual(conn.execute(text("SELECT count(*) FROM api_audit WHERE actor=:a AND action LIKE 'repository_trust_%'"),{"a":self.admin}).scalar_one(),4)
        finally:
            with self.engine.begin() as conn:
                conn.execute(text("DELETE FROM linux_inventory_packages WHERE snapshot_id IN (SELECT id FROM linux_inventory_snapshots WHERE host_key=:h)"),{"h":self.host})
                conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE host_key=:h"),{"h":self.host})

    def test_role_matrix_queue_and_history(self):
        self.assertEqual(self.client.get(self.base+"/hosts").status_code,401)
        self.assertEqual(self.client.get(self.base+"/users",headers=self.v).status_code,403)
        endpoint=self.add_host()
        rows=self.client.get(self.base+"/hosts",headers=self.v).json()
        row=next(r for r in rows if r["host_key"]==self.host)
        self.assertEqual(row["scan_timeout_seconds"],120)
        overview=self.client.get(self.base+"/overview",headers=self.v)
        self.assertEqual(overview.status_code,200)
        self.assertGreaterEqual(overview.json()["never_assessed_hosts"],1)
        self.assertNotIn("identity_file",row)
        self.assertEqual(self.client.post(endpoint+"/scan",headers=self.v).status_code,403)
        for _ in range(2):
            self.assertEqual(self.client.post(endpoint+"/scan",headers=self.o).status_code,202)
        with self.engine.connect() as conn:
            self.assertTrue(conn.execute(text("SELECT scan_requested FROM managed_hosts WHERE host_key=:h"),
                {"h":self.host}).scalar_one())
        self.assertEqual(self.client.patch(endpoint+"/state",json={"enabled":False},headers=self.o).status_code,403)
        self.assertEqual(self.client.patch(endpoint+"/state",json={"enabled":False},headers=self.a).status_code,200)
        self.assertEqual(self.client.post(endpoint+"/scan",headers=self.o).status_code,409)
        with self.engine.connect() as conn:
            self.assertFalse(conn.execute(text("SELECT scan_requested FROM managed_hosts WHERE host_key=:h"),{"h":self.host}).scalar_one())
        self.assertEqual(self.client.get(endpoint+"/history",headers=self.v).status_code,200)
        self.assertEqual(self.client.get(self.base+"/assessments/999999999",headers=self.v).status_code,404)
        self.assertEqual(self.client.get(self.base+"/openapi.json",headers=self.v).status_code,200)
        self.assertEqual(self.client.get(self.base+"/audit",headers=self.v).status_code,403)
        audit=self.client.get(self.base+"/audit",headers=self.a).json()
        self.assertTrue(any(r["action"]=="host.scan.request" for r in audit))
        self.assertTrue(any(r["action"]=="host.create" for r in audit))
        self.assertTrue(any(r["action"]=="host.disable" for r in audit))
        self.assertNotIn(self.password,repr(audit))

    def test_frontend_host_config_and_fleet_findings(self):
        endpoint=self.add_host()
        self.assertEqual(self.client.get(endpoint+"/config",headers=self.v).status_code,403)
        self.assertEqual(self.client.get(endpoint+"/config",headers=self.o).status_code,403)
        r=self.client.get(endpoint+"/config",headers=self.a)
        self.assertEqual(r.status_code,200)
        config=r.json()
        self.assertEqual(config["identity_file"],"key")
        self.assertEqual(config["known_hosts"],"known")
        self.assertNotIn(self.root.name,r.text)
        config["interval_minutes"]=60
        self.assertEqual(self.client.put(endpoint,json=config,headers=self.a).status_code,200)
        self.assertEqual(self.client.get(endpoint+"/config",headers=self.a).json()["interval_minutes"],60)
        with self.engine.begin() as conn:
            conn.execute(text("UPDATE managed_hosts SET identity_file='/etc/passwd' WHERE host_key=:h"),{"h":self.host})
        self.assertEqual(self.client.get(endpoint+"/config",headers=self.a).status_code,409)
        self.assertEqual(self.client.get(self.base+"/configuration/repositories",headers=self.v).status_code,403)
        self.assertEqual(self.client.get(self.base+"/configuration/notifications",headers=self.o).status_code,403)
        self.assertEqual(self.client.get(self.base+"/configuration/repositories",headers=self.a).status_code,200)
        self.assertEqual(self.client.get(self.base+"/configuration/notifications",headers=self.a).status_code,200)
        self.assertEqual(self.client.get(self.base+"/findings").status_code,401)
        self.assertEqual(self.client.get(self.base+"/findings?cve=CVE-2025-1234",headers=self.v).json(),[])
        self.assertEqual(self.client.get(self.base+"/findings?cve=not-a-cve",headers=self.v).status_code,400)

    def test_finding_views_preserve_unresolved_and_conflicting_rows(self):
        from datetime import datetime, timezone
        from patchbeacon.linux_inventory import detect_distribution, Package
        from patchbeacon.ssh_inventory import Inventory
        from patchbeacon.linux_storage import save_inventory
        from patchbeacon.assessment_history import persist_assessment
        self.add_host()
        sid=save_inventory(self.engine,self.host,Inventory(
            detect_distribution("ID=ubuntu\nVERSION_ID=26.04"),"x86_64","6.17",
            [Package("openssl","1.0-1","amd64","openssl","1.0-1")]))
        specs=[("UNKNOWN","FIX_MET"),("UNKNOWN","FIX_NEEDED"),("UNKNOWN","VERSION_UNDETERMINED"),
               ("PATCHED",None),("NOT_AFFECTED",None),("VULNERABLE","FIX_MET"),
               ("UNKNOWN",None),("PATCHED","FIX_NEEDED"),("UNKNOWN","VENDOR_INVESTIGATING"),("UNKNOWN","NO_FIX_AVAILABLE"),("UNKNOWN","FIX_DEFERRED"),("UNKNOWN","FIX_REQUIRES_UBUNTU_PRO"),("UNKNOWN","FIX_NEEDED_UBUNTU_PRO")]
        try:
            findings=[dict(package_ordinal=0,package="openssl",architecture="amd64",
                cve="CVE-2099-"+str(1234000+(0 if i==1 else i)),status=status,
                vendor_source="fixture",version_match=match,fixture=i)
                for i,(status,match) in enumerate(specs)]
            with self.engine.begin() as conn:
                aid=persist_assessment(conn,dict(snapshot_id=sid,assessed_at=datetime.now(timezone.utc).isoformat(),findings=findings))
            for view,expected in (("open",{1,2,5,6,7,8,9,10,11,12}),("actionable",{1,5,7,9,10,11,12}),
                ("unresolved",{2,6,8}),("resolved",{0,3,4}),("all",set(range(13)))):
                params=dict(finding_view=view,limit=100)
                r=self.client.get(self.base+"/findings",params=dict(params,host_key=self.host),headers=self.v)
                self.assertEqual(r.status_code,200,r.text)
                self.assertEqual({x["details"]["fixture"] for x in r.json()},expected)
                r=self.client.get(self.base+"/assessments/"+str(aid),params=params,headers=self.v)
                self.assertEqual(r.status_code,200,r.text)
                self.assertEqual(r.json()["matching_count"],len(expected))
                self.assertEqual({x["fixture"] for x in r.json()["findings"]},expected)
            r=self.client.get(self.base+"/findings",params=dict(version_match="VENDOR_INVESTIGATING",host_key=self.host),headers=self.v)
            self.assertEqual([x["details"]["fixture"] for x in r.json()],[8])
            r=self.client.get(self.base+"/findings",params=dict(version_match="FIX_REQUIRES_UBUNTU_PRO",host_key=self.host),headers=self.v)
            self.assertEqual([x["details"]["fixture"] for x in r.json()],[11])
            r=self.client.get(self.base+"/findings",params=dict(finding_view="open",host_key=self.host,cve="CVE-2099-1234000"),headers=self.v)
            self.assertEqual([x["details"]["fixture"] for x in r.json()],[1])
        finally:
            with self.engine.begin() as conn:
                conn.execute(text("DELETE FROM host_assessment_findings WHERE assessment_id IN (SELECT id FROM host_assessments WHERE host_key=:h)"),{"h":self.host})
                conn.execute(text("DELETE FROM host_assessments WHERE host_key=:h"),{"h":self.host})
                conn.execute(text("DELETE FROM linux_inventory_packages WHERE snapshot_id=:s"),{"s":sid})
                conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE id=:s"),{"s":sid})

    def test_cve_catalog_dates_deduplication_and_permissions(self):
        import json
        from hashlib import sha256
        from sqlalchemy.orm import Session
        from patchbeacon.persistence import store_document
        from test_normalization import example
        cve="CVE-2099-1234567"
        fallback="CVE-2099-1234568"
        undated="CVE-2099-1234569"
        provider="https://example.org/"+self.name
        source=self.name+"-feed"
        try:
            with Session(self.engine) as session,session.begin():
                for revision in ("1","2"):
                    doc=example(revision=revision,tracking_id=self.name)
                    doc.pop("product_tree",None)
                    doc["vulnerabilities"]=[dict(cve=cve,release_date="2026-01-03T01:00:00+02:00",title="Test vulnerability"),dict(cve=fallback)]
                    store_document(session,provider,self.name,provider,json.dumps(doc).encode())
            with self.engine.begin() as conn:
                sid=conn.execute(text("INSERT INTO linux_feed_snapshots(source,url,sha256,compressed_payload) VALUES (:s,:u,:h,:p) RETURNING id"),
                    dict(s=source,u=provider,h=sha256(source.encode()).hexdigest(),p=b"test")).scalar_one()
                conn.execute(text("INSERT INTO linux_feed_state(source,snapshot_id,checked_at) VALUES (:s,:id,now())"),dict(s=source,id=sid))
                for cid in (cve,undated):
                    conn.execute(text("INSERT INTO linux_package_rules(source,snapshot_id,distribution,release,package,cve,package_kind,rule,details) VALUES (:s,:id,'debian','12','test',:c,'source','{}'::jsonb,'{}'::jsonb)"),dict(s=source,id=sid,c=cid))
            route=self.base+"/cves"
            self.assertEqual(self.client.get(route).status_code,401)
            self.assertEqual(self.client.get(route+"?since=invalid",headers=self.v).status_code,422)
            data=self.client.get(route,params=dict(cve=cve,since="2026-01-02"),headers=self.v).json()
            self.assertEqual(data["total"],1)
            row=data["items"][0]
            self.assertEqual(row["release_date"],"2026-01-02")
            self.assertEqual(row["date_kind"],"release")
            self.assertEqual(row["advisory_count"],1)
            self.assertEqual(row["rule_count"],1)
            self.assertEqual(self.client.get(route+"/"+cve+"/links").status_code,401)
            links=self.client.get(route+"/"+cve+"/links",headers=self.v).json()
            self.assertTrue(any(x["url"]=="https://security-tracker.debian.org/tracker/"+cve for x in links))
            self.assertTrue(any(x["kind"]=="advisory" for x in links))
            self.assertEqual(len(row["sources"]),2)
            self.assertEqual(self.client.get(route,params=dict(cve=cve,since="2026-01-03"),headers=self.v).json()["items"],[])
            row=self.client.get(route,params=dict(cve=fallback),headers=self.v).json()["items"][0]
            self.assertEqual(row["date_kind"],"advisory")
            self.assertEqual(row["advisory_date"],"2026-01-01")
            self.assertEqual(self.client.get(route,params=dict(cve=undated,since="2026-01-01"),headers=self.v).json()["items"],[])
            row=self.client.get(route,params=dict(cve=undated,since="2026-01-01",include_undated=True),headers=self.v).json()["items"][0]
            self.assertEqual(row["date_kind"],"unknown")
            self.assertIsNone(row["effective_date"])
            page=self.client.get(route,params=dict(limit=1),headers=self.v).json()
            self.assertEqual(len(page["items"]),1)
            self.assertTrue(page["has_more"])
            self.assertGreaterEqual(page["total"],3)
            with self.engine.connect() as conn:
                self.assertIsNone(conn.execute(text("SELECT patchbeacon_feed_date('2026-02-31')")).scalar_one())
        finally:
            with self.engine.begin() as conn:
                conn.execute(text("DELETE FROM linux_package_rules WHERE source=:s"),{"s":source})
                conn.execute(text("DELETE FROM linux_feed_state WHERE source=:s"),{"s":source})
                conn.execute(text("DELETE FROM linux_feed_snapshots WHERE source=:s"),{"s":source})
                conn.execute(text("DELETE FROM revision_vulnerabilities WHERE revision_id IN (SELECT r.id FROM advisory_revisions r JOIN advisories a ON a.id=r.advisory_id JOIN providers p ON p.id=a.provider_id WHERE p.metadata_url=:p)"),{"p":provider})
                conn.execute(text("DELETE FROM advisory_revisions WHERE advisory_id IN (SELECT a.id FROM advisories a JOIN providers p ON p.id=a.provider_id WHERE p.metadata_url=:p)"),{"p":provider})
                conn.execute(text("DELETE FROM advisories WHERE provider_id IN (SELECT id FROM providers WHERE metadata_url=:p)"),{"p":provider})
                conn.execute(text("DELETE FROM providers WHERE metadata_url=:p"),{"p":provider})

    def test_password_host_create_edit_and_no_secret_disclosure(self):
        from unittest.mock import patch
        from cryptography.fernet import Fernet
        from patchbeacon import ssh_password
        from patchbeacon.managed_hosts import HostConfig
        key=Path(self.root.name)/"credential-key"
        key.write_bytes(Fernet.generate_key())
        key.chmod(0o600)
        body=dict(hostname="lab.example",username="monitor",auth_method="password",
            host_fingerprint="SHA256:"+"A"*43,ssh_password="test-ssh-secret",cache_only=True)
        route=self.base+"/hosts/"+self.host
        with patch.object(ssh_password,"KEY_PATH",key):
            self.assertEqual(self.client.post(route,headers=self.v,json=body).status_code,403)
            self.assertEqual(self.client.post(route,headers=self.a,json=body).status_code,201)
            config=self.client.get(route+"/config",headers=self.a).json()
            self.assertEqual(config["auth_method"],"password")
            self.assertNotIn("ssh_password",config)
            self.assertNotIn("password_ciphertext",config)
            self.assertIsNone(config["identity_file"])
            with self.engine.connect() as conn:
                row=conn.execute(text("SELECT * FROM managed_hosts WHERE host_key=:h"),{"h":self.host}).mappings().one()
            original=row["password_ciphertext"]
            self.assertNotIn(body["ssh_password"],original)
            host=HostConfig(**{k:row[k] for k in HostConfig.__dataclass_fields__})
            self.assertEqual(host.target().password,body["ssh_password"])
            self.assertNotIn(body["ssh_password"],repr(host.target()))
            del body["ssh_password"]
            body["interval_minutes"]=60
            self.assertEqual(self.client.put(route,headers=self.a,json=body).status_code,200)
            body["hostname"]="other.example"
            self.assertEqual(self.client.put(route,headers=self.a,json=body).status_code,400)
            with self.engine.connect() as conn:
                self.assertEqual(conn.execute(text("SELECT password_ciphertext FROM managed_hosts WHERE host_key=:h"),{"h":self.host}).scalar_one(),original)
            key_body=dict(hostname="lab.example",username="monitor",identity_file="key",known_hosts="known")
            self.assertEqual(self.client.put(route,headers=self.a,json=key_body).status_code,200)
            with self.engine.connect() as conn:
                self.assertIsNone(conn.execute(text("SELECT password_ciphertext FROM managed_hosts WHERE host_key=:h"),{"h":self.host}).scalar_one())

    def test_initial_password_requires_replacement(self):
        with self.engine.begin() as conn:
            conn.execute(text("UPDATE api_users SET must_change_password=true WHERE username=:u"),{"u":self.admin})
        self.assertTrue(self.client.get(self.base+"/auth/me",headers=self.a).json()["must_change_password"])
        for path in ("/hosts","/overview","/users","/audit","/configuration/repositories","/openapi.json"):
            self.assertEqual(self.client.get(self.base+path,headers=self.a).status_code,403)
        for new,code,status in (("Administrator","password_default",400),
                (self.password,"password_unchanged",400),("short","password_invalid",422)):
            response=self.client.post(self.base+"/auth/password",headers=self.a,
                json=dict(old_password=self.password,new_password=new))
            self.assertEqual(response.status_code,status)
            self.assertEqual(response.json()["code"],code)
            self.assertNotIn(self.password,response.text)
        self.assertEqual(self.client.post(self.base+"/auth/password",headers=self.a,
            json=dict(old_password=self.password,new_password="new-test-password-only")).status_code,200)
        self.assertEqual(self.client.get(self.base+"/auth/me",headers=self.a).status_code,401)
        fresh=self.login(self.admin,"new-test-password-only")
        self.assertFalse(self.client.get(self.base+"/auth/me",headers=fresh).json()["must_change_password"])
        self.assertEqual(self.client.get(self.base+"/hosts",headers=fresh).status_code,200)

    def test_session_hash_revocation_expiry_and_last_admin(self):
        token=self.v["Authorization"].split()[1]
        with self.engine.connect() as conn:
            row=conn.execute(text("SELECT token_hash FROM api_sessions WHERE username=:u"),{"u":self.viewer}).scalar_one()
            self.assertEqual(row,digest(token))
            stored=conn.execute(text("SELECT password_hash FROM api_users WHERE username=:u"),{"u":self.viewer}).scalar_one()
            self.assertTrue(stored.startswith("$argon2id$"))
            self.assertNotIn(self.password,stored)
        self.assertEqual(self.client.patch(self.base+"/users/"+self.admin,json={"role":"viewer"},headers=self.a).status_code,409)
        self.assertEqual(self.client.patch(self.base+"/users/"+self.viewer,json={"role":"operator"},headers=self.a).status_code,200)
        self.assertEqual(self.client.get(self.base+"/auth/me",headers=self.v).status_code,401)
        fresh=self.login(self.viewer)
        self.assertEqual(self.client.get(self.base+"/auth/me",headers=fresh).json()["role"],"operator")
        with self.engine.begin() as conn:
            conn.execute(text("UPDATE api_sessions SET expires_at=now()-interval '1 second' WHERE username=:u"),{"u":self.viewer})
        self.assertEqual(self.client.get(self.base+"/auth/me",headers=fresh).status_code,401)
        self.assertEqual(self.client.post(self.base+"/auth/logout",headers=self.o).status_code,200)
        self.assertEqual(self.client.get(self.base+"/auth/me",headers=self.o).status_code,401)
        self.assertEqual(self.client.post(self.base+"/auth/password",headers=self.a,
            json=dict(old_password=self.password,new_password="new-test-password-only")).status_code,200)
        self.assertEqual(self.client.get(self.base+"/auth/me",headers=self.a).status_code,401)
        self.login(self.admin,"new-test-password-only")

    def test_validation_and_login_limit(self):
        for i in range(5):
            r=self.client.post(self.base+"/auth/login",json=dict(username=self.viewer,password="wrong-password"))
            self.assertEqual(r.status_code,401)
        r=self.client.post(self.base+"/auth/login",json=dict(username=self.viewer,password=self.password))
        self.assertEqual(r.status_code,401)
        r=self.client.post(self.base+"/auth/login",json=dict(username=self.viewer,password="do-not-echo",unexpected=True))
        self.assertEqual(r.status_code,422)
        self.assertNotIn("do-not-echo",r.text)
        self.assertEqual(self.client.post(self.base+"/auth/login",content=b"x"*33000).status_code,413)
        self.assertEqual(self.client.get(self.base+"/health").status_code,200)
