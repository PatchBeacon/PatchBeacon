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
