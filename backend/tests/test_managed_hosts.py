"""Managed-host integration tests on a real migrated PostgreSQL instance."""
from dataclasses import replace
from datetime import datetime, timezone, timedelta
from pathlib import Path
from types import SimpleNamespace
import os
import tempfile
import subprocess
import sys
import time
from patchbeacon.config import Settings
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
import unittest
from unittest.mock import patch
from uuid import uuid4
import httpx
from sqlalchemy import text
from patchbeacon.database import make_engine
from patchbeacon.managed_hosts import (HostConfig, register_host, set_enabled, list_hosts,
    scan_hosts, scheduler_lock, SchedulerBusy, claim, scan_status, host_lock_id, run_with_deadline)
from patchbeacon.assessment_history import history, assessment_details, assess_and_store, cve_history
from patchbeacon.linux_inventory import detect_distribution, Package
from patchbeacon.ssh_inventory import Inventory
from patchbeacon.repository_inventory import RepositoryReport
from patchbeacon.linux_sources import debian_rules
from patchbeacon.linux_storage import refresh_source

class Client:
    def __init__(self,data):
        self.data=data
    def get(self,url,*,headers,max_bytes):
        return httpx.Response(200,json=self.data,request=httpx.Request("GET",url))

class HostValidationTests(unittest.TestCase):
    def test_partial_coverage_requires_release_rules_and_approved_live_sources(self):
        report=dict(distribution="debian",release="12",findings=[],scope_rule_sources=[],
            feed_versions=[dict(source="debian",recently_checked=True)],
            repository_observation=dict(mode="cache_only",issues=[],repositories=[]))
        self.assertEqual(scan_status(report),"PARTIAL")
        report["scope_rule_sources"]=["debian"]
        self.assertEqual(scan_status(report),"COMPLETED")
        report["repository_observation"]=dict(mode="cache_and_live",issues=[],
            repositories=[dict(enabled=True,live_index_status="NO_APPROVED_POLICY")])
        self.assertEqual(scan_status(report),"PARTIAL")

    def test_partial_reasons_include_precise_conditions(self):
        from patchbeacon.scan_diagnostics import partial_reasons, saved_reasons
        report=dict(distribution="ubuntu",release="26.04",scope_rule_sources=["osv-ubuntu"],
            feed_versions=[dict(source="osv-ubuntu",recently_checked=False,checked_at="2026-01-01")],
            findings=[dict(status="UNKNOWN",reason="origin_unverified")],
            repository_observation=dict(mode="cache_and_live",issues=["apt_failed"],repositories=[
                dict(id="test",enabled=True,kind="deb",live_index_status="NO_APPROVED_POLICY"),
                dict(id="source",enabled=True,kind="deb-src")]))
        reasons=partial_reasons(report)
        self.assertEqual({r["code"] for r in reasons},{"feed_stale","unknown_findings","repository_issues","repository_unverified"})
        self.assertEqual(next(r for r in reasons if r["code"]=="repository_unverified")["count"],1)
        self.assertEqual(saved_reasons("PARTIAL",dict(report,partial_reasons=reasons),{}),reasons)
        self.assertEqual(saved_reasons("PARTIAL",None,{}),[dict(code="historical_details_missing")])
        self.assertEqual(saved_reasons("COMPLETED",report,{}),[])

    def test_deadline_kills_local_process_group(self):
        with tempfile.TemporaryDirectory() as temp:
            marker=Path(temp)/"survived"
            ready=Path(temp)/"ready"
            code=("import subprocess,sys,time; from pathlib import Path; "
                  "subprocess.Popen([sys.executable,'-c',"
                  "'import time,sys; from pathlib import Path; time.sleep(2); Path(sys.argv[1]).touch()',sys.argv[1]]); "
                  "Path(sys.argv[2]).touch(); time.sleep(30)")
            start=time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                run_with_deadline([sys.executable,"-c",code,str(marker),str(ready)],b"",0.8)
            self.assertLess(time.monotonic()-start,2)
            self.assertTrue(ready.exists())
            time.sleep(2.1)
            self.assertFalse(marker.exists(),"Descendant escaped process-group timeout")

    def test_invalid_configuration(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"key"
            path.write_text("test-only")
            path.chmod(0o600)
            host=HostConfig("server-01","lab.example","monitor",str(path),str(path))
            host.validate()
            for change in (dict(username="root"),dict(hostname="-oProxyCommand=x"),dict(host_key="../x"),
                           dict(interval_minutes=0),dict(port=65536),dict(verify_installed=1001),dict(scan_timeout_seconds=29),
                           dict(cache_only=True,live_policy=str(path)),dict(identity_file="/tmp/%h"),
                           dict(upstream_release="9")):
                with self.subTest(change=change),self.assertRaises(ValueError):
                    replace(host,**change).validate()
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                host.validate()

@unittest.skipUnless(os.environ.get("PATCHBEACON_TEST_DATABASE_URL"),"Requires PostgreSQL")
class ManagedTests(unittest.TestCase):
    def setUp(self):
        self.engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        self.temp=tempfile.TemporaryDirectory()
        path=Path(self.temp.name)/"key"
        path.write_text("test-only")
        path.chmod(0o600)
        self.name="test-"+str(uuid4())
        self.host=HostConfig(self.name,"lab.example","monitor",str(path),str(path),cache_only=True)
        self.settings=SimpleNamespace(timeout_seconds=2,requests_per_second=5)
        self.inventory=Inventory(detect_distribution("ID=debian\nVERSION_ID=12"),"x86_64","6.1",
            [Package(self.name,"1.0-1","amd64",self.name,"1.0-1")],RepositoryReport())
        register_host(self.engine,self.host)
        self.other=None

    def tearDown(self):
        try:
            with self.engine.begin() as conn:
                for host_key in [self.name]+([self.other] if self.other else []):
                    self.cleanup_host(conn,host_key)
        finally:
            self.engine.dispose()
            self.temp.cleanup()

    def cleanup_host(self,conn,host_key):
                params={"host":host_key}
                conn.execute(text("""DELETE FROM host_assessment_findings WHERE assessment_id IN
                    (SELECT id FROM host_assessments WHERE host_key=:host)"""),params)
                conn.execute(text("DELETE FROM host_assessments WHERE host_key=:host"),params)
                conn.execute(text("DELETE FROM host_scan_runs WHERE host_key=:host"),params)
                conn.execute(text("""DELETE FROM linux_inventory_packages WHERE snapshot_id IN
                    (SELECT id FROM linux_inventory_snapshots WHERE host_key=:host)"""),params)
                conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE host_key=:host"),params)
                conn.execute(text("DELETE FROM managed_hosts WHERE host_key=:host"),params)
                for table in ("linux_package_rules","linux_feed_state","linux_feed_snapshots"):
                    conn.execute(text(f"DELETE FROM {table} WHERE source=:host"),params)

    def collector(self,host,settings):
        self.assertEqual(host.host_key,self.name)
        return self.inventory

    def due(self):
        with self.engine.begin() as conn:
            conn.execute(text("UPDATE managed_hosts SET next_scan_at=now() WHERE host_key=:host"),{"host":self.name})

    def test_queued_scan_storage_failure_is_recorded(self):
        from patchbeacon.storage_policy import StorageLimitReached
        with self.engine.begin() as conn:
            conn.execute(text("UPDATE managed_hosts SET scan_requested=true,next_scan_at=now()+interval '1 day' WHERE host_key=:h"),{"h":self.name})
        with patch("patchbeacon.storage_policy.guard_storage",side_effect=StorageLimitReached("test")):
            runs=scan_hosts(self.engine,self.settings,collector=lambda *_:self.fail("Collector must not run"))
        self.assertEqual(len(runs),1)
        self.assertEqual(runs[0]["status"],"FAILED")
        self.assertEqual(runs[0]["stage"],"storage_preflight")
        self.assertEqual(runs[0]["error_code"],"StorageLimitReached")
        host=next(h for h in list_hosts(self.engine) if h["host_key"]==self.name)
        self.assertFalse(host["scan_requested"])
        self.assertEqual(host["last_status"],"FAILED")
        self.assertEqual(host["last_error_code"],"StorageLimitReached")
        self.due()
        self.assertEqual(scan_hosts(self.engine,self.settings,collector=self.collector)[0]["status"],"PARTIAL")

    def test_finding_contents_reused_and_exact_history_preserved(self):
        from patchbeacon.assessment_history import persist_assessment
        from patchbeacon.linux_storage import save_inventory
        import copy
        sid=save_inventory(self.engine,self.name,self.inventory)
        finding=dict(package_ordinal=0,package=self.name,architecture="amd64",
            cve="CVE-2099-1234",status="UNKNOWN",vendor_source="fixture",
            feed_snapshot_id=10,feed_checked_at="2026-01-01T00:00:00+00:00",
            rule_id=1,installed_version="1.0",fixed_version="2.0",
            version_match="FIX_NEEDED",vendor_status_evidence=[{"checked_at":"2026-01-01T00:00:00+00:00"}])
        changed=copy.deepcopy(finding)
        changed.update(feed_snapshot_id=11,feed_checked_at="2026-01-02T00:00:00+00:00",rule_id=2)
        changed["vendor_status_evidence"][0]["checked_at"]="2026-01-02T00:00:00+00:00"
        fixed=dict(changed,installed_version="2.0",version_match="FIX_MET")
        ids=[]
        with self.engine.begin() as conn:
            for f in (finding,changed,fixed):
                ids.append(persist_assessment(conn,dict(snapshot_id=sid,
                    assessed_at=datetime.now(timezone.utc).isoformat(),findings=[f])))
            keys=conn.execute(text("SELECT payload_digest FROM host_assessment_findings WHERE assessment_id=ANY(:ids) ORDER BY assessment_id"),{"ids":ids}).scalars().all()
            self.assertEqual(keys[0],keys[1])
            self.assertNotEqual(keys[1],keys[2])
        for aid,expected in zip(ids,(finding,changed,fixed)):
            self.assertEqual(assessment_details(self.engine,aid)["findings"],[expected])
        self.assertEqual(assessment_details(self.engine,ids[-1],finding_view="open")["findings"],[])
        self.assertEqual([o["findings"][0] for o in cve_history(self.engine,self.name,finding["cve"])["observations"]],[fixed,changed,finding])
        from patchbeacon.storage_policy import storage_report
        stats=storage_report(self.engine,self.settings)["finding_storage"]
        self.assertGreaterEqual(stats["reference_count"],3)
        self.assertGreaterEqual(stats["unique_payload_count"],2)

    def test_storage_history_cleanup_preserves_latest_and_notification_evidence(self):
        from patchbeacon.storage_policy import prune_storage
        data={self.name:{"CVE-2099-1111":{"releases":{"bookworm":{"status":"resolved","fixed_version":"1.0-1"}}}}}
        refresh_source(self.engine,Client(data),self.name,"https://example.org",debian_rules)
        runs=[scan_hosts(self.engine,self.settings,host_key=self.name,collector=self.collector)[0] for _ in range(3)]
        self.assertTrue(all(r["assessment_id"] for r in runs))
        with self.engine.begin() as conn:
            conn.execute(text("UPDATE host_scan_runs SET started_at=now()-interval '61 days',finished_at=now()-interval '60 days' WHERE host_key=:h"),{"h":self.name})
            conn.execute(text("UPDATE host_assessments SET assessed_at=now()-interval '60 days' WHERE host_key=:h"),{"h":self.name})
            conn.execute(text("UPDATE linux_inventory_snapshots SET collected_at=now()-interval '60 days' WHERE host_key=:h"),{"h":self.name})
            conn.execute(text("""
                INSERT INTO notification_events(event_key,assessment_id,host_key,kind,cve,payload)
                VALUES (:key,:a,:h,'CVE_CANDIDATE','CVE-2099-1111','{}'::jsonb)
            """),dict(key=self.name,a=runs[0]["assessment_id"],h=self.name))
        preview=prune_storage(self.engine,history_days=30)
        self.assertEqual(preview["history_rows"]["host_assessments"],1)
        self.assertEqual(len(history(self.engine,self.name)["scan_runs"]),3)
        result=prune_storage(self.engine,history_days=30,apply=True)
        self.assertEqual(result["history_rows"]["host_assessments"],1)
        self.assertEqual(result["history_rows"]["host_scan_runs"],1)
        self.assertEqual(result["history_rows"]["linux_inventory_snapshots"],1)
        with self.engine.connect() as conn:
            retained=conn.execute(text("SELECT id FROM host_assessments WHERE host_key=:h ORDER BY id"),{"h":self.name}).scalars().all()
            self.assertEqual(retained,[runs[0]["assessment_id"],runs[2]["assessment_id"]])
            self.assertEqual(conn.execute(text("SELECT count(*) FROM notification_events WHERE host_key=:h"),{"h":self.name}).scalar_one(),1)
            self.assertEqual(conn.execute(text("SELECT count(*) FROM host_assessment_findings WHERE assessment_id=:a"),{"a":runs[1]["assessment_id"]}).scalar_one(),0)

    def test_parallel_workers_and_host_lock_isolation(self):
        self.other=self.name+"-2"
        register_host(self.engine,replace(self.host,host_key=self.other))
        barrier=Barrier(2)
        release=Event()
        entered=Event()
        def collector(host,settings):
            barrier.wait(timeout=15)
            entered.set()
            if not release.wait(15):
                raise RuntimeError("test timed out")
            return self.inventory
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(scan_hosts,self.engine,self.settings,workers=2,collector=collector)
            try:
                self.assertTrue(entered.wait(15),"Two host workers must overlap")
                with self.assertRaises(SchedulerBusy):
                    scan_hosts(self.engine,self.settings,host_key=self.name,collector=self.collector)
                with self.assertRaises(SchedulerBusy):
                    set_enabled(self.engine,self.other,False)
            finally:
                release.set()
            result=future.result(timeout=30)
        self.assertEqual(len(result),2)
        self.assertTrue(all(r["status"]=="PARTIAL" for r in result))
        self.assertEqual(len(history(self.engine,self.name)["scan_runs"]),1)
        self.assertEqual(len(history(self.engine,self.other)["scan_runs"]),1)

    def test_timeout_persisted_and_other_host_continues(self):
        self.other=self.name+"-2"
        register_host(self.engine,replace(self.host,host_key=self.other))
        settings=Settings(os.environ["PATCHBEACON_TEST_DATABASE_URL"],"https://example.org/a","https://example.org/b")
        import json
        real=run_with_deadline
        def launch(argv,payload,timeout):
            data=json.loads(payload)
            if data["host"]["host_key"]==self.name:
                self.assertEqual(timeout,600)
                return real([sys.executable,"-c","import time; time.sleep(20)"],b"",0.2)
            # Other worker can finish without waiting for the failing host.
            from patchbeacon.managed_hosts import execute_claimed,HostConfig
            with self.engine.connect() as conn:
                execute_claimed(self.engine,conn,data["run_id"],HostConfig(**data["host"]),settings,
                                collector=lambda *_:self.inventory)
            return 0
        with patch("patchbeacon.managed_hosts.run_with_deadline",side_effect=launch):
            results=scan_hosts(self.engine,settings,workers=2)
        by_host={r["host_key"]:r for r in results}
        self.assertEqual(by_host[self.name]["error_code"],"host_timeout")
        self.assertEqual(by_host[self.name]["status"],"FAILED")
        self.assertEqual(by_host[self.other]["status"],"PARTIAL")
        self.assertEqual(history(self.engine,self.name)["scan_runs"][0]["error_code"],"host_timeout")
        with scheduler_lock(self.engine,host_lock_id(self.name)):
            pass
        self.assertEqual(scan_hosts(self.engine,settings,collector=self.collector),[])

    def test_timeout_terminates_lingering_database_session(self):
        settings=Settings(os.environ["PATCHBEACON_TEST_DATABASE_URL"],"https://example.org/a","https://example.org/b")
        marker=Path(self.temp.name)/"db-locked"
        import json
        real=run_with_deadline
        code="""import json,sys,psycopg
from pathlib import Path
d=json.load(sys.stdin)
url=d["settings"]["database_url"].replace("postgresql+psycopg://","postgresql://",1)
with psycopg.connect(url,application_name="patchbeacon-scan-"+str(d["run_id"])) as conn:
    conn.execute("SELECT id FROM host_scan_runs WHERE id=%s FOR UPDATE",(d["run_id"],))
    Path(sys.argv[1]).touch()
    conn.execute("SELECT pg_sleep(30)")
"""
        def launch(argv,payload,timeout):
            return real([sys.executable,"-c",code,str(marker)],payload,2)
        with patch("patchbeacon.managed_hosts.run_with_deadline",side_effect=launch):
            result=scan_hosts(self.engine,settings,host_key=self.name)[0]
        self.assertTrue(marker.exists(),"Worker must hold the row lock before timeout")
        self.assertEqual(result["error_code"],"host_timeout")
        with self.engine.connect() as conn:
            active=conn.execute(text("SELECT count(*) FROM pg_stat_activity WHERE application_name=:a"),
                {"a":"patchbeacon-scan-"+str(result["run_id"])}).scalar_one()
        self.assertEqual(active,0)

    def test_live_worker_real_process_empty_repository_list(self):
        from patchbeacon.managed_hosts import bounded_live
        result=bounded_live(self.inventory,self.host,self.settings,None,15)
        self.assertEqual(result.repository_report.mode,"cache_and_live")
        self.assertEqual(result.repository_report.issues,[])
        self.assertIsNot(result.repository_report,self.inventory.repository_report)

    def test_live_timeout_preserves_inventory_and_assessment(self):
        from patchbeacon.managed_hosts import bounded_live
        report=self.inventory.repository_report
        report.repositories.append(dict(id="test-repo",enabled=True,kind="deb"))
        with patch("patchbeacon.managed_hosts.run_with_deadline",
                   side_effect=subprocess.TimeoutExpired("live",1)):
            inventory=bounded_live(self.inventory,self.host,self.settings,None,1)
        self.assertEqual(inventory.packages,self.inventory.packages)
        self.assertEqual(report.mode,"cache_and_live")
        self.assertIn("live_repository_timeout",report.issues)
        self.assertEqual(report.repositories[0]["live_index_status"],"LIVE_CHECK_TIMEOUT")
        run=scan_hosts(self.engine,self.settings,host_key=self.name,collector=lambda *_:inventory)[0]
        self.assertEqual(run["status"],"PARTIAL")
        self.assertIsNotNone(run["snapshot_id"])
        self.assertIsNotNone(run["assessment_id"])
        result=assessment_details(self.engine,run["assessment_id"])
        self.assertIn("live_repository_timeout",result["summary"]["repository_observation"]["issues"])
        self.assertEqual(result["summary"]["installed_packages"],1)

    def test_schedule_history_and_disable(self):
        self.assertEqual(list_hosts(self.engine)[0]["interval_minutes"],30)
        with self.assertRaises(ValueError):
            register_host(self.engine,self.host)
        first=scan_hosts(self.engine,self.settings,collector=self.collector)[0]
        self.assertEqual(first["status"],"PARTIAL") # no verified distro feed coverage
        self.assertEqual(scan_hosts(self.engine,self.settings,collector=self.collector),[])
        state=next(h for h in list_hosts(self.engine) if h["host_key"]==self.name)
        self.assertEqual(state["last_assessment_id"],first["assessment_id"])
        self.assertTrue(state["partial_reasons"])
        self.assertEqual(history(self.engine,self.name)["scan_runs"][0]["partial_reasons"],state["partial_reasons"])
        self.assertGreater(state["next_scan_at"],datetime.now(timezone.utc)+timedelta(minutes=29))
        self.due()
        set_enabled(self.engine,self.name,False)
        self.assertEqual(scan_hosts(self.engine,self.settings,collector=self.collector),[])
        manual=scan_hosts(self.engine,self.settings,host_key=self.name,collector=self.collector)[0]
        self.assertEqual(manual["status"],"PARTIAL")
        self.assertNotEqual(manual["snapshot_id"],first["snapshot_id"])
        register_host(self.engine,replace(self.host,interval_minutes=60),replace=True)
        self.assertFalse(next(h for h in list_hosts(self.engine) if h["host_key"]==self.name)["enabled"])
        set_enabled(self.engine,self.name,True)
        rows=history(self.engine,self.name)
        self.assertEqual([r["trigger"] for r in rows["scan_runs"]],["manual","scheduled"])
        self.assertEqual(len(rows["assessments"]),2)
        self.assertEqual(len(history(self.engine,self.name,limit=1)["scan_runs"]),1)

    def test_failure_retry_and_abandoned_recovery(self):
        def fail(*_):
            raise OSError("private secret must not appear")
        failed=scan_hosts(self.engine,self.settings,host_key=self.name,collector=fail)[0]
        self.assertEqual(failed["status"],"FAILED")
        self.assertEqual(failed["error_code"],"OSError")
        self.assertNotIn("secret",repr(history(self.engine,self.name)))
        state=next(h for h in list_hosts(self.engine) if h["host_key"]==self.name)
        self.assertLessEqual(state["next_scan_at"],datetime.now(timezone.utc)+timedelta(minutes=5))
        with scheduler_lock(self.engine) as conn:
            with self.assertRaises(SchedulerBusy):
                scan_hosts(self.engine,self.settings,collector=self.collector)
            with conn.begin():
                row=conn.execute(text("SELECT * FROM managed_hosts WHERE host_key=:host"),{"host":self.name}).mappings().one()
            abandoned,_=claim(conn,row,"scheduled")
        result=scan_hosts(self.engine,self.settings,collector=self.collector)[0]
        self.assertEqual(result["status"],"PARTIAL")
        scans=history(self.engine,self.name)["scan_runs"]
        self.assertEqual(scans[1]["id"],abandoned)
        self.assertEqual(scans[1]["status"],"ABANDONED")

    def test_assessment_failure_retains_snapshot(self):
        with patch("patchbeacon.managed_hosts.assess_snapshot",side_effect=RuntimeError("test")):
            result=scan_hosts(self.engine,self.settings,host_key=self.name,collector=self.collector)[0]
        self.assertEqual(result["status"],"FAILED")
        self.assertEqual(result["stage"],"assessment")
        rows=history(self.engine,self.name)
        self.assertEqual(rows["scan_runs"][0]["snapshot_id"],result["snapshot_id"])
        self.assertEqual(rows["assessments"],[])

    def test_old_cve_observation_survives_feed_replacement(self):
        cve="CVE-2025-1234"
        info={"status":"resolved","fixed_version":"1.0-2"}
        data={self.name:{cve:{"releases":{"bookworm":info}}}}
        refresh_source(self.engine,Client(data),self.name,"https://example.org",debian_rules)
        scan=scan_hosts(self.engine,self.settings,host_key=self.name,collector=self.collector)[0]
        old=assessment_details(self.engine,scan["assessment_id"],cve=cve)
        self.assertEqual(old["status_counts"]["UNKNOWN"],1)
        self.assertEqual(old["findings"][0]["version_match"],"FIX_NEEDED")
        self.assertEqual(old["summary"]["fix_needed_cves"],1)
        self.assertEqual(old["summary"]["fix_needed_packages"],1)
        self.assertEqual(assessment_details(self.engine,scan["assessment_id"],version_match="FIX_NEEDED")["matching_count"],1)
        self.assertEqual(assessment_details(self.engine,scan["assessment_id"],version_match="FIX_MET")["matching_count"],0)
        self.assertEqual(old["findings"][0]["rule"]["fixed_version"],"1.0-2")
        proven=assess_and_store(self.engine,scan["snapshot_id"],{"0":{"origin_verified":True}})
        self.assertEqual(proven["findings"][0]["status"],"VULNERABLE")
        info["fixed_version"]="0"
        refresh_source(self.engine,Client(data),self.name,"https://example.org",debian_rules)
        new=assess_and_store(self.engine,scan["snapshot_id"],{"0":{"origin_verified":True}})
        self.assertEqual(new["findings"][0]["status"],"NOT_AFFECTED")
        historic=assessment_details(self.engine,proven["assessment_id"],status="VULNERABLE")
        self.assertEqual(historic["matching_count"],1)
        self.assertEqual(historic["findings"][0]["fixed_version"],"1.0-2")
        self.assertNotEqual(historic["findings"][0]["feed_snapshot_id"],new["findings"][0]["feed_snapshot_id"])
        self.assertEqual(assessment_details(self.engine,scan["assessment_id"],cve=cve)["findings"],old["findings"])
        self.assertEqual(assessment_details(self.engine,proven["assessment_id"],offset=1)["findings"],[])
        self.assertEqual(len(history(self.engine,self.name)["assessments"]),3)
        timeline=cve_history(self.engine,self.name,cve)
        self.assertEqual([o["findings"][0]["status"] for o in timeline["observations"]],["NOT_AFFECTED","VULNERABLE","UNKNOWN"])
        self.assertTrue(all(o["observation"]=="NOT_OBSERVED" for o in cve_history(self.engine,self.name,"CVE-2025-9999")["observations"]))
