"""Notification semantics and PostgreSQL outbox integration."""
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock
from uuid import uuid4
import os
from sqlalchemy import text
from patchbeacon.database import make_engine
from patchbeacon.notification_events import milestones, record_events
from patchbeacon.notifications import (dispatch, list_events, validate_channel, send_smtp,
    send_webhook, envelope, load_channels)
from patchbeacon.linux_inventory import detect_distribution, Package
from patchbeacon.ssh_inventory import Inventory
from patchbeacon.linux_storage import save_inventory
from patchbeacon.assessment_history import persist_assessment

def report():
    f=dict(cve="CVE-2025-1234",package="example",architecture="amd64",package_ordinal=0,
        installed_version="1.0-1",installed_source_version="1.0-1",fixed_version="1.0-2",
        vendor_source="debian",feed_snapshot_id=1,status="UNKNOWN",
        reason="unverified_package_or_advisory_scope",repository_fix="UNKNOWN",
        rule=dict(distribution="debian",release="12",release_scope="exact",
            package_kind="source",package="example",state="fixed",scope_verified=True),
        repository_intelligence=dict(status="VERIFIED_PACKAGE_AVAILABLE",matching_candidates=[
            dict(observation="live",artifact_status="VERIFIED",configured_enabled=True,
                version="1.0-2",repository_id="official")]))
    return dict(assessed_at=datetime.now(timezone.utc).isoformat(),distribution="debian",release="12",
        family="deb",variant="debian",findings=[f],csaf_references={"CVE-2025-1234":[
            dict(provider="Vendor",tracking_id="A-1",revision_id=5,vendor_fix_reported=True)]})

def kinds(data):
    return {e["kind"] for e in milestones("test-host",data)}

class NotificationTests(unittest.TestCase):
    def test_candidate_fix_and_verified_artifact_are_distinct(self):
        data=report()
        self.assertEqual(kinds(data),{"CVE_CANDIDATE","CSAF_VENDOR_FIX_REPORTED",
                                     "DISTRO_FIX_REPORTED","REPOSITORY_PACKAGE_VERIFIED"})
        data["findings"][0].update(status="VULNERABLE",reason="installed_version_below_vendor_fix",
                                   repository_fix="AVAILABLE")
        self.assertEqual(kinds(data),{"VULNERABLE","CSAF_VENDOR_FIX_REPORTED","DISTRO_FIX_REPORTED",
                                      "REPOSITORY_PACKAGE_VERIFIED","REPOSITORY_FIX_AVAILABLE"})
        data["findings"].append(data["findings"][0].copy())
        self.assertEqual(len(list(milestones("test-host",data))),5)

    def test_no_events_on_stale_scope_or_fixed_unknown(self):
        for changes in (dict(reason="vendor_feed_not_recently_checked"),
                        dict(installed_source_version="1.0-2"),
                        dict(reason="architecture_mismatch")):
            data=report()
            data["findings"][0].update(changes)
            self.assertEqual(kinds(data),set())
        data=report()
        data["findings"][0]["rule"]["architecture"]="arm64"
        self.assertFalse(kinds(data))
        data=report()
        data["findings"][0].update(status="PATCHED")
        self.assertEqual(kinds(data),{"PATCHED"})

    def test_channel_validation_and_smtp_tls_order(self):
        c=dict(id="mail",type="smtp",host="mail.example.org",**{"from":"sender@example.org","to":"admin@example.org"},
               events=["VULNERABLE"],language="de")
        validate_channel(c)
        with self.assertRaises(ValueError):
            validate_channel(dict(c,tls="none"))
        with self.assertRaises(ValueError):
            validate_channel(dict(c,**{"to":"a@example.org\nBcc: other@example.org"}))
        event=dict(next(milestones("test-host",report())),created_at=datetime.now(timezone.utc),assessment_id=1)
        with patch("patchbeacon.notifications.smtplib.SMTP") as smtp:
            client=smtp.return_value
            client.send_message.return_value={}
            send_smtp(c,event)
            send_smtp(c,event)
            calls=[x[0] for x in client.method_calls]
            self.assertEqual(calls,["ehlo","starttls","ehlo","send_message","close"]*2)
            msgs=client.send_message.call_args_list
            self.assertEqual(msgs[0].args[0]["Message-ID"],msgs[1].args[0]["Message-ID"])
            self.assertIn("Möglicher CVE-Treffer",msgs[0].args[0]["Subject"])

    def test_webhook_pins_public_destination_and_signs_body(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"secret"
            path.write_text("test-only-secret")
            path.chmod(0o600)
            c=dict(id="hook",type="webhook",url="https://alerts.example.org/pb",
                   secret_file=str(path),events=["VULNERABLE"])
            validate_channel(c)
            event=dict(next(milestones("test-host",report())),created_at=datetime.now(timezone.utc),assessment_id=1)
            with patch("patchbeacon.notifications.public_addresses",return_value=["93.184.216.34"]), \
                    patch("patchbeacon.notifications.httpx.Client") as client:
                connection=client.return_value.__enter__.return_value
                response=connection.stream.return_value.__enter__.return_value
                response.status_code=204
                send_webhook(c,event)
                args=connection.stream.call_args
                self.assertEqual(str(args.args[1]),"https://93.184.216.34/pb")
                self.assertEqual(args.kwargs["extensions"]["sni_hostname"],"alerts.example.org")
                self.assertEqual(args.kwargs["headers"]["Idempotency-Key"],event["event_key"])
                self.assertTrue(args.kwargs["headers"]["X-PatchBeacon-Signature"].startswith("sha256="))
                self.assertNotIn(b"test-only-secret",args.kwargs["content"])
            with self.assertRaises(ValueError):
                validate_channel(dict(c,url="http://alerts.example.org/pb"))

@unittest.skipUnless(os.environ.get("PATCHBEACON_TEST_DATABASE_URL"),"Requires PostgreSQL")
class NotificationStorageTests(unittest.TestCase):
    def setUp(self):
        self.engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        self.host="notify-"+str(uuid4())
        self.channels=[]
        self.sid=save_inventory(self.engine,self.host,Inventory(
            detect_distribution("ID=debian\nVERSION_ID=12"),"x86_64","6.1",
            [Package("example","1.0-1","amd64","example","1.0-1")]))

    def tearDown(self):
        try:
            with self.engine.begin() as conn:
                conn.execute(text("DELETE FROM host_assessment_findings WHERE assessment_id IN (SELECT id FROM host_assessments WHERE host_key=:host)"),{"host":self.host})
                conn.execute(text("DELETE FROM host_assessments WHERE host_key=:host"),{"host":self.host})
                conn.execute(text("DELETE FROM linux_inventory_packages WHERE snapshot_id=:id"),{"id":self.sid})
                conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE id=:id"),{"id":self.sid})
                for channel in self.channels:
                    conn.execute(text("DELETE FROM notification_channels WHERE channel_id=:id"),{"id":channel["id"]})
        finally:
            self.engine.dispose()

    def add(self,data):
        data["snapshot_id"]=self.sid
        with self.engine.begin() as conn:
            aid=persist_assessment(conn,data)
            return record_events(conn,aid,self.host,data)

    def channel(self,existing=True):
        c=dict(id="channel-"+str(uuid4()),type="smtp",events=["VULNERABLE","PATCHED"],
               include_existing=existing,host_keys=[self.host])
        self.channels.append(c)
        return c

    def test_deduplication_retry_and_resolution(self):
        data=report()
        self.assertEqual(self.add(data),4)
        self.assertEqual(self.add(data),0)
        data["findings"][0].update(status="PATCHED")
        self.assertEqual(self.add(data),0)  # no confirmed prior vulnerable event
        data["findings"][0].update(status="VULNERABLE",reason="installed_version_below_vendor_fix",repository_fix="AVAILABLE")
        self.assertEqual(self.add(data),2)
        c=self.channel()
        def fail(*args):
            raise OSError("sensitive exception")
        first=dispatch(self.engine,[c],sender=fail)
        self.assertEqual(first["retry"],1)
        self.assertEqual(dispatch(self.engine,[c],sender=fail)["attempted"],0)
        with self.engine.begin() as conn:
            conn.execute(text("UPDATE notification_deliveries SET next_attempt_at=now() WHERE channel_id=:id"),{"id":c["id"]})
        sent=[]
        self.assertEqual(dispatch(self.engine,[c],sender=lambda c,e:sent.append(e["event_key"]))["delivered"],1)
        self.assertEqual(dispatch(self.engine,[c],sender=fail)["attempted"],0)
        data["findings"][0].update(status="PATCHED",installed_version="1.0-2",installed_source_version="1.0-2")
        self.assertEqual(self.add(data),1)
        self.assertEqual(dispatch(self.engine,[c],sender=lambda c,e:sent.append(e["event_key"]))["delivered"],1)
        self.assertEqual(len(set(sent)),2)
        rows=list_events(self.engine,host_key=self.host)
        self.assertEqual(len(rows),7)
        self.assertNotIn("sensitive exception",repr(rows))
        self.assertEqual(next(r for r in rows if r["kind"]=="VULNERABLE")["deliveries"][0]["attempts"],2)

    def test_no_implicit_historical_delivery_and_attempt_limit(self):
        data=report()
        data["findings"][0].update(status="VULNERABLE",reason="installed_version_below_vendor_fix")
        self.add(data)
        c=self.channel(False)
        self.assertEqual(dispatch(self.engine,[c],sender=lambda *_:None)["attempted"],0)
        c2=self.channel(True)
        def fail(*args):
            raise RuntimeError("failed")
        for i in range(5):
            result=dispatch(self.engine,[c2],sender=fail)
            self.assertEqual(result["attempted"],1)
            with self.engine.begin() as conn:
                conn.execute(text("UPDATE notification_deliveries SET next_attempt_at=now() WHERE channel_id=:id"),{"id":c2["id"]})
        self.assertEqual(result["failed"],1)
        self.assertEqual(dispatch(self.engine,[c2],sender=fail)["attempted"],0)
