"""Repository inventory and matching tests (synthetic native command output)."""
from datetime import datetime, timedelta, timezone
from dataclasses import replace
import json
import os
import subprocess
import unittest
from uuid import uuid4
from sqlalchemy import text
from patchbeacon.database import make_engine
from patchbeacon.linux_inventory import detect_distribution, Package
from patchbeacon.release_policy import supported_release
from patchbeacon.repository_inventory import (apt_sources, apt_policy, apt_id, apt_source_versions,
    rpm_sources, rpm_candidates, yum_list_candidates, zypper_candidates, zypper_repositories,
    pacman_candidates, endpoint, RepositoryReport, collect_repositories, candidate)
from patchbeacon.repository_intelligence import RepositoryIntelligence, origin_hint, load_report
from patchbeacon.package_matching import Rule
from patchbeacon.ssh_inventory import Inventory
from patchbeacon.linux_storage import save_inventory
from patchbeacon.linux_assessment import assess_snapshot

APT_POLICY = """libssl3:amd64:
  Installed: 1.0-1+b1
  Candidate: 1.0-2+b1
  Version table:
     1.0-2+b1 500
        500 https://mirror.example/debian bookworm/main amd64 Packages
 *** 1.0-1+b1 100
        500 https://mirror.example/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
"""

class RepositoryTests(unittest.TestCase):
    def test_release_matrix(self):
        for distro, release in (("rhel","7.0"),("rhel","7.9"),("rhel","8.10"),
                                ("debian","10"),("ubuntu","18.04"),("fedora","28")):
            self.assertTrue(supported_release(distro,release))
        for distro, release in (("rhel","6.10"),("rhel","7.10"),("debian","9"),
                                ("ubuntu","16.04"),("fedora","27"),("sles","12.5"),("rocky","7")):
            self.assertFalse(supported_release(distro,release))
        self.assertFalse(supported_release("arch","rolling",version_id="2017.12.01"))
        self.assertEqual(detect_distribution("ID=rhel\nVERSION_ID=7.9").release,"7.9")

    def test_redact_and_parse_sources(self):
        raw = "deb [signed-by=/etc/keyring.gpg] https://user:secret@mirror.example/private/token?access=secret bookworm main\n# deb https://packages.example stable main"
        rows = list(apt_sources(raw))
        self.assertEqual(len(rows),2)
        self.assertTrue(rows[0]["enabled"])
        self.assertFalse(rows[1]["enabled"])
        self.assertEqual(rows[0]["endpoints"][0]["origin"],"https://mirror.example")
        self.assertNotIn("secret",json.dumps(rows))
        self.assertNotIn("/private/token",json.dumps(rows))
        deb822 = """Types: deb
URIs: https://deb.debian.org/debian https://mirror.example/debian
Suites: bookworm bookworm-updates
Components: main contrib
Enabled: no
"""
        self.assertEqual(len(list(apt_sources(deb822,True))),8)
        self.assertTrue(all(not r["enabled"] for r in apt_sources(deb822,True)))
        self.assertEqual(origin_hint("debian",{"endpoints":[endpoint("https://deb.debian.org/debian")]}),"DISTRIBUTION_DOMAIN_HINT")
        self.assertEqual(origin_hint("debian",{"endpoints":[endpoint("https://debian.org.evil.example/debian")]}),"EXTERNAL_OR_MIRROR")

    def test_apt_policy_and_source_version(self):
        rows = list(apt_policy(APT_POLICY))
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["version"],"1.0-2+b1")
        self.assertEqual(rows[0]["repository_id"],apt_id("https://mirror.example/debian","bookworm","main"))
        self.assertEqual(len(list(apt_policy(APT_POLICY,all_versions=True))),2)
        details = dict(apt_source_versions("Package: libssl3\nArchitecture: amd64\nVersion: 1.0-2+b1\nSource: openssl (1.0-2)\n"))
        self.assertEqual(details[("libssl3","amd64","1.0-2+b1")],("openssl","1.0-2"))
        self.assertEqual(list(apt_policy("test:\n Candidate: 1\n Version table:\n *** 1 100\n 100 /var/lib/dpkg/status\n")),[])

    def test_rpm_and_pacman(self):
        repos = list(rpm_sources("[main]\n[external]\nbaseurl=https://user:secret@rpm.example/token\nenabled=1\n[old]\nenabled=0"))
        self.assertEqual([r["id"] for r in repos],["external","old"])
        self.assertNotIn("secret",json.dumps(repos))
        self.assertEqual(list(rpm_candidates("openssl|0:1.0-2.el7|x86_64|external"))[0]["repository_id"],"external")
        self.assertEqual(list(yum_list_candidates("openssl.x86_64 1:1.0-2.el7 external"))[0]["version"],"1:1.0-2.el7")
        self.assertEqual(list(yum_list_candidates("openssl.x86_64 1:1.0-2.el7 @external",installed=True))[0]["repository_id"],"external")
        self.assertEqual(list(pacman_candidates("custom openssl 3.2-1 [installed]"))[0]["repository_id"],"custom")

    def test_zypper_xml(self):
        raw = '<stream><update-status><update-list><update kind="package" name="openssl" edition="1.0-2" arch="x86_64"><source alias="custom" url="https://secret@repo.example"/></update></update-list></update-status></stream>'
        self.assertEqual(list(zypper_candidates(raw))[0]["repository_id"],"custom")
        rows = list(zypper_repositories('<stream><repo-list><repo alias="external" enabled="1"><url>https://user:secret@repo.example/path</url></repo></repo-list></stream>'))
        self.assertTrue(rows[0]["enabled"])
        self.assertNotIn("secret",json.dumps(rows))

    def test_collect_apt_and_partial_errors(self):
        distro = detect_distribution("ID=debian\nVERSION_ID=12")
        pkg = Package("libssl3","1.0-1+b1","amd64","openssl","1.0-1")
        def run(args):
            if args[0]=="sh":
                return "\n@@PB_FILE@@/etc/apt/sources.list\n" + "deb https://mirror.example/debian bookworm main\n"
            if "policy" in args:
                return APT_POLICY if "libssl3:amd64" in args else ""
            if "show" in args:
                return "Package: libssl3\nArchitecture: amd64\nVersion: 1.0-2+b1\nSource: openssl (1.0-2)\n"
            raise AssertionError(args)
        result = collect_repositories(run,distro,[pkg])
        self.assertEqual(len(result.repositories),1)
        self.assertEqual(result.candidates[0]["source_version"],"1.0-2")
        self.assertEqual(result.installed_origins[0]["kind"],"cached_same_version")
        def failing(args):
            if "show" in args:
                raise subprocess.CalledProcessError(1,args)
            return run(args)
        result = collect_repositories(failing,distro,[pkg])
        self.assertIn("apt_candidate_source_unavailable",result.issues)
        self.assertEqual(result.candidates[0]["source_version"],"")

    def test_rhel7_fallback(self):
        distro = detect_distribution("ID=rhel\nVERSION_ID=7.9")
        pkg = Package("openssl","0:1.0-1.el7","x86_64")
        def run(args):
            if args[0]=="sh":
                return "\n@@PB_FILE@@/etc/yum.repos.d/ext.repo\n[external]\nbaseurl=https://rpm.example/\nenabled=1"
            if args[0]=="repoquery":
                raise subprocess.CalledProcessError(127,args)
            if args[-1]=="installed":
                return "openssl.x86_64 1.0-1.el7 @external"
            if "available" in args:
                return "openssl.x86_64 1.0-2.el7 external"
            raise AssertionError(args)
        result = collect_repositories(run,distro,[pkg])
        self.assertEqual(result.candidates[0]["version"],"1.0-2.el7")
        self.assertEqual(result.installed_origins[0]["kind"],"package_manager_record")

    def test_intelligence_and_stale_cache(self):
        now = datetime.now(timezone.utc)
        distro = detect_distribution("ID=debian\nVERSION_ID=12")
        pkg = Package("libssl3","1.0-1+b1","amd64","openssl","1.0-1")
        rule = Rule("CVE-2025-1234","debian","12","openssl","source","fixed","1.0-2",scope_verified=True)
        row = candidate("libssl3","amd64","1.0-2+b1","ext",True,"openssl","1.0-2")
        report = {"observed_at":now.isoformat(),"issues":[],"repositories":[{"id":"ext","enabled":True,"origin_hint":"EXTERNAL_OR_MIRROR"}],"candidates":[row]}
        result = RepositoryIntelligence(distro,report,now).inspect(pkg,rule)
        self.assertEqual(result["status"],"FIX_VERSION_IN_TRUSTED_CACHE")
        self.assertEqual(result["reason"],"version_matches_only")
        self.assertEqual(result["matching_candidates"][0]["origin_hints"],["EXTERNAL_OR_MIRROR"])
        self.assertEqual(RepositoryIntelligence(distro,report,now).inspect(pkg,replace(rule,distribution="kali"))["status"],"UNKNOWN")
        self.assertEqual(RepositoryIntelligence(distro,report,now+timedelta(days=2)).inspect(pkg,rule)["status"],"UNKNOWN")
        report["candidates"] = [dict(row,architecture="arm64")]
        self.assertEqual(RepositoryIntelligence(distro,report,now).inspect(pkg,rule)["status"],"UNKNOWN")
        report["candidates"] = [dict(row,source_name="different")]
        self.assertEqual(RepositoryIntelligence(distro,report,now).inspect(pkg,rule)["status"],"UNKNOWN")

@unittest.skipUnless(os.environ.get("PATCHBEACON_TEST_DATABASE_URL"), "Requires PostgreSQL")
class RepositoryDatabaseTests(unittest.TestCase):
    def test_snapshot_roundtrip(self):
        engine = make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
        snapshot = None
        try:
            distro = detect_distribution("ID=debian\nVERSION_ID=12")
            package = Package("libssl3","1.0-1","amd64","openssl","1.0-1")
            report = RepositoryReport(repositories=[{"id":"custom","enabled":True,"endpoints":[endpoint("https://packages.example/repo")]}],
                candidates=[candidate("libssl3","amd64","1.0-2","custom",True,"openssl","1.0-2")],
                installed_origins=[{"name":"libssl3","architecture":"amd64","version":"1.0-1","repository_id":"custom","kind":"cached_same_version"}])
            report.installed_integrity = {"method":"native_local_metadata","checked":1,"results":[{"package_ordinal":0,"status":"NO_DIFFERENCES_REPORTED"}]}
            snapshot = save_inventory(engine,str(uuid4()),Inventory(distro,"x86_64","6.1",[package],report))
            with engine.connect() as conn:
                loaded = load_report(conn,snapshot)
                self.assertEqual(loaded["candidates"][0]["version"],"1.0-2")
                self.assertEqual(loaded["installed_integrity"],report.installed_integrity)
                self.assertEqual(loaded["installed_origins"][0]["repository_id"],"custom")
                self.assertEqual(loaded["repositories"][0]["origin_hint"],"EXTERNAL_OR_MIRROR")
            result = assess_snapshot(engine,snapshot)
            self.assertEqual(result["repository_update_candidates"][0]["candidates"][0]["version"],"1.0-2")
        finally:
            if snapshot:
                with engine.begin() as conn:
                    conn.execute(text("DELETE FROM linux_inventory_packages WHERE snapshot_id=:id"),{"id":snapshot})
                    conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE id=:id"),{"id":snapshot})
            engine.dispose()
