"""Verify documented Canonical states without inferring absent fix versions."""
import io
import json
import tarfile
import unittest
from dataclasses import replace
from functools import partial
from patchbeacon.ubuntu_vex import record_rules, archive_rules, statement_state, lookup_key, source_product
from patchbeacon.osv_sources import record_rules as osv_rules
from patchbeacon.package_matching import version_match_detail, evaluate, Status
from patchbeacon.linux_inventory import detect_distribution, Package
from patchbeacon.linux_versions import compare_versions
from patchbeacon.feed_scope import source_scopes

CVE="CVE-2025-29940"
VERSION="3.20251202.1ubuntu2"
PRODUCT="pkg:deb/ubuntu/amd64-microcode@"+VERSION+"?arch=source&distro=resolute"
def record(status="under_investigation",**extra):
    return {"@context":"https://openvex.dev/ns/v0.2.0",
            "@id":"https://github.com/canonical/ubuntu-security-notices/blob/main/vex/cve/2025/"+CVE,
            "author":"Canonical Ltd.","timestamp":"2026-11-18T10:49:58Z",
            "statements":[dict(vulnerability={"name":CVE},status=status,products=[
                {"@id":PRODUCT},{"@id":PRODUCT.replace("arch=source","arch=amd64")},
                {"@id":PRODUCT.replace("resolute","noble")}],**extra)]}
def osv_record():
    return {"id":"UBUNTU-"+CVE,"affected":[{"package":{"ecosystem":"Ubuntu:26.04:LTS",
             "name":"amd64-microcode","purl":PRODUCT},
             "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}

class UbuntuVexTests(unittest.TestCase):
    def test_published_example_and_release_filter(self):
        rows=list(record_rules(record(status_notes="Ubuntu Security Team classified this CVE as of Medium priority."),scopes={("ubuntu","26.04")}))
        self.assertEqual(len(rows),1)
        v=rows[0].rule
        self.assertEqual(v.state,"under_investigation")
        self.assertEqual(v.observed_affected_version,VERSION)
        r=next(osv_rules(osv_record(),"ubuntu")).rule
        self.assertEqual(lookup_key(0,v),lookup_key(0,r))
        self.assertNotEqual(lookup_key(0,v),lookup_key(0,replace(r,scope_key="Ubuntu:Pro:26.04:LTS|distro=esm-infra/resolute")))
        self.assertEqual(source_scopes("vex-ubuntu",{("ubuntu","26.04"),("debian","13")}),{("ubuntu","26.04")})
        self.assertIsNone(source_product(PRODUCT.replace("arch=source","arch=amd64")))
        self.assertIsNone(source_product(PRODUCT.replace("resolute","unknown")))

    def test_states(self):
        for state,extra,expected in [
            ("affected",{},"no_fix"),
            ("affected",{"action_statement":"The Ubuntu Security Team decided to not fix it."},"will_not_fix"),
            ("affected",{"action_statement":"Fix is currently being worked on."},"work_in_progress"),
            ("affected",{"action_statement":"This package (for the given release) is vulnerable to the CVE, needs fixing, and it is being actively worked on."},"work_in_progress"),
            ("affected",{"action_statement":"This package needs fixing. CVE Notes / justification: another release is being actively worked on."},"no_fix"),
            ("under_investigation",{"status_notes":"The problem is understood, but it is currently deferred."},"deferred"),
            ("under_investigation",{"status_notes":"CVE Notes / justification: a previous fix was currently deferred"},"under_investigation"),
            ("fixed",{},None),("not_affected",{},None)]:
            self.assertEqual(statement_state(dict(status=state,**extra)),expected)

    def test_independent_expansion_bound(self):
        from unittest.mock import patch
        from patchbeacon.osv_sources import archive_records,ArchiveLimitExceeded
        stream=io.BytesIO()
        raw=json.dumps(record()).encode()
        with tarfile.open(fileobj=stream,mode="w:xz") as archive:
            info=tarfile.TarInfo("vex/cve/2025/"+CVE+".json")
            info.size=len(raw)
            archive.addfile(info,io.BytesIO(raw))
        payload=stream.getvalue()
        with patch("patchbeacon.osv_sources.MAX_TAR_EXPANDED",1):
            with self.assertRaises(ArchiveLimitExceeded):
                list(archive_records(payload))
            self.assertEqual(len(list(archive_rules(payload,scopes={("ubuntu","26.04")}))),1)
        with patch("patchbeacon.ubuntu_vex.MAX_VEX_TAR_EXPANDED",1):
            with self.assertRaises(ArchiveLimitExceeded):
                list(archive_rules(payload))

    def test_archive_and_conditional_comparison(self):
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode="w:xz") as archive:
            raw=json.dumps(record()).encode()
            info=tarfile.TarInfo("vex/cve/2025/"+CVE+".json")
            info.size=len(raw)
            archive.addfile(info,io.BytesIO(raw))
        v=next(archive_rules(stream.getvalue(),scopes={("ubuntu","26.04")})).rule
        r=next(osv_rules(osv_record(),"ubuntu")).rule
        distro=detect_distribution("ID=ubuntu\nVERSION_ID=26.04")
        package=Package("amd64-microcode",VERSION,"amd64","amd64-microcode",VERSION)
        compare=partial(compare_versions,"deb")
        self.assertEqual(version_match_detail(distro,package,r,compare)[0],"VENDOR_STATUS_UNCLEAR")
        self.assertEqual(version_match_detail(distro,package,r,compare,vendor_state=v.state)[0],"VENDOR_INVESTIGATING")
        self.assertEqual(evaluate(distro,package,r,compare).status,Status.UNKNOWN)
        self.assertEqual(version_match_detail(distro,replace(package,source_version=""),r,compare,vendor_state=v.state)[0],"VERSION_UNDETERMINED")
        fixed=replace(r,state="fixed",fixed_version=VERSION,scope_verified=True)
        self.assertEqual(version_match_detail(distro,package,fixed,compare,vendor_state=v.state)[0],"FIX_MET")
