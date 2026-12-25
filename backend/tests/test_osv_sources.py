import io
import json
import unittest
import zipfile
import tarfile
from functools import partial
from patchbeacon.osv_sources import record_rules, archive_rules, release_scope, OSV_SOURCES
from patchbeacon.linux_inventory import detect_distribution, Package
from patchbeacon.linux_versions import compare_versions
from patchbeacon.package_matching import evaluate, Status

def affected(ecosystem, name, purl, fixed="1.0-2", specific=None):
    return {"package":{"ecosystem":ecosystem,"name":name,"purl":purl},
            "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":fixed}]}],
            "ecosystem_specific":specific or {}}

class OsvTests(unittest.TestCase):
    def test_release_scopes(self):
        for distro, ecosystem, release, kind in (
            ("ubuntu","Ubuntu:Pro:18.04:LTS","18.04","exact"),
            ("rhel","Red Hat:rhel_aus:8.4::appstream","8.4","exact"),
            ("rhel","Red Hat:enterprise_linux:9::baseos","9","major"),
            ("rocky","Rocky Linux:9","9","major"),
            ("almalinux","AlmaLinux:10","10","major"),
            ("opensuse","openSUSE:Leap 15.6","15.6","exact"),
            ("opensuse","openSUSE:Tumbleweed","rolling","exact"),
            ("sles","SUSE:Linux Enterprise Server 15 SP6-LTSS","15.6","exact"),
        ):
            self.assertEqual(release_scope(distro, ecosystem)[:2], (release,kind))
        self.assertIsNone(release_scope("rhel","Rocky Linux:9"))

    def test_ubuntu_pro_scope(self):
        record = {"id":"UBUNTU-CVE-2025-1234", "affected":[affected("Ubuntu:Pro:18.04:LTS",
            "openssl","pkg:deb/ubuntu/openssl?arch=source&distro=esm-infra%2Fbionic")]}
        rule = next(record_rules(record,"ubuntu")).rule
        distro = detect_distribution("ID=ubuntu\nVERSION_ID=18.04")
        package = Package("libssl","1.0-1","amd64","openssl","1.0-1")
        compare = partial(compare_versions,"deb")
        self.assertEqual(evaluate(distro,package,rule,compare,origin_verified=True).status,Status.UNKNOWN)
        self.assertEqual(evaluate(distro,package,rule,compare,origin_verified=True,
            verified_scopes=(rule.scope_key,)).status,Status.VULNERABLE)

    def test_ubuntu_automatic_version_alarm_preserves_provenance(self):
        from patchbeacon.package_matching import version_match
        record={"id":"UBUNTU-CVE-2026-1234","affected":[affected("Ubuntu:26.04:LTS",
            "openssl","pkg:deb/ubuntu/openssl?arch=source&distro=resolute",fixed="3.0-2ubuntu1")]}
        rule=next(record_rules(record,"ubuntu")).rule
        distro=detect_distribution("ID=ubuntu\nVERSION_ID=26.04")
        compare=partial(compare_versions,"deb")
        old=Package("libssl3","3.0-1ubuntu1","amd64","openssl","3.0-1ubuntu1")
        new=Package("libssl3","3.0-2ubuntu1","amd64","openssl","3.0-2ubuntu1")
        self.assertEqual(evaluate(distro,old,rule,compare).status,Status.UNKNOWN)
        self.assertEqual(version_match(distro,old,rule,compare),"FIX_NEEDED")
        self.assertEqual(version_match(distro,new,rule,compare),"FIX_MET")
        self.assertEqual(version_match(detect_distribution("ID=ubuntu\nVERSION_ID=24.04"),old,rule,compare),"VERSION_UNDETERMINED")

    def test_version_comparison_diagnostic(self):
        from dataclasses import replace
        from patchbeacon.package_matching import version_match_detail
        distro=detect_distribution("ID=ubuntu\nVERSION_ID=26.04")
        package=Package("libssl3","1.0-1","amd64","openssl","1.0-1")
        rule=next(record_rules({"id":"UBUNTU-CVE-2026-1234","affected":[affected(
            "Ubuntu:26.04:LTS","openssl","pkg:deb/ubuntu/openssl?arch=source")]},"ubuntu")).rule
        compare=partial(compare_versions,"deb")
        self.assertEqual(version_match_detail(distro,package,rule,compare),
                         ("FIX_NEEDED","installed_version_below_vendor_fix"))
        self.assertEqual(version_match_detail(distro,package,replace(rule,fixed_version=None),compare),
                         ("VERSION_UNDETERMINED","no_fixed_version"))
        self.assertEqual(version_match_detail(distro,replace(package,source_version=""),rule,compare),
                         ("VERSION_UNDETERMINED","installed_source_version_missing"))
        self.assertEqual(version_match_detail(distro,package,replace(rule,release="24.04"),compare),
                         ("VERSION_UNDETERMINED","distribution_scope_mismatch"))

    def test_rpm_release_and_multi_cve(self):
        record = {"id":"RLSA-2025:1","related":["CVE-2025-1234"],"affected":[affected(
            "Rocky Linux:9","openssl","pkg:rpm/rocky-linux/openssl?arch=x86_64&distro=rocky-linux-9")]}
        rule = next(record_rules(record,"rocky")).rule
        rocky = detect_distribution("ID=rocky\nVERSION_ID=9.5")
        alma = detect_distribution("ID=almalinux\nVERSION_ID=9.5")
        pkg = Package("openssl","0:1.0-1","x86_64")
        compare = partial(compare_versions,"rpm")
        kwargs = {"origin_verified":True,"verified_scopes":(rule.scope_key,)}
        self.assertEqual(evaluate(rocky,pkg,rule,compare,**kwargs).status,Status.VULNERABLE)
        self.assertEqual(evaluate(alma,pkg,rule,compare,**kwargs).status,Status.UNKNOWN)
        record["related"].append("CVE-2025-1235")
        self.assertTrue(all(not r.rule.scope_verified for r in record_rules(record,"rocky")))

    def test_osv_scopes_skip_irrelevant_releases_before_rule_expansion(self):
        record={"id":"UBUNTU-CVE-2026-1234","affected":[affected("Ubuntu:"+r+":LTS",
            "openssl","pkg:deb/ubuntu/openssl?arch=source") for r in ("22.04","24.04","26.04")]}
        self.assertEqual([x.rule.release for x in record_rules(record,"ubuntu",scopes={("ubuntu","26.04")})],["26.04"])
        self.assertEqual(list(record_rules(record,"ubuntu",scopes={("rhel","9")})),[])

    def test_canonical_tar_archive(self):
        record={"id":"UBUNTU-CVE-2026-1234","affected":[affected("Ubuntu:26.04:LTS",
            "openssl","pkg:deb/ubuntu/openssl?arch=source")]}
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode="w:xz") as archive:
            raw=json.dumps(record).encode()
            info=tarfile.TarInfo("osv/cve/test.json")
            info.size=len(raw)
            archive.addfile(info,io.BytesIO(raw))
        result=list(OSV_SOURCES["osv-ubuntu"][1](stream.getvalue()))
        self.assertEqual(len(result),1)
        self.assertEqual(result[0].rule.release,"26.04")
        self.assertEqual(result[0].rule.fixed_version,"1.0-2")
        from unittest.mock import patch
        with patch("patchbeacon.osv_sources.MAX_TAR_EXPANDED",1):
            with self.assertRaisesRegex(ValueError,"expansion limits"):
                list(archive_rules(stream.getvalue(),"ubuntu"))

    def test_safe_feed_error_messages(self):
        from patchbeacon.linux_storage import feed_error
        self.assertEqual(feed_error(ValueError("Response exceeds configured safety limit")),
                         "Response exceeds configured safety limit")
        self.assertEqual(feed_error(ValueError("password=secret")), "ValueError")

    def test_suse_binary_expansion_and_archive(self):
        record = {"id":"SUSE-SU-2025:1","related":["CVE-2025-1234"],"affected":[affected(
            "SUSE:Linux Enterprise Server 15 SP6","openssl","pkg:rpm/suse/openssl",
            specific={"binaries":[{"libssl":"1.0-3","openssl":"1.0-2"}]})]}
        stream = io.BytesIO()
        with zipfile.ZipFile(stream,"w") as archive:
            archive.writestr("test.json",json.dumps(record))
        rules = [r.rule for r in archive_rules(stream.getvalue(),"sles")]
        self.assertEqual({r.package:r.fixed_version for r in rules},{"openssl":"1.0-2","libssl":"1.0-3"})
        record["withdrawn"] = "2026-01-01T00:00:00Z"
        self.assertEqual(list(record_rules(record,"sles")),[])
