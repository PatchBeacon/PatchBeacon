"""Regression coverage for the Ubuntu Pro pip fix reported by the user."""
from dataclasses import replace
from datetime import datetime, timezone
from functools import partial
import unittest
from patchbeacon.osv_sources import record_rules
from patchbeacon.linux_inventory import detect_distribution,Package
from patchbeacon.linux_versions import compare_versions
from patchbeacon.package_matching import version_match_detail
from patchbeacon.repository_inventory import apt_sources,candidate
from patchbeacon.repository_intelligence import RepositoryIntelligence
from patchbeacon.ubuntu_channels import APPS,INFRA,PRO,FIPS,REALTIME,STANDARD,fix_channel,repo_channel

INSTALLED="25.1.1+dfsg-1ubuntu2"
FIXED=INSTALLED+"+esm3"
RECORD={"id":"UBUNTU-CVE-2025-66471","affected":[{
    "package":{"ecosystem":"Ubuntu:Pro:26.04:LTS","name":"python-pip",
               "purl":"pkg:deb/ubuntu/python-pip@"+FIXED+"?arch=source&distro=esm-apps/resolute"},
    "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":FIXED}]}],
    "ecosystem_specific":{"availability":"Available with Ubuntu Pro: https://ubuntu.com/pro"}}]}
def fixture():
    rule=next(record_rules(RECORD,"ubuntu")).rule
    distro=detect_distribution("ID=ubuntu\nVERSION_ID=26.04")
    package=Package("python3-pip-whl",INSTALLED,"all","python-pip",INSTALLED)
    return distro,package,rule

class UbuntuChannelTests(unittest.TestCase):
    def test_pip_pro_boundary_and_installed_versions(self):
        distro,package,rule=fixture()
        compare=partial(compare_versions,"deb")
        self.assertEqual(fix_channel(rule),APPS)
        self.assertEqual(version_match_detail(distro,package,rule,compare),
                         ("FIX_REQUIRES_UBUNTU_PRO","ubuntu_pro_fix_channel_required"))
        for installed in (FIXED,INSTALLED+"+esm6"):
            p=replace(package,version=installed,source_version=installed)
            self.assertEqual(version_match_detail(distro,p,rule,compare)[0],"FIX_MET")
        p=replace(package,source_version="25.1.1+dfsg-1ubuntu3")
        self.assertEqual(version_match_detail(distro,p,rule,compare),
                         ("VERSION_UNDETERMINED","ubuntu_pro_installed_stream_unconfirmed"))
        base=replace(rule,scope_key="Ubuntu:26.04:LTS|distro=resolute",fixed_version="25.1.1+dfsg-1ubuntu3")
        self.assertEqual(fix_channel(base),STANDARD)
        self.assertEqual(version_match_detail(distro,package,base,compare)[0],"FIX_NEEDED")
        self.assertEqual(fix_channel(replace(rule,scope_key=None)),PRO)
        self.assertEqual(fix_channel(replace(rule,scope_key="Ubuntu:Pro:26.04:LTS|distro=esm-infra/resolute")),INFRA)
        self.assertEqual(fix_channel(replace(rule,scope_key="Ubuntu:Pro:FIPS-updates:26.04:LTS")),FIPS)
        self.assertEqual(fix_channel(replace(rule,scope_key="Ubuntu:Pro:26.04:LTS:Realtime:Kernel")),REALTIME)

    def test_only_exact_enabled_channel_candidates(self):
        distro,package,rule=fixture()
        for uri,suite,enabled,decision,expected in [
            ("https://archive.ubuntu.com/ubuntu","resolute-updates",True,"trusted",False),
            ("https://esm.ubuntu.com/infra/ubuntu","resolute-infra-security",True,"trusted",False),
            ("https://esm.ubuntu.com/apps/ubuntu","noble-apps-security",True,"trusted",False),
            ("https://esm.ubuntu.com/infra/ubuntu","resolute-apps-security",True,"trusted",False),
            ("https://esm.ubuntu.com.example.org/apps/ubuntu","resolute-apps-security",True,"trusted",False),
            ("https://esm.ubuntu.com/apps/ubuntu","resolute-apps-security",False,"trusted",False),
            ("https://esm.ubuntu.com/apps/ubuntu","resolute-apps-security",True,"untrusted",False),
            ("https://esm.ubuntu.com/apps/ubuntu","resolute-apps-security",True,"trusted",True)]:
            with self.subTest(uri=uri,suite=suite,enabled=enabled,decision=decision):
                repo=next(apt_sources(f"deb {uri} {suite} main"))
                repo.update(enabled=enabled,manual_trust=decision)
                row=candidate(package.name,"all",FIXED,repo["id"],True,"python-pip",FIXED)
                report=dict(observed_at=datetime.now(timezone.utc).isoformat(),issues=[],repositories=[repo],candidates=[row])
                intel=RepositoryIntelligence(distro,report)
                result=intel.inspect(package,rule)
                self.assertEqual(bool(result["matching_candidates"]),expected)
                self.assertEqual(intel.fix_channel_configured(rule),True if expected else None)
                if expected:
                    self.assertEqual(result["status"],"FIX_VERSION_IN_TRUSTED_CACHE")
                    self.assertEqual(result["matching_candidates"][0]["fix_channel"],APPS)
                    base=replace(rule,scope_key="Ubuntu:26.04:LTS|distro=resolute",fixed_version=INSTALLED+"ubuntu3")
                    self.assertFalse(intel.inspect(package,base)["matching_candidates"])
