"""The green completion label must never hide unresolved scan failures."""
import unittest
from patchbeacon.scan_diagnostics import partial_reasons, display_status, saved_reasons

def finding(version, cve="CVE-2099-1234", **extra):
    return dict(dict(status="UNKNOWN",reason="unverified_vendor_product_stream",
                     version_match=version,cve=cve),**extra)

def report(findings):
    return dict(distribution="ubuntu",release="26.04",scope_rule_sources=["osv-ubuntu"],
        feed_versions=[dict(source="osv-ubuntu",recently_checked=True)],
        findings=findings,repository_observation=dict(mode="cache_only",issues=[],repositories=[]))

class ScanPresentationTests(unittest.TestCase):
    def test_known_limits_are_green_and_counts_are_not_unique_rules(self):
        findings=[finding("FIX_MET"),finding("FIX_MET"),finding("WILL_NOT_FIX"),
                  finding("FIX_IN_PROGRESS"),finding("FIX_REQUIRES_UBUNTU_PRO"),
                  finding("FIX_NEEDED_UBUNTU_PRO"),finding("FIX_DEFERRED"),
                  finding("NO_FIX_AVAILABLE"),finding("VENDOR_INVESTIGATING","CVE-2099-1235")]
        r=partial_reasons(report(findings))
        self.assertEqual(len(r),1)
        self.assertEqual(r[0]["code"],"known_limitations")
        self.assertEqual(r[0]["count"],9)
        self.assertEqual(r[0]["unique_cves"],2)
        self.assertEqual(next(x for x in r[0]["breakdown"] if x["version_match"]=="FIX_MET")["count"],2)
        self.assertEqual(display_status("PARTIAL",r),"OK_WITH_LIMITATIONS")
        self.assertEqual(display_status("FAILED",r),"FAILED")
        self.assertEqual(display_status("RUNNING",r),"RUNNING")
        self.assertEqual(saved_reasons("PARTIAL",dict(partial_reasons=r),{}),r)

    def test_unresolved_regular_fix_or_bad_feed_remains_yellow(self):
        for other in (finding("FIX_NEEDED"),finding("VENDOR_STATUS_UNCLEAR",version_match_reason="vendor_vex_feed_missing"),
                      finding("VERSION_UNDETERMINED",version_match_reason="version_comparison_failed"),
                      finding("FIX_MET",reason="architecture_mismatch"),
                      finding("FIX_NEEDED",status="VULNERABLE")):
            r=partial_reasons(report([finding("FIX_MET"),other]))
            self.assertEqual(display_status("PARTIAL",r),"PARTIAL")
        for change in (dict(feed_versions=[]),dict(scope_rule_sources=[]),
                       dict(feed_versions=[dict(source="osv-ubuntu",recently_checked=False)]),
                       dict(repository_observation=None),
                       dict(repository_observation=dict(mode="cache_and_live",issues=[],repositories=[
                           dict(enabled=True,kind="deb",live_index_status="LIVE_CHECK_TIMEOUT")]))):
            r=partial_reasons(dict(report([finding("FIX_MET")]),**change))
            self.assertEqual(display_status("PARTIAL",r),"PARTIAL")

    def test_old_summaries_and_missing_evidence_are_not_promoted(self):
        old=report([])
        self.assertEqual(display_status("PARTIAL",saved_reasons("PARTIAL",old,{"UNKNOWN":92089})),"PARTIAL")
        self.assertEqual(display_status("PARTIAL",[]),"PARTIAL")
        self.assertEqual(display_status("COMPLETED",[]),"COMPLETED")
