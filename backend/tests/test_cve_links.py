import unittest
from patchbeacon.cve_links import cert_page,distribution_link,https_url

class SourceLinksTests(unittest.TestCase):
    def test_cert(self):
        source="https://wid.cert-bund.de/csaf/test.json"
        url="https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-1234"
        self.assertEqual(cert_page("bsi-test",source,[dict(category="self",url=url)],[]),url)
        self.assertEqual(cert_page("WID-SEC-2026-1234",source,[],[]),url)
        self.assertEqual(cert_page("WID-SEC-W-2026-1234",source,[],[]),url)
        self.assertIsNone(cert_page("bsi-test",source,[dict(category="self",url="javascript:alert(1)")],[]))
        self.assertIsNone(cert_page("WID-SEC-2026-1234","https://evil.example/x",[],[]))
    def test_distribution(self):
        cve="CVE-2026-1234"
        self.assertEqual(distribution_link(cve,"ubuntu"),"https://ubuntu.com/security/"+cve)
        self.assertEqual(distribution_link(cve,"almalinux","9.6","ALSA-2026:1234"),"https://errata.almalinux.org/9/ALSA-2026-1234.html")
        self.assertIsNone(distribution_link(cve,"kali"))
        self.assertIsNone(https_url("https://user:pass@example.org/"))
