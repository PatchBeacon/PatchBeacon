"""Official Ubuntu country mirror policies retain exact scope and key pins."""
from unittest import TestCase
from patchbeacon.linux_inventory import detect_distribution
from patchbeacon.repository_inventory import apt_sources
from patchbeacon.trust_catalog import distribution_policy, UBUNTU_ARCHIVE

class UbuntuCountryMirrorsTests(TestCase):
    def setUp(self):
        self.distro=detect_distribution("ID=ubuntu\nVERSION_ID=26.04\nVERSION_CODENAME=resolute")

    def policy(self,uri,suite="resolute",component="main",extra=""):
        repo=next(apt_sources(f"Types: deb\nURIs: {uri}\nSuites: {suite}\nComponents: {component}\n{extra}",True))
        return distribution_policy(self.distro,repo,"x86_64")

    def test_exact_reported_configuration(self):
        rows=list(apt_sources("""Types: deb
URIs: http://de.archive.ubuntu.com/ubuntu/
Suites: resolute resolute-updates resolute-backports
Components: main restricted universe multiverse

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: resolute-security
Components: main restricted universe multiverse
""",True))
        self.assertEqual(len(rows),16)
        for repo in rows:
            policy=distribution_policy(self.distro,repo,"x86_64")
            self.assertIsNotNone(policy,repo)
            self.assertEqual(policy["fingerprints"],[UBUNTU_ARCHIVE])
            self.assertEqual(policy["suite"],repo["suite"])
            self.assertEqual(policy["component"],repo["component"])
            self.assertEqual(policy["base_url"],repo["endpoints"][0]["origin"].replace("http:","https:")+"/ubuntu")

    def test_other_country_and_https(self):
        for uri in ("https://fr.archive.ubuntu.com/ubuntu","http://us.archive.ubuntu.com/ubuntu/"):
            self.assertIsNotNone(self.policy(uri))

    def test_no_broad_trust(self):
        for uri in ("http://de.archive.ubuntu.com.evil.example/ubuntu","http://de.archive.ubuntu.com:8080/ubuntu","http://de.archive.ubuntu.com/custom","http://aab.archive.ubuntu.com/ubuntu","http://mirror.example/ubuntu"):
            self.assertIsNone(self.policy(uri),uri)
        self.assertIsNone(self.policy("http://de.archive.ubuntu.com/ubuntu","noble"))
        self.assertIsNone(self.policy("http://de.archive.ubuntu.com/ubuntu",component="custom"))
        self.assertIsNone(self.policy("http://de.archive.ubuntu.com/ubuntu",extra="Trusted: yes"))
        self.assertIsNone(self.policy("http://de.archive.ubuntu.com/ubuntu",extra="Enabled: no"))
