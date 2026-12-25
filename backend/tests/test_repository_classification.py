import unittest
from patchbeacon.repository_inventory import endpoint, apt_sources
from patchbeacon.repository_intelligence import classify_repository
from patchbeacon.repository_decisions import repository_scope

class RepositoryClassificationTests(unittest.TestCase):
    def test_ubuntu_sources_without_live(self):
        repos=list(apt_sources("""Types: deb
URIs: http://de.archive.ubuntu.com/ubuntu/
Suites: resolute resolute-updates resolute-backports
Components: main restricted universe multiverse

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: resolute-security
Components: main restricted universe multiverse
""",True))
        self.assertEqual(len(repos),16)
        for repo in repos:
            for status in (None,"LIVE_CHECK_TIMEOUT","NO_APPROVED_POLICY","FAILED_OR_UNVERIFIED","FETCHED"):
                result=classify_repository("ubuntu",dict(repo,live_index_status=status))
                self.assertEqual(result["repository_classification"],"distribution")
                self.assertEqual(result["live_index_status"],status)
                self.assertNotIn("repository_visibility",result)
                self.assertNotIn("live_trust_source",result)

    def test_supported_vendor_domains(self):
        examples={"debian":"https://deb.debian.org/debian","rhel":"https://cdn.redhat.com/content",
                  "fedora":"https://mirrors.fedoraproject.org/metalink","rocky":"https://dl.rockylinux.org/pub/rocky",
                  "almalinux":"https://repo.almalinux.org/almalinux","opensuse":"https://download.opensuse.org/repositories",
                  "sles":"https://updates.suse.com","kali":"http://http.kali.org/kali",
                  "arch":"https://geo.mirror.pkgbuild.com","manjaro":"https://repo.manjaro.org"}
        for distro,url in examples.items():
            self.assertEqual(classify_repository(distro,{"endpoints":[endpoint(url)]})["repository_classification"],"distribution")

    def test_scope_and_spoofing(self):
        inventory=dict(distribution="ubuntu",release="26.04")
        repo=dict(id="same",endpoints=[endpoint("https://archive.ubuntu.com/ubuntu")])
        self.assertNotEqual(repository_scope(inventory,repo),repository_scope(dict(inventory,release="24.04"),repo))
        self.assertNotEqual(repository_scope(inventory,repo),repository_scope(inventory,dict(repo,endpoints=[endpoint("https://archive.ubuntu.com/other")])))
        self.assertIsNone(repository_scope(inventory,dict(repo,endpoints=[])))
        for url in ("https://ubuntu.com.example.org/ubuntu","https://evilubuntu.com/ubuntu","https://mirror.example/ubuntu"):
            self.assertEqual(classify_repository("ubuntu",dict(repo,endpoints=[endpoint(url)]))["repository_classification"],"unclassified")
