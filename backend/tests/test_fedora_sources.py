import gzip
import hashlib
import unittest
from types import SimpleNamespace
from patchbeacon.fedora_sources import updateinfo_rules, UpdateinfoClient

XML = b"""<updates><update type="security" status="stable">
<id>FEDORA-2024-example</id><references><reference type="cve" id="CVE-2024-1234"/></references>
<pkglist><collection><package name="openssl" epoch="1" version="3.0" release="2.fc40" arch="x86_64"/></collection></pkglist>
</update></updates>"""

class FedoraTests(unittest.TestCase):
    def test_scoped_fix(self):
        rows = list(updateinfo_rules(gzip.compress(XML), "40", "https://example.org/"))
        self.assertEqual(len(rows), 1)
        rule = rows[0].rule
        self.assertEqual((rule.cve, rule.distribution, rule.release, rule.fixed_version),
                         ("CVE-2024-1234", "fedora", "40", "1:3.0-2.fc40"))
        self.assertTrue(rule.scope_verified)
        self.assertEqual(rule.architecture, "x86_64")
        self.assertIn("repo=", rule.scope_key)

    def test_checksum(self):
        data = gzip.compress(XML)
        class Client:
            def get(self, url, *, max_bytes):
                if url.endswith("repomd.xml"):
                    return SimpleNamespace(content=(
                        '<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="updateinfo">'
                        '<checksum type="sha256">' + hashlib.sha256(data).hexdigest() +
                        '</checksum><location href="repodata/update.xml.gz"/></data></repomd>'
                    ).encode())
                return SimpleNamespace(content=self.payload)
        client = Client()
        client.payload = data
        reader = UpdateinfoClient(client, "https://example.org/")
        self.assertEqual(reader.get("", headers={}, max_bytes=100000).content, data)
        client.payload = b"invalid"
        with self.assertRaises(ValueError):
            reader.get("", headers={}, max_bytes=100000)
