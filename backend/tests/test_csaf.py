"""Unit tests for CSAF ingestion without external HTTP calls."""
import hashlib
import unittest
from unittest.mock import patch
import httpx
from patchbeacon.discovery import discover_providers
from patchbeacon.downloader import directory_documents, rolie_documents, distributions
from patchbeacon.integrity import verify_hash
from patchbeacon.transport import public_addresses
from patchbeacon.validation import strict_json

class Client:
    def __init__(self, resources):
        self.resources = resources

    def get(self, url, **kwargs):
        value = self.resources[url]
        request = httpx.Request("GET", url)
        if isinstance(value, dict):
            return httpx.Response(200, json=value, request=request)
        return httpx.Response(200, text=value, request=request)

class CsafTests(unittest.TestCase):
    def test_discovery_deduplicates(self):
        direct = "https://bsi.example/provider.json"
        aggregator = "https://bsi.example/aggregator.json"
        other = "https://vendor.example/provider.json"
        client = Client({aggregator: {"csaf_providers": [
            {"metadata": {"url": direct}}, {"metadata": {"url": other}}],
            "csaf_publishers": [{"metadata": {"url": other}}]}})
        self.assertEqual(discover_providers(client, direct, aggregator), [direct, other])

    def test_directory_index_and_changes(self):
        root = "https://vendor.example/csaf/"
        client = Client({root+"index.txt": "2025/a.json\n2026/b.json\n",
                         root+"changes.csv": '2026/b.json, "2026-01-01T00:00:00Z"\n'})
        refs = list(directory_documents(client, root))
        self.assertEqual(len(refs), 2)
        self.assertIsNone(refs[0].updated)
        self.assertEqual(refs[1].updated, "2026-01-01T00:00:00Z")

    def test_directory_rejects_traversal(self):
        root = "https://vendor.example/csaf/"
        client = Client({root+"index.txt": "../x.json", root+"changes.csv": ""})
        with self.assertRaises(ValueError):
            list(directory_documents(client, root))

    def test_rolie_pagination(self):
        root = "https://vendor.example/"
        client = Client({root+"feed.json": {"feed": {"entry": [
            {"content": {"src": "a.json"}, "updated": "one"}],
            "link": [{"rel": "next", "href": "next.json"}]}},
            root+"next.json": {"feed": {"entry": [
                {"content": {"src": "b.json"}}], "link": [{"rel": "next", "href": "feed.json"}]}}})
        self.assertEqual([r.url for r in rolie_documents(client, root+"feed.json")],
                         [root+"a.json", root+"b.json"])

    def test_public_distributions_only(self):
        feeds = {"distributions": [{"rolie": {"feeds": [
            {"tlp_label": "GREEN", "url": "https://example.org/green"},
            {"tlp_label": "WHITE", "url": "https://example.org/white"}]}}]}
        self.assertEqual(list(distributions(feeds)), [("rolie", "https://example.org/white")])

    def test_checksum(self):
        payload = b"test"
        verify_hash(payload, hashlib.sha256(payload).hexdigest().encode())
        with self.assertRaises(ValueError):
            verify_hash(payload, b"0"*64)

    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            strict_json(b'{"x":1,"x":2}')
        with self.assertRaises(ValueError):
            strict_json(b'{"x":NaN}')

    @patch("patchbeacon.transport.socket.getaddrinfo")
    def test_private_address_rejected(self, resolve):
        resolve.return_value = [(2, 1, 6, "", ("127.0.0.1", 443))]
        with self.assertRaises(ValueError):
            public_addresses("test.example")

if __name__ == "__main__":
    unittest.main()
