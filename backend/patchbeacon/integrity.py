"""Verify downloaded content against provider-published integrity data."""
import hashlib
import re
import subprocess
import tempfile
from pathlib import Path
import httpx

def optional_get(client, url, max_bytes=2 * 1024 * 1024):
    try:
        return client.get(url, max_bytes=max_bytes).content
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in (404, 410):
            return None
        raise

def verify_hash(payload: bytes, hash_file: bytes):
    expected = hash_file.decode("ascii").strip().split()[0].lower()
    if not re.fullmatch(r"[a-f0-9]{64}", expected) or expected != hashlib.sha256(payload).hexdigest():
        raise ValueError("SHA-256 checksum mismatch")

class ProviderIntegrity:
    def __init__(self, client, metadata):
        self.client = client
        self.required = metadata.get("role") == "csaf_trusted_provider"
        self.keys = metadata.get("public_openpgp_keys", [])
        self.home = None
        self.fingerprints = set()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.home:
            self.home.cleanup()

    def gpg(self, *args, data=None):
        return subprocess.run(
            ["gpg", "--homedir", self.home.name, "--batch", "--no-tty", "--no-options",
             "--no-auto-key-retrieve", *args], input=data, capture_output=True,
            timeout=30, check=True).stdout

    def prepare_keys(self):
        if self.home:
            return
        self.home = tempfile.TemporaryDirectory(prefix="patchbeacon-gpg-")
        for entry in self.keys:
            fingerprint = entry["fingerprint"].upper()
            if not re.fullmatch(r"[A-F0-9]{40}|[A-F0-9]{64}", fingerprint):
                raise ValueError("Invalid OpenPGP fingerprint")
            key = self.client.get(entry["url"], max_bytes=2 * 1024 * 1024).content
            listing = self.gpg("--with-colons", "--import-options", "show-only", "--dry-run", "--import", data=key)
            primaries = []
            expect_primary = False
            for line in listing.decode("utf-8").splitlines():
                fields = line.split(":")
                if fields[0] == "pub":
                    expect_primary = True
                elif fields[0] == "fpr" and expect_primary:
                    primaries.append(fields[9].upper())
                    expect_primary = False
            if primaries != [fingerprint]:
                raise ValueError("OpenPGP key does not match advertised fingerprint")
            self.gpg("--import", data=key)
            self.fingerprints.add(fingerprint)

    def verify(self, ref, payload):
        checksum = optional_get(self.client, ref.hash_url or ref.url + ".sha256")
        if checksum is not None:
            verify_hash(payload, checksum)
        elif self.required:
            raise ValueError("Trusted provider checksum is missing")
        signature = optional_get(self.client, ref.signature_url or ref.url + ".asc")
        if signature is None:
            if self.required:
                raise ValueError("Trusted provider signature is missing")
            return
        if not self.keys:
            raise ValueError("Signature exists but no provider key is advertised")
        self.prepare_keys()
        path = Path(self.home.name)
        document = path / "document.json"
        detached = path / "document.sig"
        document.write_bytes(payload)
        detached.write_bytes(signature)
        output = self.gpg("--status-fd", "1", "--verify", str(detached), str(document))
        valid = [line.split() for line in output.decode("utf-8").splitlines()
                 if line.startswith("[GNUPG:] VALIDSIG ")]
        if not any(parts[2] in self.fingerprints or parts[-1] in self.fingerprints for parts in valid):
            raise ValueError("Signature not issued by an advertised provider key")
