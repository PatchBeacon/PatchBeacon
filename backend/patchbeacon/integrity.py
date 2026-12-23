"""Verify downloaded content against provider-published integrity data."""
import hashlib
import re
import subprocess
import tempfile
from urllib.parse import urlsplit
from pathlib import Path
import httpx

def optional_get(client, url, max_bytes=2 * 1024 * 1024):
    try:
        return client.get(url, max_bytes=max_bytes).content
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in (404, 410):
            return None
        raise

HASH_ALGORITHMS = {
    "sha256": "sha256", "sha384": "sha384", "sha512": "sha512",
    "sha3-256": "sha3_256", "sha3-512": "sha3_512",
}

def verify_hash(payload: bytes, hash_file: bytes, algorithm="sha256"):
    fields = hash_file.decode("ascii").strip().split()
    if not fields or algorithm not in HASH_ALGORITHMS:
        raise ValueError("Missing or unsupported checksum")
    expected = fields[0].lower()
    actual = hashlib.new(HASH_ALGORITHMS[algorithm], payload).hexdigest()
    if not re.fullmatch(r"[a-f0-9]+", expected) or expected != actual:
        raise ValueError("Checksum mismatch")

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
        if self.home and self.fingerprints:
            return
        if self.home:
            self.home.cleanup()
        self.home = tempfile.TemporaryDirectory(prefix="patchbeacon-gpg-")
        for entry in self.keys:
            fingerprint = entry["fingerprint"].upper()
            if not re.fullmatch(r"[A-F0-9]{40}|[A-F0-9]{64}", fingerprint):
                raise ValueError("Invalid OpenPGP fingerprint")
            key = self.client.get(entry["url"], max_bytes=2 * 1024 * 1024).content
            listing = self.gpg("--with-colons", "--import-options", "show-only", "--dry-run", "--import", data=key)
            primaries = []
            expect_primary = False
            for line in listing.decode("utf-8", errors="replace").splitlines():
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
        """Return evidence of the integrity checks that actually succeeded."""
        evidence = {}
        urls = list(dict.fromkeys([ref.hash_url or ref.url + ".sha256"] +
                                  [ref.url + "." + algorithm for algorithm in HASH_ALGORITHMS]))
        for url in urls:
            algorithm = urlsplit(url).path.rsplit(".", 1)[-1]
            if algorithm not in HASH_ALGORITHMS:
                continue
            checksum = optional_get(self.client, url)
            if checksum is not None:
                verify_hash(payload, checksum, algorithm)
                evidence.update(checksum_algorithm=algorithm, checksum_bytes=checksum)
                break
        if not evidence and self.required:
            raise ValueError("Trusted provider checksum is missing")
        signature = optional_get(self.client, ref.signature_url or ref.url + ".asc")
        if signature is None:
            if self.required:
                raise ValueError("Trusted provider signature is missing")
            return evidence
        if not self.keys:
            raise ValueError("Signature exists but no provider key is advertised")
        self.prepare_keys()
        path = Path(self.home.name)
        document = path / "document.json"
        detached = path / "document.sig"
        document.write_bytes(payload)
        detached.write_bytes(signature)
        output = self.gpg("--status-fd", "1", "--verify", str(detached), str(document))
        valid = [line.decode("ascii").split() for line in output.splitlines()
                 if line.startswith(b"[GNUPG:] VALIDSIG ")]
        for parts in valid:
            if parts[2] in self.fingerprints or parts[-1] in self.fingerprints:
                evidence.update(signature_bytes=signature, signing_fingerprint=parts[2],
                                primary_fingerprint=parts[-1] if parts[-1] in self.fingerprints else parts[2])
                return evidence
        raise ValueError("Signature not issued by an advertised provider key")
