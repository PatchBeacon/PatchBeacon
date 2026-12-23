"""Independent, fail-closed repository trust verification."""
from pathlib import Path
import hashlib
import re
import subprocess
import tempfile
from urllib.parse import urljoin, urlsplit, unquote

STRONG = {"sha256", "sha384", "sha512"}
FINGERPRINT = re.compile(r"(?:[A-F0-9]{40}|[A-F0-9]{64})")

def checked_digest(data, algorithm, expected, size=None):
    if algorithm not in STRONG or not isinstance(expected,str):
        raise ValueError("Unsupported checksum")
    if size is not None and len(data) != size:
        raise ValueError("Content size mismatch")
    if hashlib.new(algorithm,data).hexdigest() != expected.lower():
        raise ValueError("Content checksum mismatch")

def relative_url(base, path):
    """No traversal, arbitrary origin, credentials or query from feed metadata."""
    parsed = urlsplit(path)
    decoded = unquote(path)
    if (parsed.scheme or parsed.netloc or parsed.query or parsed.fragment
            or path.startswith("/") or "\\" in decoded
            or any(p in ("",".","..") for p in decoded.split("/"))
            or any(ord(c)<32 or c.isspace() for c in decoded)
            or "%" in decoded):
        raise ValueError("Unsafe repository path")
    return urljoin(base.rstrip("/")+"/",path)

class KeyVerifier:
    def __init__(self, keyring, fingerprints):
        self.keyring = Path(keyring)
        self.pins = {f.upper() for f in fingerprints}
        if not self.pins or not all(FINGERPRINT.fullmatch(f) for f in self.pins):
            raise ValueError("Explicit full key fingerprints required")
        if not self.keyring.is_absolute() or not self.keyring.is_file():
            raise ValueError("An existing absolute local public key file is required")
        if self.keyring.stat().st_size > 8*1024*1024:
            raise ValueError("Keyring too large")

    def __enter__(self):
        self.temp = tempfile.TemporaryDirectory(prefix="patchbeacon-trust-")
        self.home = Path(self.temp.name)
        try:
            self.gpg("--import", str(self.keyring))
            listing = self.gpg("--with-colons","--list-keys").stdout
            primaries = set()
            primary = False
            invalid = False
            for line in listing.splitlines():
                fields = line.decode("utf-8",errors="replace").split(":")
                if fields[0] == "pub":
                    primary = True
                    invalid = fields[1] in ("r","e","d","i")
                elif fields[0] == "fpr" and primary:
                    if not invalid:
                        primaries.add(fields[9])
                    primary = False
            if not self.pins <= primaries:
                raise ValueError("Pinned public key absent")
            return self
        except BaseException:
            self.temp.cleanup()
            raise

    def __exit__(self,*exc):
        self.temp.cleanup()

    def gpg(self,*args,check=True):
        return subprocess.run(["gpg","--no-options","--homedir",str(self.home),
            "--batch","--no-tty","--no-auto-key-retrieve","--status-fd","2",*args],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,stdin=subprocess.DEVNULL,
            timeout=60,check=check)

    def verify(self, payload, signature=None):
        data = self.home/"data"
        data.write_bytes(payload)
        if signature is None:
            result = self.gpg("--decrypt",str(data),check=False)
        else:
            sig = self.home/"signature"
            sig.write_bytes(signature)
            result = self.gpg("--verify",str(sig),str(data),check=False)
        valid = []
        bad = False
        for line in result.stderr.splitlines():
            if not line.startswith(b"[GNUPG:] "):
                continue
            fields = line.decode("ascii",errors="replace").split()
            if fields[1] in ("BADSIG","ERRSIG","EXPSIG","EXPKEYSIG","REVKEYSIG","KEYEXPIRED","SIGEXPIRED"):
                bad = True
            if fields[1] == "VALIDSIG" and len(fields)>=12:
                # Signing fingerprint and primary fingerprint are distinct.
                if fields[11] in self.pins and fields[9] in ("8","9","10","12","14"):
                    valid.append(fields[11])
        if bad or result.returncode or not valid:
            raise ValueError("Signature not valid under pinned trust policy")
        return (result.stdout if signature is None else payload), sorted(set(valid))

    def export_pins(self):
        return self.gpg("--armor","--export",*sorted(self.pins)).stdout

    def verify_rpm(self,payload,name,version,arch):
        """Use a disposable RPM database; never import into the system database."""
        rpmdb = self.home/"rpmdb"
        rpmdb.mkdir(exist_ok=True)
        key = self.home/"rpm-key.asc"
        key.write_bytes(self.export_pins())
        package = self.home/"package.rpm"
        package.write_bytes(payload)
        def run(tool,*args):
            return subprocess.run([tool,"--dbpath",str(rpmdb),*args],capture_output=True,
                stdin=subprocess.DEVNULL,timeout=60,check=True,
                env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(self.home)}).stdout
        run("rpm","--initdb")
        run("rpmkeys","--import",str(key))
        output = run("rpmkeys","--checksig","--verbose",str(package)).decode("ascii",errors="replace")
        # A digest-only RPM is not signed; reject weak SHA1/MD5 signatures.
        if not re.search(r"(?im)^\s*(?=[^\n]*signature)(?=[^\n]*(?:SHA256|SHA384|SHA512))[^\n]*:\s*OK\s*$",output):
            raise ValueError("RPM has no verified strong signature")
        if not re.search(r"(?im)^\s*(?=[^\n]*payload)(?=[^\n]*digest)(?=[^\n]*(?:SHA256|SHA384|SHA512))[^\n]*:\s*OK\s*$",output):
            raise ValueError("RPM has no verified strong payload digest")
        header = run("rpm","-qp","--qf","%{NAME}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}|%{ARCH}",str(package)).decode()
        if header != f"{name}|{version}|{arch}":
            raise ValueError("RPM identity mismatch")
