"""Cryptographic tests use actual temporary GnuPG keys, not mocked signatures."""
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from types import SimpleNamespace
import gzip
import io
import tarfile
import base64
import hashlib
import subprocess
import tempfile
import unittest
import httpx
from patchbeacon.repository_trust import KeyVerifier, checked_digest, relative_url
from patchbeacon.repository_live import apt_index, verify_artifact, collect_live, pacman_index
from patchbeacon.trust_catalog import docker_policy
from patchbeacon.repository_inventory import RepositoryReport, apt_sources
from patchbeacon.linux_inventory import detect_distribution, Package
from patchbeacon.repository_intelligence import RepositoryIntelligence
from patchbeacon.package_matching import Rule

class Client:
    def __init__(self, resources):
        self.resources=resources
    def __enter__(self):
        return self
    def __exit__(self,*args):
        pass
    def get(self,url,max_bytes):
        if url not in self.resources:
            response=httpx.Response(404,request=httpx.Request("GET",url))
            response.raise_for_status()
        data=self.resources[url]
        if len(data)>max_bytes:
            raise ValueError("Too large")
        return SimpleNamespace(content=data)

class TrustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.root=Path(cls.tmp.name)
        cls.home=cls.root/"gnupg"
        cls.home.mkdir(mode=0o700)
        cls.gpg("--quick-generate-key","PatchBeacon test <test@example.invalid>","ed25519","sign","1d")
        cls.fingerprint=next(line.split(":")[9] for line in cls.gpg("--with-colons","--list-keys").decode().splitlines() if line.startswith("fpr:"))
        cls.key=cls.root/"key.gpg"
        cls.key.write_bytes(cls.gpg("--export",cls.fingerprint))
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    @classmethod
    def gpg(cls,*args,data=None):
        return subprocess.run(["gpg","--homedir",str(cls.home),"--batch","--no-options",
            "--yes","--pinentry-mode","loopback","--passphrase","",*args],
            input=data,capture_output=True,check=True,timeout=60).stdout
    def signed(self,raw):
        return self.gpg("--armor","--clearsign",data=raw)
    def test_pinned_key_and_tamper(self):
        message=b"Repository manifest\n"
        sig=self.gpg("--detach-sign",data=message)
        with KeyVerifier(self.key,[self.fingerprint]) as verifier:
            self.assertEqual(verifier.verify(message,sig)[0],message)
            self.assertEqual(verifier.verify(self.signed(message))[0],message)
            with self.assertRaises(ValueError):
                verifier.verify(message+b"x",sig)
        with self.assertRaises(ValueError):
            with KeyVerifier(self.key,["A"*40]):
                pass

    def test_path_and_hash(self):
        for path in ("../x","https://evil.example/x","a/%2e%2e/x","//evil.example/x","x?token=1"):
            with self.assertRaises(ValueError):
                relative_url("https://example.org/repo",path)
        with self.assertRaises(ValueError):
            checked_digest(b"test","sha1","0"*40)
        with self.assertRaises(ValueError):
            checked_digest(b"test","sha256","0"*64)

    def fixture(self,age=0):
        base="https://packages.example/"
        now=datetime.now(timezone.utc)
        control=io.BytesIO()
        metadata=b"Package: libexample\nVersion: 1.0-2+b1\nArchitecture: amd64\nSource: example (1.0-2)\n"
        with tarfile.open(fileobj=control,mode="w:gz") as tar:
            info=tarfile.TarInfo("./control")
            info.size=len(metadata)
            tar.addfile(info,io.BytesIO(metadata))
        def ar_member(name,data):
            header=f"{name+'/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode()
            return header+data+(b"\n" if len(data)%2 else b"")
        payload=b"!<arch>\n"+ar_member("debian-binary",b"2.0\n")+ar_member("control.tar.gz",control.getvalue())
        digest=hashlib.sha256(payload).hexdigest()
        index=gzip.compress(f"Package: libexample\nVersion: 1.0-2+b1\nArchitecture: amd64\nSource: example (1.0-2)\nFilename: pool/libexample.deb\nSize: {len(payload)}\nSHA256: {digest}\n\n".encode())
        date=now-timedelta(days=age)
        manifest=(f"Suite: stable\nCodename: bookworm\nDate: {format_datetime(date)}\n"
                  f"Valid-Until: {format_datetime(date+timedelta(days=7))}\n"
                  f"Architectures: amd64\nComponents: main\nSHA256:\n {hashlib.sha256(index).hexdigest()} {len(index)} main/binary-amd64/Packages.gz\n").encode()
        repo=next(apt_sources("deb https://packages.example/ bookworm main"))
        policy=dict(distribution="debian",release="12",repository_id=repo["id"],base_url=base,
            match_url=base,suite="bookworm",component="main",architecture="amd64",
            keyring=str(self.key),fingerprints=[self.fingerprint])
        resources={base+"dists/bookworm/InRelease":self.signed(manifest),
                   base+"dists/bookworm/main/binary-amd64/Packages.gz":index,
                   base+"pool/libexample.deb":payload}
        return now,repo,policy,resources

    def test_signed_index_and_artifact(self):
        now,repo,policy,resources=self.fixture()
        client=Client(resources)
        with KeyVerifier(self.key,[self.fingerprint]) as verifier:
            row,info=next(apt_index(client,policy,verifier,now))
            self.assertEqual(row["source_version"],"1.0-2")
            self.assertEqual(verify_artifact(client,policy,verifier,row,info,"deb")[0],"VERIFIED")
            with self.assertRaises(ValueError):
                verify_artifact(client,policy,verifier,dict(row,name="different"),info,"deb")
            resources["https://packages.example/pool/libexample.deb"]=b"malicious"
            with self.assertRaises(ValueError):
                verify_artifact(client,policy,verifier,row,info,"deb")
            resources["https://packages.example/dists/bookworm/main/binary-amd64/Packages.gz"]+=b"x"
            with self.assertRaises(ValueError):
                list(apt_index(client,policy,verifier,now))

    def test_builtin_trust_is_scoped(self):
        distro=detect_distribution("ID=debian\nVERSION_ID=12")
        good=next(apt_sources("deb https://download.docker.com/linux/debian bookworm stable"))
        bad=next(apt_sources("deb https://download.docker.com.evil.example/linux/debian bookworm stable"))
        self.assertIsNotNone(docker_policy(distro,good,"x86_64"))
        self.assertIsNone(docker_policy(distro,bad,"x86_64"))
        self.assertIsNone(docker_policy(distro,dict(good,trust_override=True),"x86_64"))
        self.assertIsNone(docker_policy(distro,dict(good,suite="trixie"),"x86_64"))

    def test_pacman_signed_package_with_unsigned_database(self):
        def archive(name,data):
            output=io.BytesIO()
            with tarfile.open(fileobj=output,mode="w:gz") as tar:
                info=tarfile.TarInfo(name)
                info.size=len(data)
                tar.addfile(info,io.BytesIO(data))
            return output.getvalue()
        payload=archive(".PKGINFO",b"pkgname = example\npkgver = 1.0-2\narch = x86_64\n")
        sig=base64.b64encode(self.gpg("--detach-sign",data=payload)).decode()
        desc="\n".join(f"%{k}%\n{v}\n" for k,v in {
            "NAME":"example","VERSION":"1.0-2","ARCH":"x86_64",
            "FILENAME":"example.pkg.tar.gz","SHA256SUM":hashlib.sha256(payload).hexdigest(),
            "CSIZE":len(payload),"PGPSIG":sig}.items()).encode()
        base="https://packages.example/"
        resources={base+"custom.db":archive("example-1.0-2/desc",desc),base+"example.pkg.tar.gz":payload}
        policy=dict(base_url=base,repository_id="custom")
        client=Client(resources)
        with KeyVerifier(self.key,[self.fingerprint]) as verifier:
            row,info=next(pacman_index(client,policy,verifier,datetime.now(timezone.utc)))
            self.assertFalse(info["metadata_signed"])
            self.assertEqual(verify_artifact(client,policy,verifier,row,info,"pacman")[0],"VERIFIED")
            row["name"]="other"
            with self.assertRaises(ValueError):
                verify_artifact(client,policy,verifier,row,info,"pacman")

    def test_internal_policy_uses_separate_client_and_detached_signature(self):
        now,repo,policy,resources=self.fixture()
        prefix="https://packages.example/dists/bookworm/"
        signed=resources.pop(prefix+"InRelease")
        with KeyVerifier(self.key,[self.fingerprint]) as verifier:
            manifest,_=verifier.verify(signed)
        resources[prefix+"Release"]=manifest
        resources[prefix+"Release.gpg"]=self.gpg("--detach-sign",data=manifest)
        policy.update(allowed_cidrs=["10.2.3.4/32"],host_keys=["server-01"])
        path=self.root/"internal.toml"
        path.write_text("max_artifacts = 1\n[[internal_repositories]]\n"+"\n".join(
            f"{k} = {repr(v)}" for k,v in policy.items())+"\n")
        distro=detect_distribution("ID=debian\nVERSION_ID=12")
        pkg=Package("libexample","1.0-1","amd64","example","1.0-1")
        report=RepositoryReport(repositories=[repo])
        collect_live(distro,[pkg],report,path,architecture="x86_64",host_key="server-01",
            client_factory=lambda *_:Client({}),internal_factory=lambda *_:Client(resources))
        self.assertEqual(report.candidates[0]["artifact_status"],"VERIFIED")
        self.assertEqual(report.candidates[0]["repository_visibility"],"internal")
        self.assertEqual(report.repositories[0]["repository_visibility"],"internal")
        denied=RepositoryReport(repositories=[dict(repo)])
        collect_live(distro,[pkg],denied,path,architecture="x86_64",host_key="server-02",
            client_factory=lambda *_:Client({}),internal_factory=lambda *_:Client({}))
        self.assertFalse(denied.candidates)
        self.assertEqual(denied.repositories[0]["live_index_status"],"POLICY_HOST_SCOPE_MISMATCH")

    def test_expired_index(self):
        now,repo,policy,resources=self.fixture(age=10)
        with KeyVerifier(self.key,[self.fingerprint]) as verifier:
            with self.assertRaises(ValueError):
                list(apt_index(Client(resources),policy,verifier,now))

    def test_automatic_live_candidate_and_policy(self):
        now,repo,policy,resources=self.fixture()
        path=self.root/"policy.toml"
        path.write_text("max_artifacts = 1\n[[repositories]]\n"+"\n".join(
            f"{k} = {repr(v)}" for k,v in policy.items())+"\n")
        distro=detect_distribution("ID=debian\nVERSION_ID=12")
        pkg=Package("libexample","1.0-1","amd64","example","1.0-1")
        report=RepositoryReport(repositories=[repo])
        collect_live(distro,[pkg],report,path,architecture="x86_64",client_factory=lambda *_:Client(resources))
        self.assertEqual(report.candidates[0]["artifact_status"],"VERIFIED")
        self.assertEqual(report.candidates[0]["metadata_signers"],[self.fingerprint])
        saved=dict(observed_at=now.isoformat(),repositories=report.repositories,candidates=report.candidates,issues=report.issues)
        rule=Rule("CVE-2025-1234","debian","12","example","source","fixed","1.0-2",scope_verified=True)
        self.assertEqual(RepositoryIntelligence(distro,saved,now).inspect(pkg,rule)["status"],"VERIFIED_PACKAGE_AVAILABLE")
        denied=RepositoryReport(repositories=[dict(repo,trust_override=True)])
        collect_live(distro,[pkg],denied,path,architecture="x86_64",client_factory=lambda *_:Client({}))
        self.assertEqual(denied.candidates,[])
