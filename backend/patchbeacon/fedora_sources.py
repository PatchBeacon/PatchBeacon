"""Fedora repository errata adapter with explicit release and repository scope."""
import bz2
import gzip
import hashlib
import io
import lzma
import re
from functools import partial
from urllib.parse import urljoin
from defusedxml.ElementTree import fromstring
import zstandard
from .linux_sources import CVE, SourceRule
from .package_matching import Rule
from .discovery import https_url

MAX_XML = 256 * 1024 * 1024
REPO_NS = "{http://linux.duke.edu/metadata/repo}"

def bounded_xml(payload):
    if payload.startswith(b"\x1f\x8b"):
        stream = gzip.GzipFile(fileobj=io.BytesIO(payload))
    elif payload.startswith(b"BZh"):
        stream = bz2.BZ2File(io.BytesIO(payload))
    elif payload.startswith(b"\xfd7zXZ\x00"):
        stream = lzma.LZMAFile(io.BytesIO(payload))
    elif payload.startswith(b"\x28\xb5\x2f\xfd"):
        stream = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(payload))
    else:
        if len(payload) > MAX_XML:
            raise ValueError("Updateinfo XML exceeds size limit")
        return payload
    with stream:
        raw = stream.read(MAX_XML + 1)
    if len(raw) > MAX_XML:
        raise ValueError("Expanded updateinfo XML exceeds size limit")
    return raw

def updateinfo_rules(payload, release, repo):
    root = fromstring(bounded_xml(payload))
    # Accommodate namespace-qualified updateinfo without interpreting XML extensions.
    for element in root.iter():
        element.tag = element.tag.rsplit("}", 1)[-1]
    if root.tag != "updates":
        raise ValueError("Invalid updateinfo document")
    for update in root.findall("update"):
        if update.get("type") != "security" or update.get("status", "stable") != "stable":
            continue
        advisory = update.findtext("id", "")
        if not advisory.startswith("FEDORA-"):
            continue
        cves = set()
        for ref in update.findall("./references/reference"):
            if ref.get("type") == "cve":
                cve = ref.get("id", "")
                if CVE.fullmatch(cve):
                    cves.add(cve)
            # Some Fedora errata carry CVE IDs in Bugzilla reference titles.
            elif ref.get("type") == "bugzilla":
                cves.update(CVE.findall(ref.get("title", "")))
        for collection in update.findall("./pkglist/collection"):
            module = collection.find("module")
            for pkg in collection.findall("package"):
                name, version, rel, arch = (pkg.get(key) for key in ("name", "version", "release", "arch"))
                epoch = pkg.get("epoch") or "0"
                if not all((name, version, rel, arch)) or arch in ("src", "nosrc"):
                    continue
                if not re.fullmatch(r"[0-9]+", epoch):
                    continue
                scope = "Fedora:" + release + "|repo=" + repo
                if module is not None:
                    scope += "|module=" + ":".join(module.get(key, "") for key in ("name", "stream", "context"))
                for cve in sorted(cves):
                    yield SourceRule(Rule(cve, "fedora", release, name, "binary", "fixed",
                        f"{epoch}:{version}-{rel}", arch,
                        scope_verified=len(cves) == 1, source="https://bodhi.fedoraproject.org/updates/" + advisory,
                        scope_key=scope), {"advisory_id": advisory, "package": dict(pkg.attrib),
                        "severity": update.findtext("severity"), "issued": update.find("issued").attrib if update.find("issued") is not None else {},
                        "repository": repo, "module": dict(module.attrib) if module is not None else None})

def repository_url(release, arch, archived=False):
    if not re.fullmatch(r"[0-9]{2,3}", release) or not re.fullmatch(r"[A-Za-z0-9_]+", arch):
        raise ValueError("Invalid Fedora release or architecture")
    host = ("https://archives.fedoraproject.org/pub/archive/fedora/linux/" if archived
            else "https://download.fedoraproject.org/pub/fedora/linux/")
    return f"{host}updates/{release}/Everything/{arch}/"

class UpdateinfoClient:
    """Resolve updateinfo via repomd.xml, then verify its declared checksum."""
    def __init__(self, client, repo):
        self.client = client
        self.repo = https_url(repo).rstrip("/") + "/"

    def get(self, url, *, headers, max_bytes):
        metadata = self.client.get(urljoin(self.repo, "repodata/repomd.xml"), max_bytes=4*1024*1024)
        root = fromstring(metadata.content)
        entry = next((node for node in root.findall(REPO_NS+"data") if node.get("type") == "updateinfo"), None)
        if entry is None:
            raise ValueError("Repository does not publish updateinfo")
        location = entry.find(REPO_NS+"location")
        checksum = entry.find(REPO_NS+"checksum")
        if location is None or checksum is None or checksum.get("type") not in ("sha256","sha512"):
            raise ValueError("Missing supported updateinfo checksum")
        relative = location.get("href", "")
        if not relative.startswith("repodata/") or any(p in ("", ".", "..") for p in relative.split("/")) or any(c in relative for c in ":?#%\\"):
            raise ValueError("Unsafe updateinfo path")
        response = self.client.get(urljoin(self.repo, relative), max_bytes=max_bytes)
        digest = hashlib.new(checksum.get("type"), response.content).hexdigest()
        if digest != (checksum.text or "").strip().lower():
            raise ValueError("Updateinfo checksum mismatch")
        return response

def synchronize_fedora(settings, release, arch, archived=False, repo=None):
    from .database import make_engine
    from .transport import PublicClient
    from .linux_storage import refresh_source
    base = https_url(repo or repository_url(release, arch, archived)).rstrip("/") + "/"
    # Validate labels even with a custom repository override.
    repository_url(release, arch, archived)
    name = "fedora-" + release + "-" + arch + "-" + hashlib.sha256(base.encode()).hexdigest()[:16]
    engine = make_engine(settings.database_url)
    try:
        with PublicClient(settings.timeout_seconds, settings.requests_per_second) as client:
            return refresh_source(engine, UpdateinfoClient(client, base), name, base,
                                  partial(updateinfo_rules, release=release, repo=base), archive=True,managed=True,settings=settings)
    finally:
        engine.dispose()

def synchronize_managed_fedora(settings):
    """Discover demanded Fedora release/architecture pairs from inventory."""
    import logging
    import httpx
    from .database import make_engine
    from .feed_scope import host_releases, required_scopes
    from .linux_storage import feed_error
    engine=make_engine(settings.database_url)
    try:
        with engine.connect() as conn:
            hosts=host_releases(conn)
    finally:
        engine.dispose()
    wanted=required_scopes(hosts)
    arches={"x86_64":"x86_64","amd64":"x86_64","aarch64":"aarch64",
            "arm64":"aarch64","ppc64le":"ppc64le","s390x":"s390x"}
    pairs={(h["release"],arches.get(h["architecture"])) for h in hosts
           if h["distribution"]=="fedora" and ("fedora",h["release"]) in wanted}
    log=logging.getLogger(__name__)
    errors=0
    for release,arch in sorted(pairs,key=lambda p:(p[0],p[1] or "")):
        if arch is None:
            log.warning("Fedora %s feed skipped: unsupported architecture",release)
            errors+=1
            continue
        try:
            try:
                synchronize_fedora(settings,release,arch)
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code not in (404,410):
                    raise
                synchronize_fedora(settings,release,arch,archived=True)
        except Exception as exc:
            errors+=1
            log.warning("Fedora %s %s feed failed: %s",release,arch,feed_error(exc))
    return errors
