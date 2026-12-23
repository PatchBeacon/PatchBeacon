"""Live verification of explicitly approved repository endpoints.

Never install packages or follow arbitrary discovered URLs. Signed repository
membership, download integrity and distribution CVE applicability are separate.
"""
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
import base64
import hashlib
import io
import re
import tarfile
import tomllib
import tempfile
import subprocess
from contextlib import ExitStack
from .trust_catalog import docker_policy, distribution_policy
from urllib.parse import urlsplit
import httpx
from defusedxml.ElementTree import fromstring
from .fedora_sources import bounded_xml
from .repository_inventory import candidate, endpoint, paragraphs, NAME
from .repository_trust import KeyVerifier, checked_digest, relative_url
from .linux_versions import compare_versions
from .transport import PublicClient
from .internal_transport import InternalClient, private_networks, scoped_url
from .repository_trust import FINGERPRINT

INDEX_LIMIT = 128*1024*1024
ARTIFACT_LIMIT = 64*1024*1024
MAX_REPOS = 64
MAX_ROWS = 100000

def get(client,url,limit=INDEX_LIMIT):
    return client.get(url,max_bytes=limit).content

def optional(client,url,limit=2*1024*1024):
    try:
        return get(client,url,limit)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in (404,410):
            return None
        raise

def safe_base(url):
    p = urlsplit(url)
    if p.scheme != "https" or not p.hostname or p.username is not None or p.password is not None or p.query or p.fragment:
        raise ValueError("Approved live base must be HTTPS without credentials")
    return url.rstrip("/")+"/"

def timestamp(value):
    dt = parsedate_to_datetime(value)
    if dt.tzinfo is None:
        raise ValueError("Missing timezone in release metadata")
    return dt

def apt_index(client,policy,verifier,now):
    base = safe_base(policy["base_url"])
    suite, component, arch = (policy[k] for k in ("suite","component","architecture"))
    if not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*",v) for v in (suite,component,arch)):
        raise ValueError("Unsupported APT suite/component/architecture")
    release_base = relative_url(base,"dists/"+suite)+"/"
    inrelease = optional(client,relative_url(release_base,"InRelease"),4*1024*1024)
    if inrelease is not None:
        content, signers = verifier.verify(inrelease)
    else:
        release_bytes = get(client,relative_url(release_base,"Release"),4*1024*1024)
        signature = get(client,relative_url(release_base,"Release.gpg"),2*1024*1024)
        content, signers = verifier.verify(release_bytes,signature)
    release = next(paragraphs(content.decode("utf-8")))
    if suite not in (release.get("suite"),release.get("codename")):
        raise ValueError("APT release identity mismatch")
    if component not in release.get("components","").split() or arch not in release.get("architectures","").split():
        raise ValueError("APT component or architecture not advertised")
    date = timestamp(release["date"])
    max_age = timedelta(days=int(policy.get("max_metadata_age_days",30)))
    if date > now+timedelta(minutes=5) or now-date > max_age:
        raise ValueError("APT release metadata outside freshness policy")
    if release.get("valid-until") and timestamp(release["valid-until"]) <= now:
        raise ValueError("APT release metadata expired")
    hashes = {}
    values = release.get("sha256","").split()
    if len(values)%3:
        raise ValueError("Invalid APT SHA256 manifest")
    for i in range(0,len(values),3):
        digest,size,path = values[i:i+3]
        hashes[path] = (digest,int(size))
    prefix = f"{component}/binary-{arch}/Packages"
    path = next((p for p in (prefix+".xz",prefix+".gz",prefix+".zst",prefix) if p in hashes),None)
    if path is None:
        raise ValueError("No supported signed APT package index")
    digest,size = hashes[path]
    if not 0 <= size <= INDEX_LIMIT:
        raise ValueError("APT index too large")
    if release.get("acquire-by-hash","").lower()=="yes":
        by_hash = path.rsplit("/",1)[0]+"/by-hash/SHA256/"+digest
        raw = optional(client,relative_url(release_base,by_hash),INDEX_LIMIT)
        if raw is None:
            raw = get(client,relative_url(release_base,path))
    else:
        raw = get(client,relative_url(release_base,path))
    checked_digest(raw,"sha256",digest,size)
    for item in paragraphs(bounded_xml(raw).decode("utf-8")):
        if not all(item.get(k) for k in ("package","version","architecture","filename","sha256","size")):
            continue
        name,version,pkgarch = item["package"],item["version"],item["architecture"]
        if pkgarch not in (arch,"all"):
            continue
        source = re.fullmatch(r"([A-Za-z0-9.+-]+)(?: \(([^()]+)\))?",item.get("source",name))
        row = candidate(name,pkgarch,version,policy["repository_id"],False,
            source[1] if source else "",(source[2] or version) if source else "")
        if row:
            yield row, dict(path=item["filename"],algorithm="sha256",digest=item["sha256"],
                size=int(item["size"]),signers=signers,metadata_signed=True,
                metadata_date=date.isoformat(),signature=None)

def rpm_index(client,policy,verifier,now):
    base = safe_base(policy["base_url"])
    raw = get(client,relative_url(base,"repodata/repomd.xml"),4*1024*1024)
    sig = optional(client,relative_url(base,"repodata/repomd.xml.asc"))
    signers = verifier.verify(raw,sig)[1] if sig is not None else []
    ns = "{http://linux.duke.edu/metadata/repo}"
    root = fromstring(raw)
    entry = next((e for e in root.findall(ns+"data") if e.get("type")=="primary"),None)
    if entry is None:
        raise ValueError("Missing RPM primary index")
    loc,checksum,size = (entry.find(ns+k) for k in ("location","checksum","size"))
    if loc is None or checksum is None or size is None:
        raise ValueError("Incomplete RPM index reference")
    data = get(client,relative_url(base,loc.get("href","")))
    checked_digest(data,checksum.get("type"),checksum.text,int(size.text))
    common = "{http://linux.duke.edu/metadata/common}"
    root = fromstring(bounded_xml(data))
    for item in root.findall(common+"package"):
        name,arch = (item.findtext(common+k,"") for k in ("name","arch"))
        version,location,cs,sz = (item.find(common+k) for k in ("version","location","checksum","size"))
        if any(v is None for v in (version,location,cs,sz)) or arch in ("src","nosrc"):
            continue
        evr = f"{version.get('epoch','0')}:{version.get('ver','')}-{version.get('rel','')}"
        row = candidate(name,arch,evr,policy["repository_id"])
        if row and cs.get("type") in ("sha256","sha384","sha512"):
            yield row, dict(path=location.get("href",""),algorithm=cs.get("type"),digest=cs.text,
                size=int(sz.get("package")),signers=signers,metadata_signed=bool(signers),
                metadata_date=None,signature=None)

def tar_members(raw):
    # No extraction to disk and no symlink or device traversal.
    total = 0
    with tarfile.open(fileobj=io.BytesIO(bounded_xml(raw)),mode="r:") as archive:
        for index,member in enumerate(archive):
            if index>300000:
                raise ValueError("Repository archive contains too many entries")
            if not member.isfile():
                continue
            total += member.size
            if total>256*1024*1024:
                raise ValueError("Expanded archive too large")
            yield archive,member

def pacman_index(client,policy,verifier,now):
    base = safe_base(policy["base_url"])
    repo = policy.get("database",policy["repository_id"])
    if not NAME.fullmatch(repo):
        raise ValueError("Invalid Pacman database name")
    raw = get(client,relative_url(base,repo+".db"))
    sig = optional(client,relative_url(base,repo+".db.sig"))
    signers = verifier.verify(raw,sig)[1] if sig is not None else []
    for archive,member in tar_members(raw):
        if not member.name.endswith("/desc") or member.size>1024*1024:
            continue
        lines = archive.extractfile(member).read().decode("utf-8").splitlines()
        fields = {}
        for i,line in enumerate(lines[:-1]):
            if re.fullmatch(r"%[A-Z0-9_]+%",line):
                fields[line.strip("%")] = lines[i+1]
        if not all(fields.get(k) for k in ("NAME","VERSION","ARCH","FILENAME","SHA256SUM","CSIZE")):
            continue
        row = candidate(fields["NAME"],fields["ARCH"],fields["VERSION"],policy["repository_id"])
        if row:
            yield row, dict(path=fields["FILENAME"],algorithm="sha256",digest=fields["SHA256SUM"],
                size=int(fields["CSIZE"]),signers=signers,metadata_signed=bool(signers),
                metadata_date=None,signature=fields.get("PGPSIG"))

def verify_deb_identity(payload,row):
    """Read only the Debian ar control archive; never execute maintainer scripts."""
    if not payload.startswith(b"!<arch>\n"):
        raise ValueError("Invalid Debian package archive")
    offset=8
    control=None
    version=None
    members=0
    while offset<len(payload):
        members+=1
        if members>32 or offset+60>len(payload):
            raise ValueError("Invalid Debian ar member")
        header=payload[offset:offset+60]
        if header[58:60]!=b"`\n":
            raise ValueError("Invalid Debian ar header")
        name=header[:16].decode("ascii").strip().rstrip("/")
        size=int(header[48:58].decode("ascii").strip())
        start=offset+60
        if size<0 or start+size>len(payload):
            raise ValueError("Invalid Debian ar member size")
        if name=="debian-binary":
            version=payload[start:start+size]
        elif name in ("control.tar","control.tar.gz","control.tar.xz","control.tar.zst","control.tar.bz2"):
            if control is not None or size>4*1024*1024:
                raise ValueError("Invalid Debian control archive")
            control=payload[start:start+size]
        offset=start+size+(size%2)
    if version!=b"2.0\n" or control is None:
        raise ValueError("Incomplete Debian package")
    for archive,member in tar_members(control):
        if member.name not in ("control","./control") or member.size>1024*1024:
            continue
        fields=next(paragraphs(archive.extractfile(member).read().decode("utf-8")))
        if (fields.get("package"),fields.get("version"),fields.get("architecture")) != (
                row["name"],row["version"],row["architecture"]):
            raise ValueError("Debian package identity mismatch")
        if row.get("source_name"):
            source=re.fullmatch(r"([A-Za-z0-9.+-]+)(?: \(([^()]+)\))?",fields.get("source",row["name"]))
            if not source or (source[1],source[2] or row["version"])!=(row["source_name"],row["source_version"]):
                raise ValueError("Debian source identity mismatch")
        return
    raise ValueError("Debian control metadata missing")

def verify_pacman_identity(payload,row):
    for archive,member in tar_members(payload):
        if member.name not in (".PKGINFO","./.PKGINFO") or member.size>1024*1024:
            continue
        data = archive.extractfile(member).read().decode("utf-8")
        fields = dict(line.split(" = ",1) for line in data.splitlines() if " = " in line)
        if (fields.get("pkgname"),fields.get("pkgver"),fields.get("arch")) == (
            row["name"],row["version"],row["architecture"]):
            return
        raise ValueError("Pacman package identity mismatch")
    raise ValueError("Pacman package metadata missing")

ADAPTERS = {"deb":apt_index,"rpm":rpm_index,"pacman":pacman_index}

def load_policy(path):
    data = {}
    if path is not None:
        with Path(path).open("rb") as stream:
            data = tomllib.load(stream)
    policies = []
    for section, visibility in (("repositories","external"),("external_repositories","external"),
                                ("internal_repositories","internal")):
        entries=data.get(section,[])
        if not isinstance(entries,list) or not all(isinstance(p,dict) for p in entries):
            raise ValueError("Invalid repository policy section")
        policies.extend(dict(p,visibility=visibility,trust_source="administrator_policy") for p in entries)
    budget = data.get("max_artifacts",20)
    if not isinstance(budget,int) or not 0 <= budget <= 50 or not isinstance(policies,list) or len(policies)>MAX_REPOS:
        raise ValueError("Invalid live verification limits")
    for policy in policies:
        for key in ("distribution","release","repository_id","base_url","match_url","fingerprints"):
            if key not in policy:
                raise ValueError("Incomplete repository trust policy")
        safe_base(policy["base_url"])
        if "key_urls" in policy:
            raise ValueError("Explicit policies use keyring or one key_url")
        if bool(policy.get("keyring")) == bool(policy.get("key_url")):
            raise ValueError("Configure exactly one keyring or pinned key URL")
        if policy.get("key_url"):
            safe_base(policy["key_url"])
        if (not isinstance(policy["fingerprints"],list) or not policy["fingerprints"]
                or not all(isinstance(v,str) and FINGERPRINT.fullmatch(v.upper()) for v in policy["fingerprints"])
                or not 1<=int(policy.get("max_metadata_age_days",30))<=3650):
            raise ValueError("Invalid trust policy")
        if policy["visibility"]=="internal":
            scoped_url(policy["base_url"])
            private_networks(policy.get("allowed_cidrs"))
            if not policy.get("keyring") or policy.get("key_url"):
                raise ValueError("Internal repositories require a local pinned public key")
            mode=policy.get("auth","none")
            if mode not in ("none","basic","bearer"):
                raise ValueError("Unsupported internal authentication")
            if mode=="basic" and not all(policy.get(k) for k in ("username","password_file")):
                raise ValueError("Basic authentication requires username and password file")
            if mode=="bearer" and not policy.get("token_file"):
                raise ValueError("Bearer authentication requires token file")
            if bool(policy.get("client_cert"))!=bool(policy.get("client_key")):
                raise ValueError("Both mTLS certificate and key required")
        elif any(k in policy for k in ("allowed_cidrs","auth","password_file","token_file","ca_file","client_cert","client_key")):
            raise ValueError("Internal transport options are forbidden for external repositories")
        if "host_keys" in policy and (not isinstance(policy["host_keys"],list) or not policy["host_keys"]
                or not all(isinstance(v,str) and v for v in policy["host_keys"])):
            raise ValueError("Invalid host scope")
    builtin = data.get("builtin_docker",True)
    if not isinstance(builtin,bool):
        raise ValueError("builtin_docker must be a boolean")
    official = data.get("builtin_distribution",True)
    if not isinstance(official,bool):
        raise ValueError("builtin_distribution must be a boolean")
    return policies,budget,builtin,official

def matches_policy(policy,distro,repo,host_key=None):
    return (("host_keys" not in policy or host_key in policy["host_keys"])
            and policy["distribution"]==distro.id and policy["release"]==distro.release
            and policy.get("variant",distro.variant)==distro.variant
            and policy["repository_id"]==repo["id"] and repo.get("enabled") is True
            and not repo.get("trust_override")
            and (distro.family!="deb" or (policy.get("suite")==repo.get("suite")
                 and policy.get("component")==repo.get("component") and repo.get("kind")=="deb"))
            and any(all(e.get(k)==v for k,v in endpoint(policy["match_url"]).items())
                    for e in repo.get("endpoints",[])))

class ArtifactUnavailable(ValueError):
    def __init__(self,status):
        self.status=status
        super().__init__(status)

class ArtifactRejected(ValueError):
    pass

class ArtifactCheckError(ValueError):
    pass

def verify_artifact(client,policy,verifier,row,info,family):
    if not 0 < info["size"] <= ARTIFACT_LIMIT:
        return "SIZE_LIMIT",[]
    url = relative_url(safe_base(policy["base_url"]),info["path"])
    try:
        payload = get(client,url,ARTIFACT_LIMIT)
    except httpx.HTTPStatusError as exc:
        code=exc.response.status_code
        raise ArtifactUnavailable("NOT_FOUND" if code in (404,410) else
            "ACCESS_DENIED" if code in (401,403) else "HTTP_ERROR") from None
    except Exception:
        raise ArtifactUnavailable("NETWORK_OR_LIMIT_ERROR") from None
    try:
        checked_digest(payload,info["algorithm"],info["digest"],info["size"])
        if family=="deb":
            if not info["metadata_signed"]:
                raise ValueError("Unsigned APT metadata")
            verify_deb_identity(payload,row)
            return "VERIFIED",info["signers"]
        if family=="rpm":
            verifier.verify_rpm(payload,row["name"],row["version"],row["architecture"])
            return "VERIFIED",[]  # rpm verifies against the isolated pinned key database.
        signature = base64.b64decode(info["signature"],validate=True) if info["signature"] else get(client,url+".sig",2*1024*1024)
        _,signers = verifier.verify(payload,signature)
        verify_pacman_identity(payload,row)
        return "VERIFIED",signers
    except (OSError,subprocess.TimeoutExpired):
        raise ArtifactCheckError("Verifier unavailable or timed out") from None
    except Exception:
        raise ArtifactRejected("Downloaded bytes failed identity or integrity verification") from None

def collect_live(distro,packages,report,policy_path,*,architecture="",host_key=None,timeout=60,rate=5,client_factory=PublicClient,internal_factory=InternalClient):
    policies,budget,builtin,official = load_policy(policy_path)
    now = datetime.now(timezone.utc)
    report.mode = "cache_and_live"
    installed = {}
    for package in packages:
        installed.setdefault(package.name,[]).append(package)
    used = set()
    live_rows = []
    key_cache = {}
    with client_factory(timeout,rate) as public_client:
        for repo in report.repositories:
            selected = [p for p in policies if matches_policy(p,distro,repo,host_key)]
            # A configured policy that does not apply to this host must not
            # silently fall back to built-in trust for the same repository.
            configured = any(matches_policy({k:v for k,v in p.items() if k!="host_keys"},distro,repo)
                             for p in policies)
            if not selected and configured:
                repo["live_index_status"]="POLICY_HOST_SCOPE_MISMATCH"
                continue
            if not selected and builtin:
                known = docker_policy(distro,repo,architecture)
                if known:
                    selected = [known]
            if not selected and official:
                known = distribution_policy(distro,repo,architecture)
                if known:
                    selected = [known]
            if not selected:
                continue
            # One policy per matching endpoint; reject ambiguous mappings.
            if len(selected)!=1:
                report.issues.append("live_policy_ambiguous")
                continue
            policy = selected[0]
            key = (repo["id"],policy["base_url"],policy.get("visibility","external"))
            if key in used:
                continue
            if len(used)>=MAX_REPOS:
                report.issues.append("live_repository_limit")
                break
            used.add(key)
            try:
                with ExitStack() as stack:
                    visibility=policy.get("visibility","external")
                    client=stack.enter_context(internal_factory(policy,timeout,rate)) if visibility=="internal" else public_client
                    repo["repository_visibility"]=visibility
                    keyring = policy.get("keyring")
                    if not keyring:
                        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="patchbeacon-keys-")))
                        keyring = directory/"public-key.asc"
                        urls = policy.get("key_urls") or [policy["key_url"]]
                        material = []
                        for url in urls:
                            if url not in key_cache:
                                key_cache[url] = get(client,url,8*1024*1024)
                            material.append(key_cache[url])
                        keyring.write_bytes(material[0] if len(material)==1 else b"\n".join(material))
                    verifier = stack.enter_context(KeyVerifier(keyring,policy["fingerprints"]))
                    newest = {}
                    for row,info in ADAPTERS[distro.family](client,policy,verifier,now):
                        for pkg in installed.get(row["name"],[]):
                            if distro.family=="pacman":
                                if row["architecture"] not in (architecture,"any"):
                                    continue
                            elif row["architecture"]!=pkg.architecture:
                                continue
                            try:
                                if compare_versions(distro.family,row["version"],pkg.version)<=0:
                                    continue
                            except (ValueError,TypeError):
                                continue
                            ident = (row["name"],row["architecture"])
                            old = newest.get(ident)
                            if old is None or compare_versions(distro.family,row["version"],old[0]["version"])>0:
                                newest[ident]=(row,info)
                        if len(newest)>MAX_ROWS:
                            raise ValueError("Too many live candidates")
                    repo["live_index_status"]="FETCHED"
                    repo["live_trust_source"]=policy.get("trust_source","administrator_policy")
                    repo["live_endpoint"]=endpoint(policy["base_url"])
                    repo["live_metadata_trust"]="PINNED_SIGNATURE" if newest and all(i["metadata_signed"] for _,i in newest.values()) else "NO_SIGNED_CANDIDATE_EVIDENCE"
                    repo["live_checked_at"]=now.isoformat()
                    for row,info in newest.values():
                        row.update(observation="live",checked_at=now.isoformat(),
                            metadata_trust="PINNED_SIGNATURE" if info["metadata_signed"] else "UNSIGNED_INDEX",
                            metadata_signers=info["signers"],metadata_date=info["metadata_date"],
                            repository_visibility=visibility,
                            approved_fingerprints=sorted(verifier.pins),trust_source=policy.get("trust_source","administrator_policy"),
                            expected_digest=info["digest"],digest_algorithm=info["algorithm"],
                            artifact_status="NOT_CHECKED",artifact_signers=[],
                            artifact_availability="NOT_CHECKED",artifact_trust="UNKNOWN")
                        if budget>0:
                            budget-=1
                            try:
                                status,signers = verify_artifact(client,policy,verifier,row,info,distro.family)
                                row.update(artifact_status=status,artifact_signers=signers,
                                    artifact_availability="DOWNLOADED" if status=="VERIFIED" else status,
                                    artifact_trust="VERIFIED" if status=="VERIFIED" else "UNKNOWN")
                            except ArtifactUnavailable as exc:
                                row.update(artifact_status="NOT_VERIFIED",artifact_availability=exc.status)
                                report.issues.append("live_artifact_unavailable")
                            except ArtifactRejected:
                                row.update(artifact_status="REJECTED",artifact_availability="DOWNLOADED",artifact_trust="REJECTED")
                                report.issues.append("live_artifact_verification_failed")
                            except ArtifactCheckError:
                                row.update(artifact_status="CHECK_ERROR",artifact_availability="DOWNLOADED")
                                report.issues.append("live_artifact_verifier_error")
                            except Exception:
                                row["artifact_status"]="CHECK_ERROR"
                                report.issues.append("live_artifact_verifier_error")
                            row["artifact_checked_at"]=datetime.now(timezone.utc).isoformat()
                        live_rows.append(row)
            except Exception:
                repo["live_index_status"]="FAILED_OR_UNVERIFIED"
                report.issues.append("live_index_verification_failed")
        for repo in report.repositories:
            if "live_index_status" not in repo:
                repo["live_index_status"]="NO_APPROVED_POLICY"
    report.candidates.extend(live_rows)
    report.issues=sorted(set(report.issues))
    return report
