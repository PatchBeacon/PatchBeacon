"""Read-only repository observation. Never refresh or install on a target."""
from dataclasses import dataclass, field
import configparser
import hashlib
import re
import subprocess
from urllib.parse import urlsplit
from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException
from xml.etree.ElementTree import ParseError

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+:-]{0,255}")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:~_^%=-]{0,1023}")

@dataclass
class RepositoryReport:
    repositories: list[dict] = field(default_factory=list)
    candidates: list[dict] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)
    installed_origins: list[dict] = field(default_factory=list)
    mode: str = "cache_only"
    installed_integrity: dict | None = None

def label(value):
    return value if NAME.fullmatch(value or "") else "redacted-" + hashlib.sha256((value or "").encode()).hexdigest()[:16]

def endpoint(uri):
    """Do not persist credentials, paths, query strings or fragments."""
    try:
        p = urlsplit(uri)
        if p.scheme.lower() in ("http", "https", "ftp") and p.hostname and re.fullmatch(r"[A-Za-z0-9.:-]+", p.hostname):
            host = "[" + p.hostname + "]" if ":" in p.hostname else p.hostname
            origin = p.scheme.lower() + "://" + host + (":" + str(p.port) if p.port else "")
            path = p.path.rstrip("/")
        else:
            origin = p.scheme + ":" if p.scheme in ("file", "cdrom") else "local-or-unresolved"
            path = uri
    except ValueError:
        origin, path = "unresolved", uri
    return {"origin": origin, "path_id": hashlib.sha256(path.encode()).hexdigest()[:24]}

def apt_id(uri, suite, component):
    return "apt:" + hashlib.sha256(repr((endpoint(uri), suite, component)).encode()).hexdigest()[:24]

def paragraphs(raw):
    for block in re.split(r"\n\s*\n", raw):
        fields = {}
        last = None
        for line in block.splitlines():
            if line.startswith("#"):
                continue
            if line.startswith((" ", "\t")) and last:
                fields[last] += " " + line.strip()
            elif ":" in line:
                key, value = line.split(":", 1)
                last = key.lower()
                fields[last] = value.strip()
        if fields:
            yield fields

def apt_sources(raw, deb822=False):
    def rows(uri, suite, components, enabled, kind, trust):
        for component in components or [""]:
            yield dict(id=apt_id(uri, suite, component), endpoints=[endpoint(uri)],
                       suite=label(suite), component=label(component) if component else "",
                       enabled=enabled, kind=kind, trust_override=trust)
    if deb822:
        for stanza in paragraphs(raw):
            for kind in stanza.get("types", "").split():
                if kind not in ("deb", "deb-src"):
                    continue
                for uri in stanza.get("uris", "").split():
                    for suite in stanza.get("suites", "").split():
                        yield from rows(uri, suite, stanza.get("components", "").split(),
                                        stanza.get("enabled", "yes").lower() != "no", kind,
                                        stanza.get("trusted", "").lower() == "yes")
    else:
        for line in raw.splitlines():
            line = line.strip()
            enabled = not line.startswith("#")
            line = line.lstrip("#").strip()
            match = re.match(r"^(deb(?:-src)?)\s+(?:\[([^\]]*)\]\s+)?(\S+)\s+(\S+)(?:\s+(.*))?$", line)
            if match:
                kind, options, uri, suite, components = match.groups()
                yield from rows(uri, suite, (components or "").split("#", 1)[0].split(), enabled, kind,
                                bool(re.search(r"(?:^|\s)trusted=yes(?:\s|$)", options or "", re.I)))

def rpm_sources(raw):
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.read_string(raw)
    for section in parser.sections():
        if section.lower() == "main":
            continue
        data = parser[section]
        urls = []
        for field in ("baseurl", "mirrorlist", "metalink"):
            urls.extend(dict(endpoint(value), method=field) for value in data.get(field, "").split())
        flag = data.get("enabled", "1").strip().lower()
        yield dict(id=label(section), endpoints=urls,
                   enabled=True if flag in ("1","yes","true") else False if flag in ("0","no","false") else None,
                   gpgcheck=data.get("gpgcheck", "").strip() == "1",
                   repo_gpgcheck=data.get("repo_gpgcheck", "").strip() == "1")

def candidate(name, arch, version, repo, selected=False, source="", source_version=""):
    if not NAME.fullmatch(name) or (arch and not NAME.fullmatch(arch)) or not VERSION.fullmatch(version):
        return None
    if source and (not NAME.fullmatch(source) or not VERSION.fullmatch(source_version)):
        source, source_version = "", ""
    return dict(name=name, architecture=arch, version=version, repository_id=repo,
                selected=selected, source_name=source, source_version=source_version)

def apt_policy(raw, *, all_versions=False):
    """Read policy-selected candidates, optionally all cached version rows."""
    name, version, listed, active = "", "", "", False
    for line in raw.splitlines():
        if line and not line[0].isspace() and line.endswith(":"):
            name, version, listed, active = line[:-1], "", "", False
        elif line.strip().startswith("Candidate:"):
            version = line.split(":", 1)[1].strip()
        elif name and version and version != "(none)":
            match = re.match(r"^\s+(?:\*\*\*\s+)?(\S+)\s+-?[0-9]+\s*$", line)
            if match:
                listed = match[1]
                active = all_versions or listed == version
                continue
            if active:
                match = re.match(r"^\s+-?[0-9]+\s+(\S+)\s+(\S+)\s+(\S+)\s+Packages\s*$", line)
                if match:
                    uri, suite_component, arch = match.groups()
                    suite, _, component = suite_component.partition("/")
                    base, sep, requested_arch = name.partition(":")
                    row = candidate(base, requested_arch if sep else arch, listed,
                                    apt_id(uri, suite, component), listed == version)
                    if row:
                        yield row

def apt_effective_sources(raw):
    """APT's package-file list includes cached sources in custom config locations."""
    for line in raw.splitlines():
        match = re.match(r"^\s+-?[0-9]+\s+(\S+)\s+(\S+)\s+(\S+)\s+Packages\s*$",line)
        if match:
            uri, suite_component, _ = match.groups()
            suite, _, component = suite_component.partition("/")
            yield dict(id=apt_id(uri,suite,component),endpoints=[endpoint(uri)],
                       suite=label(suite),component=label(component) if component else "",
                       enabled=None,kind="deb",observed_in_cache=True)

def apt_source_versions(raw):
    """Use the package record's explicit Source field; preserve source version."""
    for item in paragraphs(raw):
        name, arch, version = (item.get(k, "") for k in ("package", "architecture", "version"))
        match = re.fullmatch(r"([A-Za-z0-9.+-]+)(?: \(([^()]+)\))?", item.get("source", name))
        if match and NAME.fullmatch(name) and NAME.fullmatch(arch) and VERSION.fullmatch(version):
            source_version = match[2] or version
            if VERSION.fullmatch(source_version):
                yield (name, arch, version), (match[1], source_version)

def rpm_candidates(raw):
    for line in raw.splitlines():
        fields = line.split("|")
        if len(fields) != 4:
            continue
        name, version, arch, repo = fields
        if repo in ("@System","@commandline","installed","(none)","None","<unknown>","unknown") or not repo or arch in ("src","nosrc"):
            continue
        if version.startswith("(none):"):
            version = "0:" + version[7:]
        row = candidate(name, arch, version, label(repo))
        if row:
            yield row

def yum_list_candidates(raw, *, installed=False):
    """Fallback for RHEL 7 without yum-utils; accept only name.arch rows."""
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) != 3 or "." not in fields[0]:
            continue
        name, arch = fields[0].rsplit(".", 1)
        if arch not in ("x86_64","i686","i386","aarch64","ppc64","ppc64le","s390x","noarch","armv7hl"):
            continue
        repo = fields[2]
        if installed:
            if not repo.startswith("@") or repo in ("@System","@commandline","@anaconda"):
                continue
            repo = repo[1:]
        if not NAME.fullmatch(repo):
            continue
        row = candidate(name,arch,fields[1],label(repo))
        if row:
            yield row

def zypper_repositories(raw):
    root = fromstring(raw)
    for item in root.iter("repo"):
        if not item.get("alias"):
            continue
        enabled = item.get("enabled","").lower()
        urls = [endpoint(node.text.strip()) for node in item.iter("url") if node.text and node.text.strip()]
        yield dict(id=label(item.get("alias")), enabled=True if enabled in ("1","true","yes") else
                   False if enabled in ("0","false","no") else None, endpoints=urls, effective=True)

def zypper_candidates(raw):
    root = fromstring(raw)
    for item in root.iter("update"):
        source = item.find("source")
        if item.get("kind") != "package" or source is None or not source.get("alias"):
            continue
        row = candidate(item.get("name",""), item.get("arch",""), item.get("edition",""),
                        label(source.get("alias")), True)
        if row:
            yield row

def pacman_candidates(raw):
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) >= 3 and NAME.fullmatch(fields[0]):
            row = candidate(fields[1], "", fields[2], fields[0])
            if row:
                yield row

# Fixed shell fragments; config is read as data, never sourced or evaluated.
APT_CONFIG = """for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
[ -f "$f" ] || continue
printf '\\n@@PB_FILE@@%s\\n' "$f"
cat -- "$f" || exit 1
done"""
RPM_CONFIG = """for f in /etc/yum.conf /etc/dnf/dnf.conf /etc/yum.repos.d/*.repo /etc/dnf/repos.d/*.repo /etc/zypp/repos.d/*.repo; do
[ -f "$f" ] || continue
printf '\\n@@PB_FILE@@%s\\n' "$f"
cat -- "$f" || exit 1
done"""

def config_blocks(raw):
    for block in raw.split("\n@@PB_FILE@@")[1:]:
        path, _, contents = block.partition("\n")
        yield path, contents

def collect_repositories(run, distro, packages):
    """run accepts a tuple of arguments; subprocess failures yield partial data."""
    report = RepositoryReport()
    def attempt(tag, command):
        try:
            return run(command)
        except (OSError, ValueError, subprocess.SubprocessError):
            report.issues.append(tag)
            return None

    names = sorted({p.name for p in packages if NAME.fullmatch(p.name)})
    installed_by_version = {}
    for pkg in packages:
        installed_by_version.setdefault((pkg.name,pkg.version),[]).append(pkg)
    if distro.family == "deb":
        raw = attempt("apt_config_unavailable", ("sh","-c",APT_CONFIG))
        if raw is not None:
            for path, block in config_blocks(raw):
                report.repositories.extend(apt_sources(block, path.endswith(".sources")))
        effective = attempt("apt_effective_sources_unavailable", ("apt-cache","-o","Dir::Cache::pkgcache=",
            "-o","Dir::Cache::srcpkgcache=","policy"))
        if effective is not None:
            configured = {r["id"] for r in report.repositories}
            report.repositories.extend(r for r in apt_effective_sources(effective) if r["id"] not in configured)
        specs = sorted({p.name + ":" + p.architecture for p in packages
                        if NAME.fullmatch(p.name) and NAME.fullmatch(p.architecture)})
        for offset in range(0,len(specs),100):
            batch = tuple(specs[offset:offset+100])
            policy = attempt("apt_policy_unavailable", ("apt-cache","-o","Dir::Cache::pkgcache=",
                "-o","Dir::Cache::srcpkgcache=","policy",*batch))
            if policy is None:
                continue
            all_rows = list(apt_policy(policy, all_versions=True))
            candidates = [row for row in all_rows if row["selected"]]
            for row in all_rows:
                for pkg in installed_by_version.get((row["name"],row["version"]),[]):
                    if pkg.architecture == row["architecture"] or pkg.architecture == "all":
                        report.installed_origins.append(dict(name=pkg.name,architecture=pkg.architecture,
                            version=pkg.version,repository_id=row["repository_id"],kind="cached_same_version"))
            details = attempt("apt_candidate_source_unavailable", ("apt-cache","-o","Dir::Cache::pkgcache=",
                "-o","Dir::Cache::srcpkgcache=","--no-all-versions","show",*batch))
            mapping = {}
            if details is not None:
                for key, value in apt_source_versions(details):
                    mapping.setdefault(key,set()).add(value)
            for row in candidates:
                key = (row["name"],row["architecture"],row["version"])
                all_key = (key[0],"all",key[2])
                matches = mapping.get(key,set()) | mapping.get(all_key,set())
                if all_key in mapping and key not in mapping:
                    row["architecture"] = "all"
                if len(matches) == 1:
                    row["source_name"], row["source_version"] = next(iter(matches))
                report.candidates.append(row)
    elif distro.family == "rpm":
        raw = attempt("rpm_config_unavailable", ("sh","-c",RPM_CONFIG))
        if raw is not None:
            for _, block in config_blocks(raw):
                try:
                    report.repositories.extend(rpm_sources(block))
                except configparser.Error:
                    report.issues.append("rpm_config_parse_error")
        if distro.id in ("sles","opensuse"):
            raw = attempt("zypper_effective_sources_unavailable", ("zypper","--non-interactive","--no-refresh","--xmlout","repos","--uri"))
            if raw is not None:
                try:
                    effective = list(zypper_repositories(raw))
                    ids = {r["id"] for r in effective}
                    report.repositories = [r for r in report.repositories if r["id"] not in ids] + effective
                except (ValueError, ParseError, DefusedXmlException):
                    report.issues.append("zypper_repo_xml_invalid")
            raw = attempt("zypper_cache_unavailable", ("zypper","--non-interactive","--no-refresh","--xmlout","list-updates"))
            if raw is not None:
                try:
                    report.candidates.extend(zypper_candidates(raw))
                except (ValueError, ParseError, DefusedXmlException):
                    report.issues.append("zypper_xml_invalid")
        else:
            fmt = "%{name}|%{epoch}:%{version}-%{release}|%{arch}|%{repoid}"
            for offset in range(0,len(names),100):
                batch = tuple(names[offset:offset+100])
                if distro.id == "rhel" and distro.release.split(".")[0] == "7":
                    command = ("repoquery","-C","--pkgnarrow=available","--show-duplicates","--qf",fmt,*batch)
                else:
                    command = ("dnf","-C","-q","repoquery","--available","--qf",fmt,*batch)
                raw = attempt("rpm_cache_unavailable", command)
                if raw is not None:
                    report.candidates.extend(rpm_candidates(raw))
                elif distro.id == "rhel" and distro.release.split(".")[0] == "7":
                    raw = attempt("yum_cache_unavailable", ("yum","-C","-q","--showduplicates","list","available",*batch))
                    if raw is not None:
                        report.candidates.extend(yum_list_candidates(raw))
            legacy = distro.id == "rhel" and distro.release.split(".")[0] == "7"
            if legacy:
                raw = attempt("yum_installed_origin_unavailable", ("yum","-C","-q","list","installed"))
                origin_rows = list(yum_list_candidates(raw,installed=True)) if raw is not None else []
            else:
                raw = attempt("dnf_installed_origin_unavailable", ("dnf","-C","-q","repoquery","--installed",
                    "--qf","%{name}|%{epoch}:%{version}-%{release}|%{arch}|%{from_repo}"))
                origin_rows = list(rpm_candidates(raw)) if raw is not None else []
            for row in origin_rows:
                report.installed_origins.append(dict(name=row["name"],architecture=row["architecture"],
                    version=row["version"],repository_id=row["repository_id"],kind="package_manager_record"))
    else:
        raw = attempt("pacman_config_unavailable", ("pacman-conf","--repo-list"))
        if raw is not None:
            for repo in raw.splitlines():
                if not NAME.fullmatch(repo):
                    continue
                servers = attempt("pacman_servers_unavailable", ("pacman-conf","--repo",repo,"Server"))
                report.repositories.append(dict(id=repo,enabled=True,
                    endpoints=[endpoint(uri) for uri in (servers or "").splitlines() if uri]))
        raw = attempt("pacman_cache_unavailable", ("pacman","-Sl"))
        if raw is not None:
            report.candidates.extend(pacman_candidates(raw))

    if distro.family == "pacman":
        installed_versions = {(p.name,p.version):p for p in packages}
        for row in report.candidates:
            pkg = installed_versions.get((row["name"],row["version"]))
            if pkg:
                report.installed_origins.append(dict(name=pkg.name,architecture=pkg.architecture,version=pkg.version,
                    repository_id=row["repository_id"],kind="cached_same_version"))
    report.installed_origins = list({repr(row):row for row in report.installed_origins}.values())
    # Only installed names; keep unknown repository mappings visible, not trusted.
    installed = set(names)
    report.candidates = list({repr(row):row for row in report.candidates if row["name"] in installed}.values())
    configured = {r["id"] for r in report.repositories}
    for rid in sorted(({c["repository_id"] for c in report.candidates} | {c["repository_id"] for c in report.installed_origins}) - configured):
        report.repositories.append(dict(id=rid,enabled=None,endpoints=[],observed_in_cache=True))
    report.issues = sorted(set(report.issues))
    return report
