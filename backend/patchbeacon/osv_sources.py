"""Read public vendor OSV archives without sending host inventories to OSV.

Only simple, unambiguous ecosystem fix ranges produce definitive rules.
Other records remain candidate associations, never a proof of vulnerability.
"""
import io
import re
import zipfile
from functools import partial
from urllib.parse import quote, urlsplit, parse_qs
from .linux_sources import CVE, SourceRule
from .package_matching import Rule
from .validation import strict_json

ECOSYSTEMS = {"ubuntu": "Ubuntu", "rhel": "Red Hat", "rocky": "Rocky Linux",
              "almalinux": "AlmaLinux", "opensuse": "openSUSE", "sles": "SUSE"}
PREFIXES = {"ubuntu": ("UBUNTU-CVE-",), "rhel": ("RHSA-",),
            "rocky": ("RLSA-", "RXSA-"), "almalinux": ("ALSA-",),
            "opensuse": ("openSUSE-SU-", "SUSE-SU-"), "sles": ("SUSE-SU-", "openSUSE-SU-")}

def release_scope(distro, ecosystem):
    if distro == "ubuntu":
        match = re.fullmatch(r"Ubuntu:(?:Pro:(?:FIPS(?:-updates|-preview)?:)?)?([0-9]{2}\.[0-9]{2})(?::LTS)?(?::Realtime:Kernel)?", ecosystem)
        return (match[1], "exact", None) if match else None
    if distro in ("rocky", "almalinux"):
        match = re.fullmatch(re.escape(ECOSYSTEMS[distro]) + r":([0-9]+(?:\.[0-9]+)?)", ecosystem)
        return (match[1], "exact" if "." in match[1] else "major", None) if match else None
    if distro == "rhel":
        match = re.fullmatch(r"Red Hat:(?:enterprise_linux|rhel_[a-z0-9_]+):([0-9]+(?:\.[0-9]+)?)(?::.*)?", ecosystem)
        return (match[1], "exact" if "." in match[1] else "major", None) if match else None
    if distro == "opensuse":
        match = re.fullmatch(r"openSUSE:Leap ([0-9]+(?:\.[0-9]+)?)", ecosystem)
        if match:
            return match[1], "exact", "opensuse-leap"
        if ecosystem in ("openSUSE:Tumbleweed", "openSUSE:Slowroll"):
            return "rolling", "exact", "opensuse-" + ecosystem.split(":")[1].lower()
        return None
    if distro == "sles":
        match = re.fullmatch(r"SUSE:Linux Enterprise Server( for SAP Applications)? ([0-9]+)(?: SP([0-9]+))?(?:-[A-Za-z0-9_-]+)?", ecosystem)
        if match:
            release = match[2] + ("." + match[3] if match[3] else "")
            return release, "exact", "sles_sap" if match[1] else "sles"
    return None

def simple_fix(affected):
    ranges = affected.get("ranges", [])
    if len(ranges) != 1 or ranges[0].get("type") != "ECOSYSTEM":
        return None
    events = ranges[0].get("events", [])
    if len(events) != 2 or events[0] != {"introduced": "0"} or set(events[1]) != {"fixed"}:
        return None
    fixed = events[1]["fixed"]
    return fixed if isinstance(fixed, str) and fixed and fixed != "0" else None

def record_rules(record, distro):
    identifier = record.get("id", "")
    if record.get("withdrawn") or not identifier.startswith(PREFIXES[distro]):
        return
    direct = set()
    if identifier.startswith("UBUNTU-CVE-"):
        cve = identifier.removeprefix("UBUNTU-")
        if CVE.fullmatch(cve):
            direct.add(cve)
    direct.update(x for x in record.get("aliases", []) if CVE.fullmatch(x))
    associated = {x for field in ("upstream", "related") for x in record.get(field, []) if CVE.fullmatch(x)}
    cves = direct | associated
    if not cves:
        return
    for affected in record.get("affected", []):
        pkg = affected.get("package", {})
        ecosystem = pkg.get("ecosystem", "")
        scope = release_scope(distro, ecosystem)
        name = pkg.get("name")
        if not scope or not name:
            continue
        release, release_kind, variant = scope
        fixed = simple_fix(affected)
        qualifiers = parse_qs(urlsplit(pkg.get("purl", "")).query)
        arch = qualifiers.get("arch", [None])[0]
        # An operator must verify the exact product stream, including module,
        # subscription and distribution qualifiers. Do not equate EUS/ESM
        # and base channels or derivative distributions.
        scope_key = ecosystem
        if qualifiers.get("distro"):
            scope_key += "|distro=" + qualifiers["distro"][0]
        package_rows = []
        if distro == "ubuntu":
            package_rows.append((name, "source", fixed, None, bool(fixed)))
        elif distro in ("opensuse", "sles"):
            # SUSE's name is a source RPM. Its explicit binaries list provides
            # binary names and fixed versions; never infer names from the source.
            binaries = {}
            for entry in affected.get("ecosystem_specific", {}).get("binaries", []):
                if not isinstance(entry, dict):
                    continue
                for binary, version in entry.items():
                    if isinstance(version, str):
                        binaries.setdefault(binary, set()).add(version)
            for binary, versions in binaries.items():
                binary_fix = next(iter(versions)) if len(versions) == 1 and fixed else None
                package_rows.append((binary, "binary", binary_fix, None, bool(binary_fix)))
            if not package_rows:
                package_rows.append((name, "binary", None, None, False))
        else:
            # RPM feeds may use source RPM names. Require an explicit binary
            # architecture and a plain binary name for definitive matching.
            binary = bool(arch and arch not in ("src", "source", "nosrc") and ":" not in name)
            package_rows.append((name, "binary", fixed, arch if binary else None, bool(fixed and binary)))
        for package, kind, bound, architecture, certain in package_rows:
            for cve in sorted(cves):
                # Multiple CVEs in one erratum do not prove each CVE affects
                # every listed package. Keep such associations as UNKNOWN.
                cve_certain = cve in direct if direct else len(cves) == 1
                rule = Rule(cve, distro, release, package, kind,
                            "fixed" if bound else "unknown", bound, architecture,
                            scope_verified=bool(certain and cve_certain),
                            source="https://osv.dev/vulnerability/" + quote(identifier, safe=""),
                            variant=variant, release_scope=release_kind, scope_key=scope_key)
                yield SourceRule(rule, {"advisory_id": identifier, "modified": record.get("modified"),
                                        "published": record.get("published"), "summary": record.get("summary"),
                                        "affected": affected, "cve_association": "direct" if cve in direct else "related",
                                        "ecosystem": ecosystem})

def archive_rules(payload, distro):
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        entries = archive.infolist()
        if len(entries) > 300000:
            raise ValueError("OSV archive contains too many entries")
        total = 0
        for entry in entries:
            if entry.is_dir() or not entry.filename.endswith(".json"):
                continue
            total += entry.file_size
            if entry.file_size > 16 * 1024 * 1024 or total > 2 * 1024**3:
                raise ValueError("OSV archive exceeds expansion limits")
            with archive.open(entry) as stream:
                raw = stream.read(16 * 1024 * 1024 + 1)
            if len(raw) > 16 * 1024 * 1024:
                raise ValueError("OSV entry exceeds size limit")
            record = strict_json(raw)
            if not isinstance(record, dict):
                raise ValueError("Invalid OSV record")
            yield from record_rules(record, distro)

OSV_SOURCES = {"osv-" + distro:
    ("https://storage.googleapis.com/osv-vulnerabilities/" + quote(ecosystem, safe="") + "/all.zip",
     partial(archive_rules, distro=distro)) for distro, ecosystem in ECOSYSTEMS.items()}
