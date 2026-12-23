"""Vendor data adapters; never substitute a parent distro for a derivative."""
from dataclasses import dataclass
import re
from .package_matching import Rule

DEBIAN_URL = "https://security-tracker.debian.org/tracker/data/json"
ARCH_URL = "https://security.archlinux.org/json"
DEBIAN_RELEASES = {"wheezy": "7", "jessie": "8", "stretch": "9", "buster": "10",
                   "bullseye": "11", "bookworm": "12", "trixie": "13",
                   "forky": "forky", "sid": "sid"}
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

@dataclass(frozen=True)
class SourceRule:
    rule: Rule
    raw: dict

def debian_rules(data):
    """Debian tracker keys identify source packages, not binary packages."""
    if not isinstance(data, dict) or not data:
        raise ValueError("Empty or invalid Debian tracker response")
    for package, issues in data.items():
        for cve, issue in issues.items():
            if not CVE.fullmatch(cve):
                continue
            for codename, info in issue.get("releases", {}).items():
                release = DEBIAN_RELEASES.get(codename, codename)
                fixed = info.get("fixed_version")
                status = info.get("status")
                state = "unknown"
                if status == "resolved" and fixed == "0":
                    state, fixed = "not_affected", None
                elif status in ("resolved", "open") and fixed and fixed != "0":
                    state = "fixed" if status == "resolved" else "affected"
                elif status == "open":
                    state = "affected"
                else:
                    fixed = None
                yield SourceRule(Rule(cve, "debian", release, package, "source", state,
                    fixed, scope_verified=True, source=DEBIAN_URL),
                    {"codename": codename, "status": info, "description": issue.get("description"),
                     "scope": issue.get("scope")})

def arch_rules(data):
    """Arch's affected field is an observed version, not an introduced boundary."""
    if not isinstance(data, list) or not data:
        raise ValueError("Empty or invalid Arch tracker response")
    for group in data:
        status = str(group.get("status", "")).lower()
        fixed, affected = group.get("fixed"), group.get("affected")
        for cve in group.get("issues", []):
            if not CVE.fullmatch(cve):
                continue
            for package in group.get("packages", []):
                # Unknown or unconfirmed tracker records remain unknown even if
                # a proposed fixed version is present. Older versions outside
                # the observed range cannot be declared affected from this feed.
                state = "unknown"
                if status == "fixed" and fixed and affected:
                    state = "fixed"
                elif status == "vulnerable" and affected:
                    state = "affected"
                yield SourceRule(Rule(cve, "arch", "rolling", package, "binary", state,
                    fixed if state == "fixed" else None, scope_verified=True,
                    source=ARCH_URL, observed_affected_version=affected), group)

SOURCES = {"debian": (DEBIAN_URL, debian_rules), "arch": (ARCH_URL, arch_rules)}
