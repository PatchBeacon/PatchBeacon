"""Stable release scope, reviewed 2026-12-23. Update with the support matrix."""
import re

UBUNTU = {f"{year}.{month}" for year in range(18, 27) for month in ("04", "10")}
DEBIAN = {"10", "11", "12", "13"}
FEDORA = {str(n) for n in range(28, 46)}
LEAP = {f"15.{n}" for n in range(7)} | {"16.0", "16.1"}
SLES = {"15", "16"} | {f"15.{n}" for n in range(8)} | {"16.0", "16.1"}
RPM = {"rhel": {7: (0,9), 8: (0,10), 9: (0,9), 10: (0,3)},
       "rocky": {8: (4,10), 9: (0,9), 10: (0,3)},
       "almalinux": {8: (3,10), 9: (0,9), 10: (0,3)}}

def supported_release(distribution, release, *, variant="", version_id=""):
    if release == "rolling":
        if distribution not in ("arch", "manjaro", "kali", "opensuse"):
            return False
        if distribution == "opensuse" and variant not in ("", "opensuse-tumbleweed", "opensuse-slowroll"):
            return False
        # A rolling release has no reliable installation date in os-release.
        # Reject explicit date-based pre-2018 snapshots and older Manjaro series.
        match = re.match(r"^(20[0-9]{2})(?:[.\-]|[0-9]{4}$|$)", version_id)
        if match and not 2018 <= int(match[1]) <= 2026:
            return False
        if distribution == "manjaro":
            short = re.fullmatch(r"([0-9]{1,2})(?:\.[0-9]+){0,2}", version_id)
            if short and int(short[1]) < 17:
                return False
        return True
    if distribution == "ubuntu":
        return release in UBUNTU
    if distribution == "debian":
        return release in DEBIAN
    if distribution == "fedora":
        return release in FEDORA
    if distribution == "opensuse":
        return release in LEAP
    if distribution == "sles":
        return release in SLES
    if distribution in RPM:
        match = re.fullmatch(r"([0-9]+)(?:\.([0-9]+))?", release)
        if not match or int(match[1]) not in RPM[distribution]:
            return False
        low, high = RPM[distribution][int(match[1])]
        return match[2] is None or low <= int(match[2]) <= high
    return False

def require_supported(distro):
    if not supported_release(distro.id, distro.release, variant=distro.variant, version_id=distro.version_id):
        raise ValueError("Linux release outside supported 2018+ release matrix")
