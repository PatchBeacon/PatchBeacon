"""Package version ordering independent of the collector's Linux distribution."""
import re
from univers import arch, debian, rpm

def compare_versions(family: str, left: str, right: str) -> int:
    # Preserve case and epoch; do not use generic SemVer normalization.
    for version in (left, right):
        if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+:~_^%=-]{0,1023}", version):
            raise ValueError("Invalid package version")
    if family == "deb":
        result = debian.compare_versions(left, right)
    elif family == "rpm":
        result = rpm.compare_rpm_versions(left, right)
    elif family == "pacman":
        result = arch.vercmp(left, right)
    else:
        raise ValueError("Unknown package version family")
    return (result > 0) - (result < 0)
