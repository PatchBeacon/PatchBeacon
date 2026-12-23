"""Read-only inventory primitives for supported Linux distributions."""
from dataclasses import dataclass
import shlex
from .release_policy import require_supported

@dataclass(frozen=True)
class Distribution:
    id: str
    family: str
    release: str
    codename: str
    rolling: bool
    variant: str = ""
    version_id: str = ""
    pretty_name: str = ""

# Never use ID_LIKE to silently treat derivatives as the upstream distribution.
DISTROS = {
    "debian": ("debian", "deb", False),
    "ubuntu": ("ubuntu", "deb", False),
    "kali": ("kali", "deb", True),
    "opensuse": ("opensuse", "rpm", False),
    "opensuse-leap": ("opensuse", "rpm", False),
    "opensuse-tumbleweed": ("opensuse", "rpm", True),
    "opensuse-slowroll": ("opensuse", "rpm", True),
    "sles": ("sles", "rpm", False),
    "sles_sap": ("sles", "rpm", False),
    "rhel": ("rhel", "rpm", False),
    "fedora": ("fedora", "rpm", False),
    "rocky": ("rocky", "rpm", False),
    "almalinux": ("almalinux", "rpm", False),
    "arch": ("arch", "pacman", True),
    "manjaro": ("manjaro", "pacman", True),
}

def detect_distribution(os_release: str) -> Distribution:
    fields = {}
    for line in os_release.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key not in ("ID", "VERSION_ID", "VERSION_CODENAME", "UBUNTU_CODENAME", "PRETTY_NAME"):
            continue
        parts = shlex.split(value, comments=False, posix=True)
        if len(parts) > 1:
            raise ValueError("Malformed os-release field")
        fields[key] = parts[0] if parts else ""
    raw_id = fields.get("ID", "").lower()
    if raw_id not in DISTROS:
        raise ValueError("Unsupported distribution: " + raw_id)
    distro, family, rolling = DISTROS[raw_id]
    version_id = fields.get("VERSION_ID", "")
    release = "rolling" if rolling else version_id or (fields.get("VERSION_CODENAME", "") if distro == "debian" else "")
    if not release:
        raise ValueError("Missing distribution release")
    detected = Distribution(distro, family, release,
                        fields.get("VERSION_CODENAME") or fields.get("UBUNTU_CODENAME", ""), rolling, raw_id, version_id, fields.get("PRETTY_NAME", ""))
    require_supported(detected)
    return detected

@dataclass(frozen=True)
class Package:
    name: str
    version: str
    architecture: str = ""
    source_name: str = ""
    source_version: str = ""
    vendor: str = ""

# These fixed commands do not update metadata, install packages or require sudo.
COMMANDS = {
    "deb": ("dpkg-query", "-W", "-f=${db:Status-Abbrev}\\t${Package}\\t${Version}\\t${Architecture}\\t${source:Package}\\t${source:Version}\\n"),
    "rpm": ("rpm", "-qa", "--qf", "%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\t%{VENDOR}\\n"),
    "pacman": ("pacman", "-Q"),
}

def parse_packages(family: str, output: str) -> list[Package]:
    result = []
    for line in output.splitlines():
        if not line.strip():
            continue
        if family == "deb":
            state, name, version, arch, source, source_version = line.split("\t")
            if len(state) < 2:
                raise ValueError("Malformed dpkg status")
            if state[1] != "i":
                continue
            result.append(Package(name, version, arch, source or name,
                                  source_version or (version if not source or source == name else "")))
        elif family == "rpm":
            name, epoch, version, release, arch, source, vendor = line.split("\t")
            epoch = "0" if epoch in ("", "(none)") else epoch
            if not epoch.isascii() or not epoch.isdecimal():
                raise ValueError("Malformed RPM epoch")
            # SOURCERPM is retained verbatim; source package names are not guessed.
            result.append(Package(name, f"{epoch}:{version}-{release}", arch,
                                  "" if source == "(none)" else source,
                                  "", "" if vendor == "(none)" else vendor))
        elif family == "pacman":
            name, version = line.split()
            result.append(Package(name, version))
        else:
            raise ValueError("Unsupported package family")
    return result
