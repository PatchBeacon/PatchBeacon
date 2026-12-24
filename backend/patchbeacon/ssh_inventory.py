"""Agentless, non-interactive inventory via OpenSSH; no remote installation."""
from dataclasses import dataclass, field
from pathlib import Path
import re
import shlex
import subprocess
from .repository_inventory import RepositoryReport, collect_repositories
from .linux_inventory import COMMANDS, Distribution, Package, detect_distribution, parse_packages

@dataclass(frozen=True)
class SSHTarget:
    hostname: str
    username: str
    known_hosts: Path | None
    identity_file: Path | None
    port: int = 22
    password: str | None = field(default=None,repr=False)
    host_fingerprint: str | None = None

@dataclass(frozen=True)
class Inventory:
    distro: Distribution
    architecture: str
    running_kernel: str
    packages: list[Package]
    repository_report: RepositoryReport | None = None

def run(target: SSHTarget, command: tuple[str, ...]) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}", target.hostname):
        raise ValueError("Invalid SSH hostname")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", target.username):
        raise ValueError("Invalid SSH username")
    if not 1 <= target.port <= 65535:
        raise ValueError("Invalid SSH port")
    if target.password is not None:
        from .ssh_password import run_password
        return run_password(target,command)
    if target.known_hosts is None or target.identity_file is None or not target.known_hosts.is_file() or not target.identity_file.is_file():
        raise ValueError("Explicit SSH key and known_hosts file required")
    if not target.known_hosts.is_absolute() or not target.identity_file.is_absolute():
        raise ValueError("SSH credential paths must be absolute")
    args = ["ssh", "-F", "/dev/null", "-T", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={target.known_hosts}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=none", "-o", "ClearAllForwardings=yes",
            "-o", "ForwardAgent=no", "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2",
            "-i", str(target.identity_file), "-p", str(target.port),
            "-l", target.username, "--", target.hostname,
            "LC_ALL=C " + shlex.join(command)]
    completed = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=120, check=True)
    if len(completed.stdout) > 64 * 1024 * 1024:
        raise ValueError("SSH inventory exceeded maximum output")
    return completed.stdout.decode("utf-8", errors="strict")

def collect(target: SSHTarget) -> Inventory:
    distro = detect_distribution(run(target, ("cat", "/etc/os-release")))
    architecture = run(target, ("uname", "-m")).strip()
    kernel = run(target, ("uname", "-r")).strip()
    packages = parse_packages(distro.family, run(target, COMMANDS[distro.family]))
    if not packages:
        raise ValueError("Empty package inventory")
    repositories = collect_repositories(lambda command: run(target, command), distro, packages)
    return Inventory(distro, architecture, kernel, packages, repositories)
