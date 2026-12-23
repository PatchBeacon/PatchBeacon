"""Inspect local package-manager file metadata, not cryptographic attestation."""
from collections import Counter
import re
import subprocess
from .repository_inventory import NAME

# Preserve native exit status without exposing output outside the collector.
WRAPPER = ' "$@" 2>&1; rc=$?; printf "\\n@@PB_VERIFY_EXIT@@%s\\n" "$rc" '

def audit_package(run,distro,package):
    if not NAME.fullmatch(package.name):
        return "UNKNOWN",0
    if distro.family=="deb" and NAME.fullmatch(package.architecture):
        command=("dpkg","--verify",package.name+":"+package.architecture)
    elif distro.family=="rpm" and NAME.fullmatch(package.architecture):
        # Do not execute package verification scripts or dependency checks.
        command=("rpm","-V","--noscripts","--nodeps",package.name+"."+package.architecture)
    elif distro.family=="pacman":
        command=("pacman","-Qkk",package.name)
    else:
        return "UNKNOWN",0
    try:
        raw=run(("sh","-c",WRAPPER,"pb-verify",*command))
    except (OSError,ValueError,subprocess.SubprocessError):
        return "UNKNOWN",0
    output,sep,status=raw.rpartition("\n@@PB_VERIFY_EXIT@@")
    if not sep or not status.strip().isdigit():
        return "UNKNOWN",0
    rc=int(status.strip())
    lines=[line for line in output.splitlines() if line.strip()]
    if rc not in (0,1):
        return "UNKNOWN",len(lines)
    if distro.family=="pacman":
        summaries=[re.fullmatch(re.escape(package.name)+r": (\d+) total files, (\d+) altered files",line)
                   for line in lines]
        summaries=[m for m in summaries if m]
        if len(summaries)!=1:
            return "UNKNOWN",len(lines)
        if int(summaries[0][2]) or rc or len(lines)!=1:
            return "DIFFERENCE_OR_UNREADABLE",max(1,len(lines)-1)
        if int(summaries[0][1])==0:
            return "UNKNOWN",0
        return "NO_DIFFERENCES_REPORTED",0
    if rc or lines:
        return "DIFFERENCE_OR_UNREADABLE",len(lines)
    return "NO_DIFFERENCES_REPORTED",0

def audit_inventory(run,distro,packages,limit=20):
    if type(limit) is not int or not 1<=limit<=1000:
        raise ValueError("Installed integrity limit must be 1..1000")
    counts=Counter((p.name,p.architecture) for p in packages)
    rows=[]
    for ordinal,pkg in enumerate(packages[:limit]):
        if counts[(pkg.name,pkg.architecture)]>1:
            status,count="UNKNOWN",0
        else:
            status,count=audit_package(run,distro,pkg)
        rows.append(dict(package_ordinal=ordinal,package=pkg.name,version=pkg.version,
                         architecture=pkg.architecture,status=status,diagnostic_lines=count))
    return dict(method="native_local_metadata",total_packages=len(packages),
                checked=len(rows),unexamined=len(packages)-len(rows),results=rows)
