"""Identify Ubuntu vendor fix channels without assuming host subscription access."""
import hashlib
import re

STANDARD="UBUNTU_STANDARD"
APPS="UBUNTU_ESM_APPS"
INFRA="UBUNTU_ESM_INFRA"
PRO="UBUNTU_PRO"
FIPS="UBUNTU_PRO_FIPS"
REALTIME="UBUNTU_PRO_REALTIME"
RESTRICTED=frozenset((APPS,INFRA,PRO,FIPS,REALTIME))
ESM_VERSION=re.compile(r"^(.+)\+esm([0-9]+)$")
CODENAMES=dict(zip((f"{y}.{m}" for y in range(18,27) for m in ("04","10")),
    ("bionic","cosmic","disco","eoan","focal","groovy","hirsute","impish",
     "jammy","kinetic","lunar","mantic","noble","oracular","plucky","questing","resolute","stonking")))

def fix_channel(rule):
    if rule.distribution!="ubuntu" or not rule.fixed_version:
        return None
    ecosystem,_,distro=(rule.scope_key or "").partition("|distro=")
    if ecosystem.startswith("Ubuntu:Pro:FIPS") or distro.startswith(("fips/","fips-updates/","fips-preview/")):
        return FIPS
    if ":Realtime:Kernel" in ecosystem or distro.startswith("realtime/"):
        return REALTIME
    if distro.startswith("esm-apps/"):
        return APPS
    if distro.startswith("esm-infra/"):
        return INFRA
    if ecosystem.startswith("Ubuntu:Pro:") or ESM_VERSION.fullmatch(rule.fixed_version):
        return PRO
    if ecosystem.startswith("Ubuntu:"):
        return STANDARD
    return None

def repo_channel(repo,release):
    """Recognize only explicit Canonical ESM paths and release-specific suites.

    The stored endpoint has no credentials or URL path. Its stable path hash
    lets us compare against known public paths without revealing secrets.
    """
    codename=CODENAMES.get(release)
    if not codename or repo.get("kind")!="deb":
        return None
    endpoints=repo.get("endpoints") or []
    for service,channel in (("apps",APPS),("infra",INFRA)):
        path_id=hashlib.sha256(("/"+service+"/ubuntu").encode()).hexdigest()[:24]
        if (repo.get("suite") in (f"{codename}-{service}-security",f"{codename}-{service}-updates")
                and endpoints and all(e.get("origin")=="https://esm.ubuntu.com"
                    and e.get("path_id")==path_id for e in endpoints)):
            return channel
    return None

def channel_matches(required,observed):
    return observed==required or (required==PRO and observed in (APPS,INFRA))

def restricted_fix_met(installed,fixed,channel,compare):
    """A higher ordinary version alone is not proof of an ESM fix.

    Exact vendor version or a later ESM revision of the same version series
    is conditional version evidence; never infer installed provenance.
    """
    try:
        if compare(installed,fixed)==0:
            return True
        old,new=ESM_VERSION.fullmatch(fixed),ESM_VERSION.fullmatch(installed)
        return bool(channel in (APPS,INFRA,PRO) and old and new and
                    old[1]==new[1] and int(new[2])>=int(old[2]))
    except (ValueError,OSError,RuntimeError,TypeError):
        return False
