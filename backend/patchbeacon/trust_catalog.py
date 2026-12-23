"""Small reviewed trust catalog; never derive trust from a remote host.

Docker publishes the RPM fingerprint in its RHEL/CentOS install guides.
The Debian key fingerprint is documented in Docker's public repository
signature issue #905. Key rotations require a reviewed catalog update.
"""
from .repository_inventory import endpoint

DOCKER_DEB = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
DOCKER_RPM = "060A61C51B558A7F742B77AAC52FEB6B621E9F35"
DOCKER = "https://download.docker.com/linux/"
DEBIAN_CODENAMES = {"10":"buster","11":"bullseye","12":"bookworm","13":"trixie"}
UBUNTU_CODENAMES = {"18.04":"bionic","18.10":"cosmic","19.04":"disco","19.10":"eoan",
    "20.04":"focal","20.10":"groovy","21.04":"hirsute","21.10":"impish",
    "22.04":"jammy","22.10":"kinetic","23.04":"lunar","23.10":"mantic",
    "24.04":"noble","24.10":"oracular","25.04":"plucky","25.10":"questing",
    "26.04":"resolute"}
ARCH = {"x86_64":"amd64","aarch64":"arm64","armv7l":"armhf","ppc64le":"ppc64el","s390x":"s390x"}

def matches_endpoint(repo,url):
    wanted=endpoint(url)
    return any(all(e.get(k)==v for k,v in wanted.items()) for e in repo.get("endpoints",[]))

def docker_policy(distro,repo,architecture):
    if repo.get("enabled") is not True or repo.get("trust_override"):
        return None
    common=dict(distribution=distro.id,release=distro.release,variant=distro.variant,
                repository_id=repo["id"],trust_source="builtin-docker")
    if distro.id in ("debian","ubuntu") and repo.get("kind")=="deb":
        base=DOCKER+distro.id
        codename=(DEBIAN_CODENAMES if distro.id=="debian" else UBUNTU_CODENAMES).get(distro.release)
        if (not codename or repo.get("suite")!=codename
                or repo.get("component") not in ("stable","test","nightly","edge")
                or architecture not in ARCH or not matches_endpoint(repo,base)):
            return None
        return dict(common,base_url=base,match_url=base,suite=codename,
                    component=repo["component"],architecture=ARCH[architecture],
                    key_url=base+"/gpg",fingerprints=[DOCKER_DEB])
    if distro.id in ("rhel","rocky","almalinux","fedora"):
        flavors=("rhel",) if distro.id=="rhel" else ("fedora",) if distro.id=="fedora" else ("centos",)
        release=distro.release.split(".")[0]
        if architecture not in ("x86_64","aarch64","s390x","ppc64le"):
            return None
        for flavor in flavors:
            root=DOCKER+flavor
            for channel in ("stable","test","nightly"):
                expanded=f"{root}/{release}/{architecture}/{channel}"
                for configured in (expanded,f"{root}/$releasever/$basearch/{channel}"):
                    if matches_endpoint(repo,configured):
                        return dict(common,base_url=expanded,match_url=configured,
                                    key_url=root+"/gpg",fingerprints=[DOCKER_RPM])
    return None
