"""Small reviewed trust catalog; never derive trust from a remote host.

Docker publishes the RPM fingerprint in its RHEL/CentOS install guides.
The Debian key fingerprint is documented in Docker's public repository
signature issue #905. Key rotations require a reviewed catalog update.
"""
import re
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

# Debian FTP master key listing and announced release keys:
# https://ftp-master.debian.org/keys.html
DEBIAN_KEYS = {
    "11": ("1F89983E0081FDE018F3CC9673A4F27B8DD47936","AC530D520F2F3269F5E98313A48449044AAD5C5D","A4285295FC7B1A81600062A9605C66F00D6C9793"),
    "12": ("B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8","05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0","4D64FEC119C2029067D6E791F8D2585B8783D481"),
    "13": ("04B54C3CDCA79751B16BC6B5225629DF75B188BD","5E04A1E3223A19A20706E20F9904613D4CCE68C6","41587F7DB8C774BCCF131416762F67A0B2C39DE4"),
}
UBUNTU_ARCHIVE = "F6ECB3762474EDA9D21B7022871920D1991BC93C"

def distribution_policy(distro,repo,architecture):
    """Recognize only explicitly catalogued official archive roots and suites."""
    if (repo.get("enabled") is not True or repo.get("trust_override")
            or repo.get("kind")!="deb" or architecture not in ARCH):
        return None
    if distro.id=="debian" and distro.release in DEBIAN_KEYS:
        codename=DEBIAN_CODENAMES[distro.release]
        roots=("deb.debian.org/debian","deb.debian.org/debian-security","security.debian.org/debian-security")
        components=("main","contrib","non-free","non-free-firmware")
        # Oldstable metadata can also be signed by the active next archive key.
        key_urls=[]
        pins=[]
        if repo.get("suite","").endswith("-security"):
            key_urls=["https://ftp-master.debian.org/keys/archive-key-"+distro.release+"-security.asc"]
            pins=[DEBIAN_KEYS[distro.release][1]]
        else:
            for release,keys in DEBIAN_KEYS.items():
                key_urls.append("https://ftp-master.debian.org/keys/archive-key-"+release+".asc")
                pins.append(keys[0])
            key_urls.append("https://ftp-master.debian.org/keys/release-"+distro.release+".asc")
            pins.append(DEBIAN_KEYS[distro.release][2])
    elif distro.id=="ubuntu" and distro.release in UBUNTU_CODENAMES:
        codename=UBUNTU_CODENAMES[distro.release]
        roots=("archive.ubuntu.com/ubuntu","security.ubuntu.com/ubuntu","ports.ubuntu.com/ubuntu-ports")
        # Canonical's official country-mirror namespace:
        # https://ubuntu.com/project/docs/release-team/mirrors/
        # Match the exact /ubuntu root, not arbitrary mirror paths or domains.
        # The existing Ubuntu archive signing-key pin still applies.
        country_roots=set()
        for ep in repo.get("endpoints",[]):
            match=re.fullmatch(r"https?://([a-z]{2}\.archive\.ubuntu\.com)",ep.get("origin",""))
            if match:
                country_roots.add(match[1]+"/ubuntu")
        roots+=tuple(sorted(country_roots))
        components=("main","restricted","universe","multiverse")
        key_urls=["https://archive.ubuntu.com/ubuntu/project/ubuntu-archive-keyring.gpg"]
        pins=[UBUNTU_ARCHIVE]
    else:
        return None
    suite=repo.get("suite")
    if suite not in (codename,codename+"-security",codename+"-updates",codename+"-backports") or repo.get("component") not in components:
        return None
    for root in roots:
        if distro.id=="debian" and (root.endswith("debian-security") != suite.endswith("-security")):
            continue
        for scheme in ("https://","http://"):
            match=scheme+root
            if matches_endpoint(repo,match):
                return dict(distribution=distro.id,release=distro.release,variant=distro.variant,
                    repository_id=repo["id"],base_url="https://"+root,match_url=match,
                    suite=suite,component=repo["component"],architecture=ARCH[architecture],
                    key_urls=key_urls,fingerprints=pins,trust_source="builtin-distribution",
                    max_metadata_age_days=3650 if suite==codename else 30)
    return None
