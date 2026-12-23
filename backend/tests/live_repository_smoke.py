"""No fixtures: retrieve Docker's public Debian repository and an actual package."""
from datetime import datetime, timezone
from pathlib import Path
import tempfile
from patchbeacon.repository_live import apt_index, rpm_index, pacman_index, verify_artifact
from patchbeacon.repository_trust import KeyVerifier
from patchbeacon.transport import PublicClient

DOCKER_RPM_PIN="060A61C51B558A7F742B77AAC52FEB6B621E9F35"
DOCKER_PIN="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
BASE="https://download.docker.com/linux/debian/"

def main():
    with tempfile.TemporaryDirectory() as temp, PublicClient(60,5) as client:
        key=Path(temp)/"docker.asc"
        key.write_bytes(client.get(BASE+"gpg",max_bytes=1024*1024).content)
        policy=dict(base_url=BASE,suite="bookworm",component="stable",
                    architecture="amd64",repository_id="docker",max_metadata_age_days=90)
        with KeyVerifier(key,[DOCKER_PIN]) as verifier:
            rows=list(apt_index(client,policy,verifier,datetime.now(timezone.utc)))
            choices=[(row,info) for row,info in rows if row["name"]=="docker-ce-rootless-extras"
                     and 0<info["size"]<=64*1024*1024]
            assert choices,"No suitable Docker package found"
            row,info=choices[-1]
            status,pins=verify_artifact(client,policy,verifier,row,info,"deb")
            assert status=="VERIFIED" and DOCKER_PIN in pins
            print(f"LIVE_EXTERNAL_OK package={row['name']} version={row['version']} "
                  f"bytes={info['size']} signer={DOCKER_PIN} index_entries={len(rows)}",flush=True)
def rpm_smoke():
    base="https://download.docker.com/linux/rhel/9/x86_64/stable/"
    with tempfile.TemporaryDirectory() as temp, PublicClient(60,5) as client:
        key=Path(temp)/"docker-rpm.asc"
        key.write_bytes(client.get("https://download.docker.com/linux/rhel/gpg",max_bytes=1024*1024).content)
        policy=dict(base_url=base,repository_id="docker-ce-stable")
        with KeyVerifier(key,[DOCKER_RPM_PIN]) as verifier:
            rows=list(rpm_index(client,policy,verifier,datetime.now(timezone.utc)))
            choices=[(row,info) for row,info in rows if row["name"]=="docker-ce-rootless-extras"
                     and 0<info["size"]<=64*1024*1024]
            assert choices,"No suitable Docker RPM found"
            row,info=choices[-1]
            status,_=verify_artifact(client,policy,verifier,row,info,"rpm")
            assert status=="VERIFIED"
            print(f"LIVE_EXTERNAL_RPM_OK package={row['name']} version={row['version']} "
                  f"bytes={info['size']} pinned_key={DOCKER_RPM_PIN} "
                  f"signed_index={info['metadata_signed']}",flush=True)

def pacman_smoke():
    # Fingerprint from https://archlinux.org/people/developers/#eworm
    # Deliberately approve one packager for this smoke test, not all Arch keys.
    pin="02FD1C7A934E614545849F19A6234074498E9CEE"
    base="https://geo.mirror.pkgbuild.com/core/os/x86_64/"
    with tempfile.TemporaryDirectory() as temp, PublicClient(60,5) as client:
        key=Path(temp)/"arch-packager.asc"
        key.write_bytes(client.get("https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x"+pin,max_bytes=2*1024*1024).content)
        policy=dict(base_url=base,repository_id="core")
        with KeyVerifier(key,[pin]) as verifier:
            row,info=next((r,i) for r,i in pacman_index(client,policy,verifier,datetime.now(timezone.utc))
                          if r["name"]=="archlinux-keyring")
            status,pins=verify_artifact(client,policy,verifier,row,info,"pacman")
            assert status=="VERIFIED" and pin in pins
            print(f"LIVE_ARCH_OK package={row['name']} version={row['version']} bytes={info['size']} signer={pin}",flush=True)

if __name__=="__main__":
    main()
    rpm_smoke()
    pacman_smoke()
