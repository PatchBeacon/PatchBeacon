"""No fixtures: retrieve Docker's public Debian repository and an actual package."""
from datetime import datetime, timezone
from pathlib import Path
import tempfile
from patchbeacon.repository_live import apt_index, verify_artifact
from patchbeacon.repository_trust import KeyVerifier
from patchbeacon.transport import PublicClient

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
if __name__=="__main__":
    main()
