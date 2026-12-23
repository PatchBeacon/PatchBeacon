#!/usr/bin/env bash
# Run only on a disposable authorized GitHub Actions VM with a test database.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test -n "${PATCHBEACON_TEST_DATABASE_URL:-}"
test "$PATCHBEACON_DATABASE_URL" = "$PATCHBEACON_TEST_DATABASE_URL"
if ! test -x /usr/sbin/sshd; then
    sudo apt-get update
    sudo apt-get install -y openssh-server
fi
root=$(mktemp -d)
trap 'sudo pkill -F "$root/sshd.pid" || true; sudo userdel -r pbmanaged 2>/dev/null || true; rm -rf "$root"' EXIT
ssh-keygen -q -t ed25519 -N '' -f "$root/key"
hash=$(openssl passwd -6 "$(openssl rand -hex 32)")
sudo useradd -m -s /bin/sh -p "$hash" pbmanaged
sudo install -d -m 0700 -o pbmanaged /home/pbmanaged/.ssh
sudo install -m 0600 -o pbmanaged "$root/key.pub" /home/pbmanaged/.ssh/authorized_keys
sudo mkdir -p /run/sshd
sudo ssh-keygen -A
printf '[127.0.0.1]:22223 %s\n' "$(sudo cat /etc/ssh/ssh_host_ed25519_key.pub)" > "$root/known_hosts"
sudo /usr/sbin/sshd -p 22223 -o ListenAddress=127.0.0.1 -o PasswordAuthentication=no \
    -o KbdInteractiveAuthentication=no -o PermitEmptyPasswords=no -o UsePAM=no \
    -o PermitRootLogin=no -o AllowUsers=pbmanaged -o "PidFile=$root/sshd.pid"

export PB_TEST_KEY="$root/key" PB_TEST_KNOWN_HOSTS="$root/known_hosts"
python - <<'PY'
import json
import os
import subprocess
import sys
def cli(*args):
    return json.loads(subprocess.check_output([sys.executable,"-m","patchbeacon",*args],text=True))
key="native-ci-host"
assert cli("host-add","--host-key",key,"--host","127.0.0.1","--user","pbmanaged",
           "--port","22223","--identity-file",os.environ["PB_TEST_KEY"],
           "--known-hosts",os.environ["PB_TEST_KNOWN_HOSTS"],"--cache-only","--verify-installed","3")["registered"]
assert cli("host-list")[0]["host_key"]==key
runs=cli("scan-managed")
assert len(runs)==1 and runs[0]["status"] in ("COMPLETED","PARTIAL"),runs
run=runs[0]
stored=cli("assessment-show","--assessment-id",str(run["assessment_id"]))
assert stored["summary"]["distribution"]=="ubuntu",stored["summary"]["distribution"]
assert stored["summary"]["installed_packages"]>0
assert stored["summary"]["repository_observation"]["installed_integrity"]["checked"]==3
history=cli("host-history","--host-key",key)
assert history["scan_runs"][0]["snapshot_id"]==run["snapshot_id"]
assert history["assessments"][0]["id"]==run["assessment_id"]
assert cli("scan-managed")==[]
assert not cli("host-disable","--host-key",key)["enabled"]
assert cli("host-list")[0]["enabled"] is False
print("MANAGED_NATIVE_SSH_OK host="+key+" packages="+str(stored["summary"]["installed_packages"])
      +" scan="+str(run["run_id"])+" assessment="+str(run["assessment_id"])+" status="+run["status"],flush=True)
PY
