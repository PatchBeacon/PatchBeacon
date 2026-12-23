"""Run the production collector over SSH; no mocked command output."""
import argparse
from pathlib import Path
from patchbeacon.ssh_inventory import SSHTarget, collect, run

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--host",default="127.0.0.1")
    parser.add_argument("--port",type=int,required=True)
    parser.add_argument("--user",default="pbscan")
    parser.add_argument("--key",type=Path,required=True)
    parser.add_argument("--known-hosts",type=Path,required=True)
    parser.add_argument("--distribution",required=True)
    args=parser.parse_args()
    target=SSHTarget(args.host,args.user,args.known_hosts.resolve(),args.key.resolve(),args.port)
    assert run(target,("id","-u")).strip()!="0", "Scanner must not be root"
    before=run(target,("cat","/etc/os-release"))
    inventory=collect(target)
    assert inventory.distro.id==args.distribution,(inventory.distro.id,args.distribution)
    assert inventory.packages, "No installed packages"
    assert inventory.repository_report.repositories, "No repository observations"
    assert run(target,("cat","/etc/os-release"))==before
    report=inventory.repository_report
    print(f"SSH_OK distro={inventory.distro.id} release={inventory.distro.release} "
          f"packages={len(inventory.packages)} repositories={len(report.repositories)} "
          f"candidates={len(report.candidates)} issues={','.join(report.issues) or 'none'}",flush=True)
    # Repository configuration success is not a full cache coverage assertion.
    if report.issues:
        print("PARTIAL_CACHE_OBSERVATION",flush=True)

if __name__=="__main__":
    main()
