"""Run the production collector over SSH; no mocked command output."""
import argparse
import tempfile
from patchbeacon.repository_live import collect_live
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
    parser.add_argument("--verify-docker",action="store_true")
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
    if args.verify_docker:
        installed=next(p for p in inventory.packages if p.name=="docker-compose-plugin")
        with tempfile.TemporaryDirectory() as temp:
            policy=Path(temp)/"trust.toml"
            policy.write_text("builtin_distribution = false\nbuiltin_docker = true\nmax_artifacts = 20\n")
            collect_live(inventory.distro,inventory.packages,report,policy,architecture=inventory.architecture)
        verified=[c for c in report.candidates if c["name"]==installed.name and c.get("artifact_status")=="VERIFIED"]
        assert verified, (report.issues,"No verified external package update")
        print(f"LIVE_SSH_EXTERNAL_OK installed={installed.version} available={verified[0]['version']} "
              f"trust={verified[0]['trust_source']}",flush=True)

if __name__=="__main__":
    main()
