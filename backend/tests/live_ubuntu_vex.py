"""Validate the real supplemental archive, without production database writes."""
from collections import Counter
from patchbeacon.ubuntu_vex import URL, archive_rules
from patchbeacon.transport import PublicClient
from patchbeacon.linux_storage import MAX_ARCHIVE_BYTES
with PublicClient(120,5) as client:
    response=client.get(URL,max_bytes=MAX_ARCHIVE_BYTES)
    print("VEX compressed bytes:",len(response.content),flush=True)
    counts=Counter()
    examples={}
    for entry in archive_rules(response.content,scopes={("ubuntu","24.04"),("ubuntu","26.04")}):
        r=entry.rule
        counts[(r.release,r.state)]+=1
        if r.release=="26.04" and r.scope_key=="UbuntuVEX|distro=resolute" and (r.cve,r.package) in (("CVE-2026-40668","amd64-microcode"),("CVE-2026-139137","linux")):
            examples.setdefault(r.cve,set()).add(r.state)
            print("Example:",r.cve,r.state,r.observed_affected_version,flush=True)
    print("VEX counts:",dict(counts),flush=True)
    for release in ("24.04","26.04"):
        assert counts[(release,"under_investigation")]>0
        assert counts[(release,"no_fix")]+counts[(release,"deferred")]>0
    # Publisher assessments can change, so require coverage but do not pin
    # the live mutable workflow state indefinitely. Fixtures pin both states.
    print("Live example states:",examples,flush=True)
    print("LIVE_UBUNTU_VEX_OK",flush=True)
