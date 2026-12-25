"""Validate the real supplemental archive, without production database writes."""
from collections import Counter
from patchbeacon.ubuntu_vex import URL, archive_rules
from patchbeacon.transport import PublicClient
from patchbeacon.linux_storage import MAX_ARCHIVE_BYTES
with PublicClient(120,5) as client:
    response=client.get(URL,max_bytes=MAX_ARCHIVE_BYTES)
    print("VEX compressed bytes:",len(response.content),flush=True)
    counts=Counter()
    for entry in archive_rules(response.content,scopes={("ubuntu","24.04"),("ubuntu","26.04")}):
        r=entry.rule
        counts[(r.release,r.state)]+=1
        if r.cve=="CVE-2025-29940" and r.package=="amd64-microcode" and r.release=="26.04":
            print("Example:",r.state,r.observed_affected_version,flush=True)
    print("VEX counts:",dict(counts),flush=True)
    for release in ("24.04","26.04"):
        assert counts[(release,"under_investigation")]>0
        assert counts[(release,"no_fix")]+counts[(release,"deferred")]>0
    print("LIVE_UBUNTU_VEX_OK",flush=True)
