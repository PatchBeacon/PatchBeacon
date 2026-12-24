"""Verify a complete live archive without writing to a production database."""
from collections import Counter
from patchbeacon.osv_sources import OSV_SOURCES
from patchbeacon.transport import PublicClient
from patchbeacon.linux_storage import MAX_ARCHIVE_BYTES
from patchbeacon.release_policy import supported_release

url,parser=OSV_SOURCES["osv-ubuntu"]
with PublicClient(120,5) as client:
    response=client.get(url,max_bytes=MAX_ARCHIVE_BYTES)
    print("Compressed archive bytes:",len(response.content),flush=True)
    counts=Counter()
    for entry in parser(response.content):
        r=entry.rule
        if supported_release(r.distribution,r.release,variant=r.variant or ""):
            counts[r.release]+=1
    print("Rules by release:",dict(sorted(counts.items())),flush=True)
    assert counts["26.04"]>0,"Ubuntu 26.04 data missing"
    assert counts["24.04"]>0,"Ubuntu 24.04 data missing"
    print("LIVE_UBUNTU_OSV_OK",flush=True)
