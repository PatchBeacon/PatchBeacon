"""Isolate optional live-repository verification from managed assessment."""
import ctypes
from dataclasses import asdict
import json
import os
from pathlib import Path
import signal
import sys
from .linux_inventory import Distribution, Package
from .repository_inventory import RepositoryReport
from .repository_live import collect_live

def main():
    if os.getpgrp()!=os.getpid():
        raise RuntimeError("Live worker requires its own process group")
    def terminate(*_):
        os.killpg(os.getpgrp(),signal.SIGKILL)
    signal.signal(signal.SIGTERM,terminate)
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(1,signal.SIGTERM,0,0,0)!=0:
        raise OSError("Unable to install parent-death protection")
    data=json.load(sys.stdin)
    if os.getppid()!=data["parent_pid"] or not Path(
            f"/proc/{data['parent_pid']}/task/{data['parent_thread']}").exists():
        terminate()
    report=RepositoryReport(**data["report"])
    collect_live(Distribution(**data["distribution"]),[Package(**p) for p in data["packages"]],
        report,Path(data["policy"]) if data["policy"] else None,
        architecture=data["architecture"],host_key=data["host_key"],
        timeout=data["timeout"],rate=data["rate"])
    with Path(sys.argv[1]).open("x",encoding="utf-8") as stream:
        json.dump(asdict(report),stream,ensure_ascii=True)

if __name__=="__main__":
    main()
