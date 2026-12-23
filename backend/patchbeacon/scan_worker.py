"""Internal worker entry point; never exposed as an HTTP operation."""
import ctypes
import json
import os
from pathlib import Path
import signal
import sys
from .config import Settings
from .database import make_engine
from .managed_hosts import HostConfig, execute_claimed

def main():
    if os.getpgrp()!=os.getpid():
        raise RuntimeError("Worker requires its own process group")
    def terminate(*_):
        os.killpg(os.getpgrp(),signal.SIGKILL)
    signal.signal(signal.SIGTERM,terminate)
    # Linux parent-death signal follows the spawning thread. Handle the race
    # where that thread exits before prctl has been installed.
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(1,signal.SIGTERM,0,0,0)!=0:
        raise OSError("Unable to install parent-death protection")
    data=json.load(sys.stdin)
    if os.getppid()!=data["parent_pid"] or not Path(
            f"/proc/{data['parent_pid']}/task/{data['parent_thread']}").exists():
        terminate()
    settings=Settings(**data["settings"])
    host=HostConfig(**data["host"])
    timeout=host.scan_timeout_seconds or settings.scan_timeout_seconds
    engine=make_engine(settings.database_url,connect_args={
        "application_name":f"patchbeacon-scan-{data['run_id']}",
        "connect_timeout":min(timeout,10),
        "options":f"-c statement_timeout={timeout*1000} -c lock_timeout=5000"})
    try:
        with engine.connect() as conn:
            execute_claimed(engine,conn,data["run_id"],host,settings)
    finally:
        engine.dispose()

if __name__=="__main__":
    main()
