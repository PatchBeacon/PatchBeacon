"""Native loopback HTTP smoke test; disposable CI database only."""
import os
import secrets
import socket
import subprocess
import sys
import time
import httpx
from patchbeacon.api_auth import create_user
from patchbeacon.database import make_engine

def main():
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    url=os.environ["PATCHBEACON_TEST_DATABASE_URL"]
    assert os.environ["PATCHBEACON_DATABASE_URL"]==url
    engine=make_engine(url)
    password=secrets.token_urlsafe(32)
    try:
        create_user(engine,"native-api-admin",password,"admin",bootstrap=True)
        create_user(engine,"native-api-viewer",password,"viewer")
    finally:
        engine.dispose()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    with subprocess.Popen([sys.executable,"-m","uvicorn","patchbeacon.api:create_app","--factory",
            "--host","127.0.0.1","--port",str(port),"--no-proxy-headers","--no-access-log"]) as proc:
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}/api/v1",timeout=10,trust_env=False) as client:
                for _ in range(50):
                    try:
                        if client.get("/health").status_code==200:
                            break
                    except httpx.ConnectError:
                        pass
                    if proc.poll() is not None:
                        raise RuntimeError("API process exited")
                    time.sleep(.2)
                else:
                    raise RuntimeError("API startup timeout")
                assert client.get("/hosts").status_code==401
                def login(user):
                    r=client.post("/auth/login",json={"username":user,"password":password})
                    r.raise_for_status()
                    return {"Authorization":"Bearer "+r.json()["access_token"]}
                admin=login("native-api-admin")
                viewer=login("native-api-viewer")
                r=client.get("/hosts",headers=viewer)
                r.raise_for_status()
                hosts=r.json()
                host=next(h for h in hosts if h["host_key"]=="native-ci-host")
                assert host["last_assessment_id"]
                assert client.get("/assessments/"+str(host["last_assessment_id"]),headers=viewer).status_code==200
                assert client.post("/hosts/native-ci-host/scan",headers=viewer).status_code==403
                assert client.get("/users",headers=viewer).status_code==403
                assert client.get("/users",headers=admin).status_code==200
                assert client.get("/overview",headers=admin).status_code==200
                assert client.post("/auth/logout",headers=viewer).status_code==200
                assert client.get("/hosts",headers=viewer).status_code==401
                print("NATIVE_API_HTTP_OK roles=admin,viewer host=native-ci-host",flush=True)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

if __name__=="__main__":
    main()
