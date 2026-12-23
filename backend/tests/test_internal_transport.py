"""Test real TLS, credentials, DNS pinning and redirect refusal on a private interface."""
import base64
import ipaddress
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
from patchbeacon.internal_transport import InternalClient, private_networks, scoped_url, secret
from patchbeacon.repository_live import load_policy, matches_policy
from patchbeacon.repository_inventory import apt_sources
from patchbeacon.linux_inventory import detect_distribution

class InternalTests(unittest.TestCase):
    def test_network_and_scope(self):
        for cidr in ("0.0.0.0/0","127.0.0.0/8","169.254.0.0/16","8.8.8.8/32","::/0"):
            with self.assertRaises(ValueError):
                private_networks([cidr])
        for url in ("http://repo.local/a","https://user:pass@repo.local/a","https://repo.local/a/%2e%2e/b",
                    "https://repo.local/a/%2fb","https://repo.local/a?token=x"):
            with self.assertRaises(ValueError):
                scoped_url(url)
        self.assertEqual(len(private_networks(["10.2.0.0/16","fd00:1::/64"])),2)

    def test_policy_separation_and_host_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"policy.toml"
            text=("""
distribution = "debian"
release = "12"
repository_id = "custom"
base_url = "https://repo.local/apt"
match_url = "https://repo.local/apt"
suite = "bookworm"
component = "main"
architecture = "amd64"
keyring = "/keys/test.asc"
fingerprints = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
allowed_cidrs = ["10.0.0.0/24"]
host_keys = ["server-01"]
""")
            path.write_text("[[internal_repositories]]\n"+text)
            policies,*_=load_policy(path)
            policy=policies[0]
            self.assertEqual(policy["visibility"],"internal")
            distro=detect_distribution("ID=debian\nVERSION_ID=12")
            repo=dict(next(apt_sources("deb https://repo.local/apt bookworm main")),id="custom")
            self.assertTrue(matches_policy(policy,distro,repo,"server-01"))
            self.assertFalse(matches_policy(policy,distro,repo,"server-02"))
            path.write_text("[[external_repositories]]\n"+text)
            with self.assertRaises(ValueError):
                load_policy(path)

    def test_real_private_tls(self):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            try:
                sock.connect(("192.0.2.1",9))
                address=sock.getsockname()[0]
            except OSError:
                self.skipTest("No private network interface")
        try:
            private_networks([address+"/32"])
        except ValueError:
            self.skipTest("No RFC1918 network interface")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            cert,key=root/"cert.pem",root/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes",
                "-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=repo.test",
                "-addext","subjectAltName=DNS:repo.test"],check=True,capture_output=True,timeout=30)
            password=root/"password"
            password.write_text("test-only-secret\n")
            password.chmod(0o600)
            seen=[]
            class Handler(BaseHTTPRequestHandler):
                def log_message(self,*args):
                    pass
                def do_GET(self):
                    seen.append(self.path)
                    if self.headers.get("Authorization")!="Basic "+base64.b64encode(b"monitor:test-only-secret").decode():
                        self.send_error(401)
                        return
                    if self.path=="/repo/redirect":
                        self.send_response(302)
                        self.send_header("Location","https://outside.test/")
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"authenticated")
            server=ThreadingHTTPServer((address,0),Handler)
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert,key)
            server.socket=context.wrap_socket(server.socket,server_side=True)
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            port=server.server_port
            base=f"https://repo.test:{port}/repo/"
            policy=dict(base_url=base,allowed_cidrs=[address+"/32"],ca_file=str(cert),
                        auth="basic",username="monitor",password_file=str(password))
            original=socket.getaddrinfo
            def resolve(host,*args,**kwargs):
                return original(address if host=="repo.test" else host,*args,**kwargs)
            try:
                with patch("patchbeacon.internal_transport.socket.getaddrinfo",side_effect=resolve):
                    with InternalClient(policy,5,20) as client:
                        self.assertEqual(client.get(base+"index").content,b"authenticated")
                        with self.assertRaises(ValueError):
                            client.get(base+"redirect")
                        with self.assertRaises(ValueError):
                            client.get(f"https://repo.test:{port}/other/file")
                        with self.assertRaises(ValueError):
                            client.get("https://outside.test/repo/index")
                        with patch.object(client,"networks",private_networks(["10.255.255.255/32"])):
                            with self.assertRaises(ValueError):
                                client.get(base+"index")
                    self.assertEqual(seen,["/repo/index","/repo/redirect"])
                password.chmod(0o644)
                with self.assertRaises(ValueError):
                    secret(password)
                print("INTERNAL_TLS_AUTH_OK",flush=True)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
