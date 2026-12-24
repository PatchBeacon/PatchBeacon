"""Password SSH with encrypted credentials and explicit host-key pinning."""
import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shlex
import socket
import stat
import time
from cryptography.fernet import Fernet, InvalidToken
import paramiko

KEY_PATH=Path("/etc/patchbeacon/secrets/ssh-password.key")
MAX_OUTPUT=64*1024*1024

class SSHHostKeyMismatch(ValueError):
    pass

class SSHPasswordAuthError(ValueError):
    pass

def validate_fingerprint(value):
    if not isinstance(value,str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",value):
        raise ValueError("Verified SHA256 host fingerprint required")
    if len(base64.b64decode(value[7:]+"=",validate=True))!=32:
        raise ValueError("Invalid host fingerprint")
    return value

def fingerprint(key):
    return "SHA256:"+base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode("ascii").rstrip("=")

def cipher():
    try:
        fd=os.open(KEY_PATH,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            s=os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid not in (0,os.geteuid()) or s.st_mode & 0o027:
                raise ValueError("Unsafe credential key")
            return Fernet(f.read(128).strip())
    except (OSError,ValueError):
        raise ValueError("SSH credential encryption key unavailable or invalid") from None

def context(host_key,hostname,username,port,host_fingerprint):
    return [host_key,hostname,username,port,host_fingerprint]

def seal(password,scope):
    if not isinstance(password,str) or not 1<=len(password)<=1024 or "\x00" in password:
        raise ValueError("Invalid SSH password")
    return cipher().encrypt(json.dumps([scope,password],ensure_ascii=True).encode()).decode("ascii")

def unseal(token,scope):
    try:
        stored,password=json.loads(cipher().decrypt(token.encode("ascii")))
        if stored!=scope or not isinstance(password,str):
            raise ValueError("Credential scope mismatch")
        return password
    except (InvalidToken,ValueError,TypeError,AttributeError):
        raise ValueError("SSH credential cannot be decrypted for this host") from None

@contextmanager
def connection(hostname,port):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}",hostname) or type(port) is not int or not 1<=port<=65535:
        raise ValueError("Invalid SSH endpoint")
    with socket.create_connection((hostname,port),timeout=10) as sock:
        with paramiko.Transport(sock,disabled_algorithms={
            "keys":["ssh-rsa","ssh-dss"],
            "kex":["diffie-hellman-group1-sha1","diffie-hellman-group14-sha1","diffie-hellman-group-exchange-sha1"],
        }) as transport:
            options=transport.get_security_options()
            if "ssh-ed25519" in options.key_types:
                options.key_types=("ssh-ed25519",)+tuple(x for x in options.key_types if x!="ssh-ed25519")
            transport.banner_timeout=10
            transport.auth_timeout=15
            transport.start_client(timeout=12)
            yield transport

def discover(hostname,port):
    """Unauthenticated observation, not a trust decision."""
    with connection(hostname,port) as transport:
        key=transport.get_remote_server_key()
        return {"fingerprint":fingerprint(key),"algorithm":key.get_name()}

def run_password(target,command):
    expected=validate_fingerprint(target.host_fingerprint)
    with connection(target.hostname,target.port) as transport:
        if not hmac.compare_digest(fingerprint(transport.get_remote_server_key()),expected):
            raise SSHHostKeyMismatch("SSH host fingerprint mismatch")
        # Never send the password until the negotiated host key is verified.
        try:
            transport.auth_password(target.username,target.password,fallback=False)
        except paramiko.AuthenticationException:
            raise SSHPasswordAuthError("SSH password authentication failed") from None
        if not transport.is_authenticated():
            raise SSHPasswordAuthError("SSH password authentication incomplete")
        with transport.open_session(timeout=15) as channel:
            channel.settimeout(15)
            channel.exec_command("LC_ALL=C "+shlex.join(command))
            channel.shutdown_write()
            deadline=time.monotonic()+120
            output=bytearray()
            stderr_size=0
            while True:
                if time.monotonic()>=deadline:
                    raise TimeoutError("SSH command timed out")
                if channel.recv_ready():
                    output.extend(channel.recv(65536))
                if channel.recv_stderr_ready():
                    stderr_size+=len(channel.recv_stderr(65536))
                if len(output)+stderr_size>MAX_OUTPUT:
                    raise ValueError("SSH inventory exceeded maximum output")
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    if channel.recv_exit_status()!=0:
                        raise ValueError("SSH inventory command failed")
                    return output.decode("utf-8",errors="strict")
                time.sleep(.005)
