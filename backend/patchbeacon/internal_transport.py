"""Internal repository transport, never used for discovered public URLs."""
import ipaddress
import re
import socket
import ssl
import stat
from pathlib import Path
from urllib.parse import urlsplit, unquote
import httpx
from .transport import PublicClient

PRIVATE = tuple(ipaddress.ip_network(n) for n in
                ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","fc00::/7"))

def private_networks(values):
    if not isinstance(values,list) or not values:
        raise ValueError("Explicit private repository CIDRs required")
    nets = tuple(ipaddress.ip_network(v,strict=True) for v in values)
    if any(not any(n.version==p.version and n.subnet_of(p) for p in PRIVATE) for n in nets):
        raise ValueError("Only RFC1918 and ULA networks are allowed")
    return nets

def scoped_url(url):
    p=urlsplit(url)
    decoded=unquote(p.path)
    if (p.scheme!="https" or not p.hostname or p.username is not None or p.password is not None
            or p.query or p.fragment or any(c.isspace() or ord(c)<32 for c in url+decoded)
            or "\\" in decoded or "%" in decoded or re.search(r"%2f|%5c",p.path,re.I)
            or any(part in (".","..") for part in decoded.split("/"))):
        raise ValueError("Invalid internal HTTPS URL")
    return (p.hostname.lower(),p.port or 443),decoded or "/"

def secret(path):
    p=Path(path)
    if not p.is_absolute() or p.is_symlink() or not p.is_file():
        raise ValueError("Absolute local credential file required")
    st=p.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o027 or st.st_size>16384:
        raise ValueError("Credential file permissions or size invalid")
    value=p.read_text(encoding="utf-8").rstrip("\r\n")
    if not value or any(ord(c)<32 or ord(c)==127 for c in value):
        raise ValueError("Invalid credential")
    return value

def local_file(value, *, private=False):
    p=Path(value)
    if not p.is_absolute() or not p.is_file():
        raise ValueError("Absolute local certificate file required")
    if private and (p.is_symlink() or p.stat().st_mode & 0o027):
        raise ValueError("Client private key permissions invalid")
    return str(p)

class InternalClient(PublicClient):
    """Fixed origin/path, pinned private IPs, verified TLS, no redirects."""
    def __init__(self,policy,timeout=60,rate=5):
        self.origin,self.root=scoped_url(policy["base_url"])
        self.root=self.root.rstrip("/")+"/"
        self.networks=private_networks(policy.get("allowed_cidrs"))
        context=ssl.create_default_context(cafile=local_file(policy["ca_file"]) if policy.get("ca_file") else None)
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        if bool(policy.get("client_cert"))!=bool(policy.get("client_key")):
            raise ValueError("Both mTLS certificate and key required")
        if policy.get("client_cert"):
            context.load_cert_chain(local_file(policy["client_cert"]),local_file(policy["client_key"],private=True))
        mode=policy.get("auth","none")
        auth=None
        headers={"User-Agent":"PatchBeacon/0.1.0","Accept-Encoding":"identity"}
        if mode=="basic":
            username=policy["username"]
            if not isinstance(username,str) or not username or ":" in username or any(ord(c)<32 or ord(c)==127 for c in username):
                raise ValueError("Invalid Basic Auth username")
            auth=httpx.BasicAuth(username,secret(policy["password_file"]))
        elif mode=="bearer":
            headers["Authorization"]="Bearer "+secret(policy["token_file"])
        elif mode!="none":
            raise ValueError("Unsupported repository authentication")
        self.interval=1.0/rate
        self.last_request={}
        self.cooldown={}
        self.client=httpx.Client(timeout=timeout,verify=context,auth=auth,headers=headers,
            follow_redirects=False,trust_env=False,limits=httpx.Limits(max_keepalive_connections=0))

    def addresses(self,hostname,port):
        values=list(dict.fromkeys(a[4][0] for a in socket.getaddrinfo(hostname,port,type=socket.SOCK_STREAM)))
        if not values:
            raise ValueError("No internal addresses")
        for value in values:
            ip=ipaddress.ip_address(value)
            if (ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_unspecified
                    or getattr(ip,"ipv4_mapped",None) or not any(ip in n for n in self.networks)):
                raise ValueError("Internal DNS destination outside approved networks")
        return values

    def get(self,url,*,headers=None,max_bytes=128*1024*1024):
        origin,path=scoped_url(url)
        if origin!=self.origin or not path.startswith(self.root):
            raise ValueError("Request outside approved repository root")
        if headers:
            raise ValueError("Caller-supplied headers not supported")
        target=httpx.URL(url)
        host=target.raw_host.decode("ascii")
        last=None
        for address in self.addresses(host,origin[1]):
            try:
                self.pace(host)
                self.client.cookies.clear()
                with self.client.stream("GET",target.copy_with(host=address),
                        headers={"Host":target.netloc.decode("ascii")},
                        extensions={"sni_hostname":host}) as response:
                    if 300<=response.status_code<400:
                        raise ValueError("Internal repository redirects are forbidden")
                    if response.status_code==429:
                        self.defer(host,response.headers.get("retry-after"))
                    response.raise_for_status()
                    body=bytearray()
                    for chunk in response.iter_bytes():
                        body.extend(chunk)
                        if len(body)>max_bytes:
                            raise ValueError("Internal response too large")
                    return httpx.Response(response.status_code,content=bytes(body),
                                          request=httpx.Request("GET",url))
            except (httpx.ConnectError,httpx.ConnectTimeout) as exc:
                last=exc
        raise last or ValueError("Internal repository unavailable")
