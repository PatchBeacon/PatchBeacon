"""Bounded HTTPS transport for untrusted CSAF endpoints."""
import ipaddress
import socket
from urllib.parse import urljoin, urlsplit
import httpx
from .discovery import https_url

class PublicClient:
    def __init__(self, timeout: float = 60):
        self.client = httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                                   headers={"User-Agent": "PatchBeacon/0.1.0", "Accept-Encoding": "identity"})

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.client.close()

    def get(self, url: str, *, headers=None, max_bytes=128 * 1024 * 1024):
        for _ in range(6):
            parsed = urlsplit(https_url(url))
            if parsed.port not in (None, 443):
                raise ValueError("Only HTTPS port 443 is permitted")
            addresses = socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)
            if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
                raise ValueError("Non-public destination rejected")
            # DNS is resolved again by HTTPX; deployment must enforce egress ACLs.
            with self.client.stream("GET", url, headers=headers) as response:
                if response.status_code in (301, 302, 303, 307, 308):
                    url = urljoin(url, response.headers["location"])
                    continue
                if response.status_code == 304:
                    return httpx.Response(304, headers=response.headers, request=response.request)
                response.raise_for_status()
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > max_bytes:
                        raise ValueError("Response exceeds configured safety limit")
                return httpx.Response(response.status_code, headers=response.headers,
                                      content=bytes(body), request=response.request)
        raise ValueError("Too many redirects")
