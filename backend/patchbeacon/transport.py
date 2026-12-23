"""Bounded HTTPS transport with public-IP pinning."""
import ipaddress
import socket
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit
import httpx
from .discovery import https_url

def public_addresses(hostname):
    addresses = list(dict.fromkeys(a[4][0] for a in
        socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)))
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, "ipv4_mapped", None):
            raise ValueError("Non-public destination rejected")
    if not addresses:
        raise ValueError("No public destination found")
    return addresses

class RateLimited(RuntimeError):
    """The provider requested a pause; resume on a later synchronization."""

class PublicClient:
    def __init__(self, timeout: float = 60, requests_per_second: float = 5):
        self.interval = 1.0 / requests_per_second
        self.last_request = {}
        self.cooldown = {}
        # Do not reuse a TLS connection for different names sharing an IP address.
        self.client = httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                                   limits=httpx.Limits(max_keepalive_connections=0),
                                   headers={"User-Agent": "PatchBeacon/0.1.0", "Accept-Encoding": "identity"})

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.client.close()

    def pace(self, host):
        now = time.monotonic()
        if self.cooldown.get(host, 0) > now:
            raise RateLimited("Provider is temporarily rate limited")
        delay = self.interval - (now - self.last_request.get(host, -self.interval))
        if delay > 0:
            time.sleep(delay)
        self.last_request[host] = time.monotonic()

    def defer(self, host, value):
        try:
            delay = float(value)
        except (TypeError, ValueError):
            try:
                delay = (parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds()
            except (TypeError, ValueError, OverflowError):
                delay = 60
        self.cooldown[host] = time.monotonic() + min(86400, max(60, delay))
        raise RateLimited("Provider returned HTTP 429")

    def get(self, url: str, *, headers=None, max_bytes=128 * 1024 * 1024):
        for _ in range(6):
            parsed = urlsplit(https_url(url))
            if parsed.port not in (None, 443) or any(c.isspace() or ord(c) < 32 for c in url):
                raise ValueError("Invalid public HTTPS URL")
            target = httpx.URL(url)
            hostname = target.raw_host.decode("ascii")
            request_headers = httpx.Headers(headers)
            request_headers["Host"] = target.netloc.decode("ascii")
            redirect = None
            last_error = None
            for address in public_addresses(hostname):
                try:
                    self.pace(hostname)
                    self.client.cookies.clear()
                    pinned = target.copy_with(host=address)
                    with self.client.stream("GET", pinned, headers=request_headers,
                                            extensions={"sni_hostname": hostname}) as response:
                        if response.status_code in (301, 302, 303, 307, 308):
                            redirect = urljoin(url, response.headers["location"])
                            break
                        if response.status_code == 429:
                            self.defer(hostname, response.headers.get("retry-after"))
                        if response.status_code != 304:
                            response.raise_for_status()
                        body = bytearray()
                        for chunk in response.iter_bytes():
                            body.extend(chunk)
                            if len(body) > max_bytes:
                                raise ValueError("Response exceeds configured safety limit")
                        clean_headers = httpx.Headers(response.headers)
                        for key in ("content-encoding", "content-length", "transfer-encoding"):
                            clean_headers.pop(key, None)
                        return httpx.Response(response.status_code, headers=clean_headers,
                                              content=bytes(body), request=httpx.Request("GET", url))
                except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                    last_error = exc
            if redirect is None:
                raise last_error or ValueError("Unable to connect")
            url = redirect
        raise ValueError("Too many redirects")
