"""Discover CSAF providers from configured entry points."""
from urllib.parse import urlsplit
import httpx

def https_url(value: str) -> str:
    parsed = urlsplit(value)
    if (len(value) > 1024 or any(c.isspace() or ord(c) < 32 for c in value)\n            or parsed.scheme != "https" or not parsed.hostname\n            or parsed.username is not None or parsed.password is not None\n            or parsed.fragment or parsed.port not in (None, 443)):
        raise ValueError("Expected an HTTPS URL without credentials or fragment")
    return value

def discover_providers(client: httpx.Client, direct_url: str, aggregator_url: str) -> list[str]:
    """Return unique provider metadata URLs, including mirrored publishers."""
    urls = dict.fromkeys([https_url(direct_url)])
    response = client.get(https_url(aggregator_url))
    response.raise_for_status()
    aggregator = response.json()
    for category in ("csaf_providers", "csaf_publishers"):
        for entry in aggregator.get(category, []):
            url = entry.get("metadata", {}).get("url")
            if url:
                urls[https_url(url)] = None
    return list(urls)

def fetch_provider(client: httpx.Client, metadata_url: str) -> dict:
    response = client.get(https_url(metadata_url))
    response.raise_for_status()
    metadata = response.json()
    if not isinstance(metadata.get("distributions"), list):
        raise ValueError("Missing provider distributions")
    if not metadata.get("publisher", {}).get("name"):
        raise ValueError("Missing publisher name")
    return metadata
