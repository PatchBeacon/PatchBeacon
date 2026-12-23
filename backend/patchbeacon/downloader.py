"""Enumerate public CSAF documents from standard distributions."""
import csv
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit
from .discovery import https_url

@dataclass(frozen=True)
class DocumentRef:
    url: str
    updated: str | None = None
    hash_url: str | None = None
    signature_url: str | None = None

def directory_documents(client, base: str):
    base = https_url(base).rstrip("/") + "/"
    index = client.get(urljoin(base, "index.txt")).text
    changes = {}
    try:
        for row in csv.reader(client.get(urljoin(base, "changes.csv")).text.splitlines(),
                              skipinitialspace=True):
            if len(row) == 2:
                changes[row[0].strip()] = row[1].strip()
    except Exception as exc:
        # Without a change index, use HTTP conditional requests instead.
        import logging
        logging.getLogger(__name__).warning("Change index unavailable: %s (%s)", base, type(exc).__name__)
    for line in index.splitlines():
        path = line.strip()
        if not path or not path.endswith(".json"):
            continue
        if any(part in ("", ".", "..") for part in path.split("/")) or any(c in path for c in ":?#%\\"):
            raise ValueError("Unsafe path in CSAF index")
        url = urljoin(base, path)
        yield DocumentRef(url, changes.get(path), url + ".sha256", url + ".asc")

def rolie_documents(client, first_url: str):
    pending = [https_url(first_url)]
    seen = set()
    while pending:
        url = pending.pop()
        if url in seen:
            continue
        if len(seen) >= 10000:
            raise ValueError("ROLIE pagination limit exceeded")
        seen.add(url)
        response = client.get(url)
        base = str(response.url)
        feed = response.json()["feed"]
        for entry in feed.get("entry", []):
            src = https_url(urljoin(base, entry["content"]["src"]))
            links = entry.get("link", [])
            hashes = [https_url(urljoin(base, link["href"])) for link in links
                      if link.get("rel") == "hash" and urlsplit(link["href"]).path.endswith((".sha256", ".sha512", ".sha384", ".sha3-256", ".sha3-512"))]
            signatures = [https_url(urljoin(base, link["href"])) for link in links
                          if link.get("rel") == "signature"]
            yield DocumentRef(src, entry.get("updated"), hashes[0] if hashes else src + ".sha256",
                              signatures[0] if signatures else src + ".asc")
        for link in feed.get("link", []):
            if link.get("rel") in ("next", "prev-archive", "next-archive"):
                pending.append(https_url(urljoin(base, link["href"])))

def distributions(metadata: dict):
    """Return public or unlabelled distributions; document TLP is checked separately."""
    for distribution in metadata["distributions"]:
        directory = distribution.get("directory", {})
        base = distribution.get("directory_url") or directory.get("url")
        if base and str(directory.get("tlp_label", "CLEAR")).upper() in ("WHITE", "CLEAR"):
            yield "directory", https_url(base)
        for feed in distribution.get("rolie", {}).get("feeds", []):
            if str(feed.get("tlp_label", "")).upper() in ("WHITE", "CLEAR"):
                yield "rolie", https_url(feed["url"])
