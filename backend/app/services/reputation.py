"""Local exact-URL matching. Downloads use one fixed feed, never submitted URLs."""

import hashlib
import json
import logging
import os
import time
from functools import lru_cache
from urllib.parse import urlunsplit

import httpx

from app.core.config import settings
from app.ml.features import parse_url

SOURCE = "https://phish.co.za/latest/phishing-links-ACTIVE.txt"
MAX_AGE = 48 * 3600
MAX_BYTES = 64 * 1024 * 1024


def fingerprint(value: str) -> str:
    parsed, host = parse_url(value)
    if ":" in host:
        host = "[" + host + "]"
    if parsed.port and (parsed.scheme, parsed.port) not in {("https", 443), ("http", 80)}:
        host += ":" + str(parsed.port)
    # Preserve userinfo, path, query and fragments to avoid broadening feed matches.
    if "@" in parsed.netloc:
        host = parsed.netloc.rsplit("@", 1)[0] + "@" + host
    canonical = urlunsplit((parsed.scheme, host, parsed.path or "/", parsed.query, parsed.fragment))
    return hashlib.sha256(canonical.encode()).hexdigest()


@lru_cache(maxsize=2)
def read_snapshot(path: str, modified: int):
    with open(path, encoding="utf-8") as stream:
        data = json.load(stream)
    return float(data["downloaded_at"]), frozenset(data["hashes"])


def lookup(value: str | None = None) -> dict:
    path = settings().reputation_path
    try:
        downloaded, hashes = read_snapshot(str(path), path.stat().st_mtime_ns)
        fresh = 0 <= time.time() - downloaded <= MAX_AGE
        return {
            "source": "Phishing.Database",
            "status": "current" if fresh else "stale",
            "entries": len(hashes),
            "downloaded_at": downloaded,
            "matched": bool(fresh and value and fingerprint(value) in hashes),
        }
    except (OSError, ValueError, KeyError, TypeError):
        return {
            "source": "Phishing.Database",
            "status": "unavailable",
            "matched": False,
            "entries": 0,
        }


def refresh() -> int:
    hashes = set()
    size = 0
    buffer = b""
    with httpx.stream("GET", SOURCE, timeout=60, follow_redirects=False) as response:
        response.raise_for_status()
        for chunk in response.iter_bytes():
            size += len(chunk)
            if size > MAX_BYTES:
                raise ValueError("Feed size exceeds limit")
            buffer += chunk
            lines = buffer.split(b"\n")
            buffer = lines.pop()
            for line in lines:
                try:
                    hashes.add(fingerprint(line.decode("utf-8").strip()))
                except (ValueError, UnicodeError):
                    continue
        if buffer.strip():
            hashes.add(fingerprint(buffer.decode("utf-8").strip()))
    if not hashes:
        raise ValueError("Empty feed")
    path = settings().reputation_path
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"downloaded_at": time.time(), "hashes": sorted(hashes)}))
    os.replace(temporary, path)
    return len(hashes)


if __name__ == "__main__":
    while True:
        try:
            print(f"Updated local reputation entries: {refresh()}", flush=True)
            time.sleep(12 * 3600)
        except Exception:
            logging.warning("reputation_refresh_failed")
            time.sleep(300)
