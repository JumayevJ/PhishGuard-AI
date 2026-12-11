import json
import time
from contextlib import contextmanager

import pytest

from app.core.config import settings
from app.services import reputation
from app.services.scanner import scan_email, scan_url


def test_exact_feed_match_expiry_and_missing_snapshot(tmp_path, monkeypatch):
    path = tmp_path / "feed.json"
    monkeypatch.setattr(settings(), "reputation_path", path)
    assert reputation.lookup()["status"] == "unavailable"
    value = "https://example.com/specific?x=1"
    data = {"downloaded_at": time.time(), "hashes": [reputation.fingerprint(value)]}
    path.write_text(json.dumps(data))
    assert scan_url(value)["classification"] == "LIKELY PHISHING"
    assert scan_email("", "", value)["classification"] == "LIKELY PHISHING"
    for other in ["https://example.com/", value + "2", value.replace("specific", "Specific")]:
        assert scan_url(other)["classification"] == "INCONCLUSIVE"
    data["downloaded_at"] = time.time() - reputation.MAX_AGE - 1
    path.write_text(json.dumps(data))
    reputation.read_snapshot.cache_clear()
    assert reputation.lookup(value)["status"] == "stale"
    assert not reputation.lookup(value)["matched"]
    path.write_text("invalid")
    reputation.read_snapshot.cache_clear()
    assert reputation.lookup()["status"] == "unavailable"


def test_normalization_preserves_exact_destination():
    assert reputation.fingerprint("HTTPS://Example.COM:443") == reputation.fingerprint(
        "https://example.com/"
    )
    assert reputation.fingerprint("https://a@example.com/") != reputation.fingerprint(
        "https://example.com/"
    )
    assert reputation.fingerprint("https://example.com:444/") != reputation.fingerprint(
        "https://example.com/"
    )


def test_refresh_is_bounded_and_preserves_last_snapshot(tmp_path, monkeypatch):
    path = tmp_path / "feed.json"
    monkeypatch.setattr(settings(), "reputation_path", path)
    chunks = [b"invalid\nhttps://example.com/a\n", b"https://example.com/b"]

    class Response:
        def raise_for_status(self):
            pass

        def iter_bytes(self):
            return iter(chunks)

    @contextmanager
    def stream(method, url, **kwargs):
        assert url == reputation.SOURCE
        assert kwargs["follow_redirects"] is False
        yield Response()

    monkeypatch.setattr(reputation.httpx, "stream", stream)
    assert reputation.refresh() == 2
    original = path.read_bytes()
    chunks[:] = [b"invalid\n"]
    with pytest.raises(ValueError, match="Empty"):
        reputation.refresh()
    assert path.read_bytes() == original
    monkeypatch.setattr(reputation, "MAX_BYTES", 2)
    with pytest.raises(ValueError, match="size"):
        reputation.refresh()
    assert path.read_bytes() == original
