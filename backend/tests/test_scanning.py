import json
import socket
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select

from app.ml.features import domain_group, parse_url, url_features
from app.ml.inference import load_model, predict
from app.models.entities import Scan
from app.services.scanner import scan_email, scan_eml, scan_url


@pytest.mark.parametrize(
    "value",
    [
        "",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://",
        "https://example.com:bad",
        "https://ex ample.com",
        "https://example.com\\@evil.com",
        "https://example.com\n",
        "http://[bad]",
    ],
)
def test_malformed_urls(value):
    with pytest.raises(ValueError):
        parse_url(value)


def test_no_network_and_explainable_score(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Scanner attempted an outbound connection")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    report = scan_url("http://paypal.com.login-verify.example:8080/account?password=secret")
    assert report["risk_score"] >= 60
    assert report["risk_score"] == min(100, sum(x["weight"] for x in report["indicators"]))
    assert "secret" not in json.dumps(report)
    assert report["prediction_probability"] is None
    assert report["analysis_mode"] == "heuristic-only"


def test_low_score_is_not_a_guarantee():
    report = scan_url("https://example.com")
    assert report["classification"] == "INCONCLUSIVE"
    assert any("does not guarantee" in x for x in report["limitations"])


@pytest.mark.parametrize("host", ["2no.co", "new.2no.co", "iplogger.org", "iplogger.com", "yip.su"])
def test_tracking_services_warn_without_opening_links(monkeypatch, host):
    def forbidden(*args, **kwargs):
        raise AssertionError("Attempted to open a tracking URL")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    report = scan_url(f"https://{host}/test-link")
    assert report["classification"] == "HIGH RISK"
    assert any(item["type"] == "ip_tracking_service" for item in report["indicators"])
    for unrelated in [
        "https://not2no.co/test",
        "https://example.com/2no.co",
        "https://2no.co.example.com/",
    ]:
        assert not any(
            item["type"] == "ip_tracking_service" for item in scan_url(unrelated)["indicators"]
        )


def test_experimental_model_alone_does_not_confirm_phishing(monkeypatch):
    def prediction(kind, value, **kwargs):
        return {
            "probability": 0.99 if kind == "url" else None,
            "version": "fixture",
            "limitation": "Test",
        }

    monkeypatch.setattr("app.services.scanner.predict", prediction)
    report = scan_url("https://example.com")
    assert report["risk_score"] == 0
    assert report["classification"] == "INCONCLUSIVE"


def test_domain_group_and_stable_features():
    assert domain_group("https://a.example.co.uk/login") == domain_group("https://b.example.co.uk")
    assert url_features("https://example.com") == url_features("https://example.com")
    assert url_features("http://127.0.0.1:8000")["ip_host"] == 1


def test_email_html_is_inert_and_metadata_only():
    content = '<script>alert("secret")</script>Urgent: enter your password <a href="http://evil.example">https://good.example</a>'
    report = scan_email("PayPal <x@evil.example>", "Final warning", content, "x@other.example")
    kinds = {i["type"] for i in report["indicators"]}
    assert {
        "link_mismatch",
        "credential_request",
        "urgency",
        "reply_to_mismatch",
        "sender_brand",
    } <= kinds
    assert content not in json.dumps(report)
    assert "<script>" not in json.dumps(report)


def test_eml_and_attachment_never_executed():
    raw = b'From: sender@example.com\r\nSubject: urgent\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\nContent-Type: text/plain; charset=unknown-charset\r\n\r\nenter your password\r\n--b\r\nContent-Disposition: attachment; filename="private.exe"\r\nContent-Type: application/octet-stream\r\n\r\nMZnotexecuted\r\n--b--'
    report = scan_eml(raw)
    assert report["attachments"][0]["extension"] == ".exe"
    assert "private.exe" not in json.dumps(report)
    assert "MZnotexecuted" not in json.dumps(report)
    with pytest.raises(ValueError):
        scan_eml(b"not an email")


def test_scan_history_ownership_exports_and_deletion(client, account):
    response = client.post(
        "/api/v1/scan/url",
        headers=account["headers"],
        json={"url": "https://example.com/private?token=secret"},
    )
    assert response.status_code == 201, response.text
    scan = response.json()
    stored = client.get(f"/api/v1/scans/{scan['id']}", headers=account["headers"]).json()
    assert datetime.fromisoformat(stored["created_at"]).utcoffset() == timedelta(0)
    assert "secret" not in json.dumps(scan)
    for format, marker in [("json", b'"risk_score"'), ("csv", b"risk_score"), ("pdf", b"%PDF")]:
        response = client.get(
            f"/api/v1/scans/{scan['id']}/report?format={format}", headers=account["headers"]
        )
        assert response.status_code == 200
        assert marker in response.content
    bob = client.post(
        "/api/v1/auth/register",
        json={"email": "bob@example.com", "username": "Bob", "password": "bob-test-password-long"},
    ).json()
    headers = {"Authorization": "Bearer " + bob["access_token"]}
    for suffix in ["", "/report"]:
        assert client.get(f"/api/v1/scans/{scan['id']}{suffix}", headers=headers).status_code == 404
    assert client.delete(f"/api/v1/scans/{scan['id']}", headers=headers).status_code == 404
    assert client.get("/api/v1/scans", headers=headers).json()["total"] == 0
    assert (
        client.delete(f"/api/v1/scans/{scan['id']}", headers=account["headers"]).status_code == 204
    )
    assert client.get(f"/api/v1/scans/{scan['id']}", headers=account["headers"]).status_code == 404


def test_dashboard_real_counts_filters_and_private_email(client, account, db):
    headers = account["headers"]
    for url in ["https://example.com", "http://paypal.com.verify.example:8080/login/password"]:
        client.post("/api/v1/scan/url", headers=headers, json={"url": url})
    content = "Urgent: enter your password. Private email detail 123456."
    assert (
        client.post(
            "/api/v1/scan/email",
            headers=headers,
            json={"sender": "a@example.com", "subject": "Private subject", "content": content},
        ).status_code
        == 201
    )
    metrics = client.get("/api/v1/analytics/overview", headers=headers).json()
    assert metrics["total_scans"] == 3 and metrics["email_scans"] == 1 and metrics["url_scans"] == 2
    trend_response = client.get("/api/v1/analytics/trends", headers=headers)
    assert trend_response.status_code == 200, trend_response.text
    assert sum(x["scans"] for x in trend_response.json()) == 3
    assert (
        sum(
            x["value"]
            for x in client.get("/api/v1/analytics/risk-distribution", headers=headers).json()
        )
        == 3
    )
    assert client.get("/api/v1/analytics/indicators", headers=headers).json()
    assert client.get("/api/v1/scans?scan_type=email", headers=headers).json()["total"] == 1
    assert client.get("/api/v1/scans?search=example&size=1", headers=headers).json()["total"] == 2
    assert (
        client.get("/api/v1/scans?search=%27%20OR%201%3D1--", headers=headers).json()["total"] == 0
    )
    for row in db.scalars(select(Scan)):
        assert "123456" not in json.dumps(row.report)
        assert "Private subject" not in json.dumps(row.report)


def test_upload_limits_and_validation(client, account):
    path = "/api/v1/scan/email/upload"
    headers = account["headers"]
    assert (
        client.post(path, headers=headers, files={"file": ("bad.txt", b"test")}).status_code == 422
    )
    assert (
        client.post(
            path, headers=headers, files={"file": ("large.eml", b"x" * 1_000_001)}
        ).status_code
        == 413
    )
    assert (
        client.post(
            path,
            headers=headers,
            files={"file": ("valid.eml", b"From: a@example.com\r\nSubject: test\r\n\r\nhello")},
        ).status_code
        == 201
    )
    assert (
        client.post("/api/v1/scan/email", headers=headers, content=b"x" * 1_100_001).status_code
        == 413
    )


def test_model_missing_and_tampered_checksum(tmp_path, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings(), "model_dir", tmp_path)
    load_model.cache_clear()
    assert predict("url", "https://example.com")["probability"] is None
    (tmp_path / "url.joblib").write_bytes(b"untrusted")
    (tmp_path / "url.json").write_text(
        json.dumps({"sha256": "wrong", "kind": "url", "schema_version": 1})
    )
    load_model.cache_clear()
    with pytest.raises(ValueError, match="checksum"):
        load_model("url")
    assert predict("url", "https://example.com")["probability"] is None
    load_model.cache_clear()


def test_logs_do_not_include_content(client, account, caplog):
    import logging

    caplog.set_level(logging.INFO, logger="phishguard")
    client.post(
        "/api/v1/scan/url",
        headers=account["headers"],
        json={"url": "https://example.com/?password=super-secret-value"},
    )
    assert "super-secret-value" not in caplog.text
    assert account["token"] not in caplog.text


def test_openapi_health_and_provider_disclosure(client, account):
    assert client.get("/ready").status_code == 200
    spec = client.get("/openapi.json").json()
    assert "/api/v1/scan/url" in spec["paths"]
    providers = client.get(
        "/api/v1/threat-intelligence/providers", headers=account["headers"]
    ).json()
    assert all(not p["enabled"] for p in providers)
