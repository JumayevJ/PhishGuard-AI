import hashlib
import json
import socket
from pathlib import Path

import numpy as np
import pytest

from app.core.config import settings
from app.ml.features import hostname_vectors, model_hostname
from app.ml.inference import load_model, predict
from app.services.scanner import scan_email, scan_url


@pytest.mark.parametrize(
    ("probability", "enabled", "warning"),
    [(0.979999, True, False), (0.98, True, True), (0.99, False, False)],
)
def test_warning_boundary_and_unapproved_model(monkeypatch, probability, enabled, warning):
    class Model:
        classes_ = [0, 1]

        def predict_proba(self, data):
            return [[1 - probability, probability]]

    metadata = {
        "input": "normalized_hostname_v2",
        "verdict_enabled": enabled,
        "warning_threshold": 0.98,
        "version": "fixture",
    }
    monkeypatch.setattr("app.ml.inference.load_model", lambda _: (Model(), metadata))
    assert predict("url", "https://example.com/")["warning"] is warning


def test_hostname_input_is_invariant_to_url_formatting():
    urls = [
        "https://github.com",
        "https://github.com/",
        "http://www.GitHub.com:80/",
        "https://github.com/login?next=/settings",
        "https://github.com/docs/example#section",
    ]
    assert {model_hostname(url) for url in urls} == {"github.com"}
    assert np.isfinite(hostname_vectors(["github.com", "login.example.com"])).all()
    assert model_hostname("https://github.com.attacker.example/") != "github.com"


def test_approved_ml_warning_preserves_rule_score_and_reaches_email(monkeypatch):
    def prediction(kind, value, **kwargs):
        return {
            "probability": 0.99 if kind == "url" else None,
            "version": "fixture",
            "warning": kind == "url",
            "threshold": 0.95 if kind == "url" else None,
            "limitation": "Test fixture",
        }

    monkeypatch.setattr("app.services.scanner.predict", prediction)
    report = scan_url("https://example.com/")
    assert report["risk_score"] == 0
    assert report["classification"] == "HIGH RISK"
    assert report["model_threshold"] == 0.95
    email = scan_email("", "", "https://example.com/")
    assert email["classification"] == "HIGH RISK"
    assert email["analysis_mode"] == "heuristic+ml"


def test_bundled_model_format_invariance_and_normal_sites(monkeypatch):
    directory = Path(__file__).resolve().parents[2] / "ml/artifacts"
    assert (directory / "url.joblib").exists()
    metadata = json.loads((directory / "url.json").read_text())
    assert metadata.get("input") == "normalized_hostname_v2"
    monkeypatch.setattr(settings(), "model_dir", directory)
    monkeypatch.setattr(
        socket, "create_connection", lambda *a, **kw: pytest.fail("Outbound request")
    )
    load_model.cache_clear()
    try:
        assert (
            hashlib.sha256((directory / "url.joblib").read_bytes()).hexdigest()
            == metadata["sha256"]
        )
        hosts = {
            **metadata["evaluation"]["sanity"]["scores"],
            **metadata["evaluation"]["additional_benign_audit"]["scores"],
        }
        for host in hosts:
            baseline = predict("url", "https://" + host)
            assert baseline["probability"] is not None
            assert not baseline["warning"], host
            for suffix in ["/", "/login", "/docs/start?lang=en#intro"]:
                other = predict("url", "https://" + host + suffix)
                assert other["probability"] == baseline["probability"]
                assert not other["warning"]
        # Synthetic reserved hostname verifies integration, not model accuracy.
        warning = scan_url("https://paypal-login-security-check.example/")
        assert warning["classification"] == "HIGH RISK"
        assert any(item["source"] == "ml" for item in warning["indicators"])
    finally:
        load_model.cache_clear()
