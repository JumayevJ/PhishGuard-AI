import hashlib
import json
from datetime import timedelta

import joblib
import numpy as np
import pytest
from sklearn.linear_model import LogisticRegression
from sqlalchemy import select

from app.core.config import Settings, settings
from app.ml.inference import load_model, predict
from app.models.entities import ActionToken, BackgroundJob, Scan, User, now
from app.security.auth import digest


def test_password_reset_single_use_and_verification(client, account, db):
    token = "valid-test-reset-token-with-sufficient-length"
    db.add(
        ActionToken(
            user_id=account["user"]["id"],
            token_hash=digest(token),
            purpose="reset",
            expires_at=now() + timedelta(minutes=10),
        )
    )
    db.commit()
    body = {"token": token, "new_password": "new-reset-password-12345"}
    assert client.post("/api/v1/auth/reset-password", json=body).status_code == 200
    assert client.post("/api/v1/auth/reset-password", json=body).status_code == 400
    assert client.get("/api/v1/auth/me", headers=account["headers"]).status_code == 401
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "alice@example.com", "password": body["new_password"]},
        ).status_code
        == 200
    )
    verify_token = "valid-test-verification-token-with-length"
    db.add(
        ActionToken(
            user_id=account["user"]["id"],
            token_hash=digest(verify_token),
            purpose="verify",
            expires_at=now() + timedelta(minutes=10),
        )
    )
    db.commit()
    assert client.post("/api/v1/auth/verify-email", json={"token": verify_token}).status_code == 200
    db.expire_all()
    assert db.get(User, account["user"]["id"]).is_verified
    assert client.post("/api/v1/auth/verify-email", json={"token": verify_token}).status_code == 400


def test_mail_provider_uses_tls_and_never_returns_token(client, account, db, monkeypatch):
    import app.services.mail as mail

    sent = []

    class SMTP:
        def __init__(self, *args, **kwargs):
            self.tls = False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def starttls(self):
            self.tls = True

        def send_message(self, message):
            assert self.tls
            sent.append(message)

    monkeypatch.setattr(settings(), "smtp_host", "mail.example.com")
    monkeypatch.setattr(settings(), "smtp_from", "security@example.com")
    monkeypatch.setattr(mail.smtplib, "SMTP", SMTP)
    response = client.post("/api/v1/auth/forgot-password", json={"email": "alice@example.com"})
    assert response.status_code == 200 and "token" not in response.text
    assert len(sent) == 1
    raw = sent[0].get_content().split("#token=")[1].split()[0]
    assert db.scalar(select(ActionToken).where(ActionToken.token_hash == digest(raw))) is not None
    assert (
        client.post("/api/v1/auth/verification-email", headers=account["headers"]).status_code
        == 200
    )


def test_trusted_local_model_inference(tmp_path, monkeypatch):
    # Synthetic fixture tests serialization only; not a phishing benchmark.
    x = np.array([[0.0], [1.0], [2.0], [3.0]])
    model = LogisticRegression().fit(x, [0, 0, 1, 1])
    artifact = tmp_path / "url.joblib"
    joblib.dump(model, artifact)
    (tmp_path / "url.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "kind": "url",
                "version": "test-fixture",
                "features": ["length"],
                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            }
        )
    )
    monkeypatch.setattr(settings(), "model_dir", tmp_path)
    load_model.cache_clear()
    result = predict("url", "https://example.com")
    assert 0 <= result["probability"] <= 1
    assert result["version"] == "test-fixture"
    load_model.cache_clear()


def test_production_rejects_insecure_configuration():
    with pytest.raises(ValueError):
        Settings(secret_key="short")
    with pytest.raises(ValueError):
        Settings(secret_key="x" * 40, environment="production", cookie_secure=False)
    with pytest.raises(ValueError):
        Settings(
            secret_key="x" * 40,
            environment="production",
            cookie_secure=True,
            public_origin="https://example.com",
            redis_url="",
        )


def test_retention_is_idempotent(client, account, db):
    from app.workers.tasks import cleanup

    result = client.post(
        "/api/v1/scan/url", headers=account["headers"], json={"url": "https://example.com"}
    ).json()
    scan = db.get(Scan, result["id"])
    scan.created_at = now() - timedelta(days=100)
    db.commit()
    first = cleanup.apply(task_id="11111111-1111-4111-8111-111111111111").get()
    second = cleanup.apply(task_id="11111111-1111-4111-8111-111111111111").get()
    assert first["deleted_scans"] == 1
    assert second["status"] == "already completed"
    db.expire_all()
    assert db.get(Scan, result["id"]) is None
    assert db.get(BackgroundJob, "11111111-1111-4111-8111-111111111111").status == "completed"


def test_group_split_disjointness():
    from ml.training.train import grouped_partitions

    labels = np.tile([0, 1], 200)
    groups = np.repeat(np.arange(100), 4)
    parts = grouped_partitions(labels, groups)
    assert sum(map(len, parts)) == len(labels)
    for i, left in enumerate(parts):
        for right in parts[i + 1 :]:
            assert not set(groups[left]) & set(groups[right])
