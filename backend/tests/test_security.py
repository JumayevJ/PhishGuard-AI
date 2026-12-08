from datetime import timedelta

import jwt
import pytest
from sqlalchemy import select

from app.core.config import settings
from app.models.entities import APIKey, AuditLog, AuthSession, User, now
from app.security.auth import digest, hasher
from app.security.limits import limit


def csrf(client):
    return {"Origin": "http://testserver", "X-CSRF-Token": client.cookies.get("pg_csrf", "")}


def test_registration_hash_and_cookie_security(client, account, db):
    user = db.get(User, account["user"]["id"])
    assert user.password_hash.startswith("$argon2id$")
    assert hasher.verify(user.password_hash, "a-long-test-password-123")
    sessions = db.scalars(select(AuthSession)).all()
    assert sessions[0].refresh_token_hash == digest(client.cookies["pg_refresh"])
    assert client.get("/api/v1/auth/me", headers=account["headers"]).json()["role"] == "USER"
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "a-long-test-password-123"},
    )
    assert response.status_code == 200
    assert "HttpOnly" in response.headers.get_list("set-cookie")[0]
    assert "SameSite=strict" in response.headers.get_list("set-cookie")[0]


def test_mass_assignment_and_duplicate_registration(client, account):
    payload = {
        "email": "alice@example.com",
        "username": "Alice",
        "password": "a-long-test-password-123",
    }
    assert (
        client.post("/api/v1/auth/register", json={**payload, "role": "ADMIN"}).status_code == 422
    )
    assert client.post("/api/v1/auth/register", json=payload).status_code == 409


@pytest.mark.parametrize(
    "path", ["/scans", "/analytics/overview", "/auth/me", "/models", "/admin/users", "/api-keys"]
)
def test_authentication_required(client, path):
    assert client.get("/api/v1" + path).status_code == 401


def test_invalid_expired_and_wrong_algorithm_tokens(client, account):
    claims = jwt.decode(
        account["token"], settings().secret_key, algorithms=["HS256"], audience="phishguard-api"
    )
    claims["exp"] = now() - timedelta(seconds=5)
    expired = jwt.encode(claims, settings().secret_key, algorithm="HS256")
    wrong = jwt.encode(claims, settings().secret_key, algorithm="HS384")
    for token in ["invalid", expired, wrong]:
        assert (
            client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + token}).status_code
            == 401
        )


def test_refresh_rotation_replay_revokes_family(client, account):
    old = client.cookies["pg_refresh"]
    first = client.post("/api/v1/auth/refresh", headers=csrf(client))
    assert first.status_code == 200
    assert client.cookies["pg_refresh"] != old
    new_token = first.json()["access_token"]
    client.cookies.set("pg_refresh", old, domain="testserver.local", path="/api/v1/auth")
    assert client.post("/api/v1/auth/refresh", headers=csrf(client)).status_code == 401
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + new_token}).status_code
        == 401
    )


def test_csrf_and_logout(client, account):
    assert client.post("/api/v1/auth/refresh").status_code == 403
    assert (
        client.post(
            "/api/v1/auth/refresh", headers={**csrf(client), "Origin": "https://evil.example"}
        ).status_code
        == 403
    )
    assert client.post("/api/v1/auth/logout", headers=csrf(client)).status_code == 200
    assert client.get("/api/v1/auth/me", headers=account["headers"]).status_code == 401


def test_bad_login_and_brute_force(client, account):
    for _ in range(10):
        assert (
            client.post(
                "/api/v1/auth/login", json={"email": "alice@example.com", "password": "incorrect"}
            ).status_code
            == 401
        )
    assert (
        client.post(
            "/api/v1/auth/login", json={"email": "alice@example.com", "password": "incorrect"}
        ).status_code
        == 429
    )


def test_password_change_revokes_sessions_and_keys(client, account):
    key = client.post("/api/v1/api-keys", headers=account["headers"], json={"name": "test"}).json()[
        "key"
    ]
    body = {
        "current_password": "a-long-test-password-123",
        "new_password": "my-new-test-password-456",
    }
    assert (
        client.post(
            "/api/v1/auth/change-password", headers=account["headers"], json=body
        ).status_code
        == 200
    )
    assert client.get("/api/v1/auth/me", headers=account["headers"]).status_code == 401
    assert (
        client.get("/api/v1/scans", headers={"Authorization": "Bearer " + key}).status_code == 401
    )


def test_api_key_scopes_hash_and_revocation(client, account, db):
    response = client.post(
        "/api/v1/api-keys",
        headers=account["headers"],
        json={"name": "read only", "scopes": ["scan:read"]},
    )
    data = response.json()
    key = db.get(APIKey, data["id"])
    assert key.key_hash == digest(data["key"])
    headers = {"Authorization": "Bearer " + data["key"]}
    assert client.get("/api/v1/scans", headers=headers).status_code == 200
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 403
    assert (
        client.post(
            "/api/v1/scan/url", headers=headers, json={"url": "https://example.com"}
        ).status_code
        == 403
    )
    assert (
        client.delete("/api/v1/api-keys/" + key.id, headers=account["headers"]).status_code == 204
    )
    assert client.get("/api/v1/scans", headers=headers).status_code == 401


def test_admin_requires_role_password_and_audits(client, account, db):
    assert client.get("/api/v1/admin/users", headers=account["headers"]).status_code == 403
    user = db.get(User, account["user"]["id"])
    user.role = "ADMIN"
    target = User(
        email="bob@example.com", username="Bob", password_hash=hasher.hash("bob-long-test-password")
    )
    db.add(target)
    db.commit()
    assert client.get("/api/v1/admin/users", headers=account["headers"]).status_code == 200
    path = "/api/v1/admin/users/" + target.id
    assert (
        client.patch(
            path, headers=account["headers"], json={"role": "ANALYST", "current_password": "wrong"}
        ).status_code
        == 403
    )
    assert (
        client.patch(
            path,
            headers=account["headers"],
            json={"role": "ANALYST", "current_password": "a-long-test-password-123"},
        ).status_code
        == 200
    )
    assert db.scalar(select(AuditLog).where(AuditLog.action == "user_update")) is not None
    assert (
        client.patch(
            "/api/v1/admin/users/" + user.id,
            headers=account["headers"],
            json={"role": "USER", "current_password": "a-long-test-password-123"},
        ).status_code
        == 409
    )


def test_recovery_disabled_without_provider(client):
    assert (
        client.post("/api/v1/auth/forgot-password", json={"email": "alice@example.com"}).status_code
        == 503
    )


def test_rate_limit_and_security_headers(client):
    limit("test", 1)
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc:
        limit("test", 1)
    assert exc.value.status_code == 429
    response = client.get("/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-request-id"]


def test_account_deletion_cascades(client, account, db):
    client.post("/api/v1/scan/url", headers=account["headers"], json={"url": "https://example.com"})
    assert (
        client.request(
            "DELETE",
            "/api/v1/auth/me",
            headers=account["headers"],
            json={"password": "a-long-test-password-123"},
        ).status_code
        == 200
    )
    from app.models.entities import Scan

    assert db.scalar(select(Scan)) is None
    assert db.scalar(select(AuthSession)) is None
