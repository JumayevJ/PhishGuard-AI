import hashlib
import secrets
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import get_db
from app.models.entities import APIKey, AuthSession, User, now

hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
DUMMY_HASH = hasher.hash(secrets.token_urlsafe(32))


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def verify_password(value: str, encoded: str) -> bool:
    try:
        return hasher.verify(encoded, value)
    except (VerificationError, InvalidHashError):
        return False


def utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def access_token(user: User, session: AuthSession) -> str:
    return jwt.encode(
        {
            "sub": user.id,
            "sid": session.id,
            "iat": now(),
            "exp": now() + timedelta(minutes=settings().access_minutes),
            "iss": "phishguard",
            "aud": "phishguard-api",
            "type": "access",
        },
        settings().secret_key,
        algorithm="HS256",
    )


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        raise HTTPException(401, "Authentication required")
    token = header[7:]
    request.state.api_key = False
    if token.startswith("pg_"):
        key = db.scalar(select(APIKey).where(APIKey.key_hash == digest(token)))
        if not key or key.revoked_at or utc(key.expires_at) <= now():
            raise HTTPException(401, "Invalid API key")
        path = request.url.path
        required = "scan:read" if request.method == "GET" else "scan:write"
        if (
            not (
                path.startswith("/api/v1/scan/")
                or (path.startswith("/api/v1/scans") and request.method == "GET")
            )
            or required not in key.scopes
        ):
            raise HTTPException(403, "API key scope does not allow this operation")
        user = db.get(User, key.user_id)
        request.state.api_key = True
    else:
        try:
            claims = jwt.decode(
                token,
                settings().secret_key,
                algorithms=["HS256"],
                audience="phishguard-api",
                issuer="phishguard",
                options={"require": ["sub", "sid", "exp", "iat", "type"]},
            )
            if claims["type"] != "access":
                raise ValueError("Wrong token type")
            session = db.get(AuthSession, claims["sid"])
            if (
                not session
                or session.user_id != claims["sub"]
                or session.revoked_at
                or utc(session.expires_at) <= now()
            ):
                raise ValueError("Revoked session")
            user = db.get(User, claims["sub"])
        except (jwt.PyJWTError, ValueError, TypeError):
            raise HTTPException(401, "Invalid or expired session") from None
    if not user or not user.is_active:
        raise HTTPException(401, "Account unavailable")
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if user.role != "ADMIN":
        raise HTTPException(403, "Administrator role required")
    return user


def cookie_csrf(request: Request):
    if request.headers.get("origin") != settings().public_origin:
        raise HTTPException(403, "Origin validation failed")
    cookie = request.cookies.get("pg_csrf", "")
    header = request.headers.get("x-csrf-token", "")
    if not cookie or not secrets.compare_digest(cookie, header):
        raise HTTPException(403, "CSRF validation failed")
