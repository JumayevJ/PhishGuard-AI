import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import get_db
from app.models.entities import ActionToken, APIKey, AuditLog, AuthSession, User, now, uid
from app.schemas.requests import (
    DeleteAccount,
    EmailRequest,
    Login,
    PasswordChange,
    PasswordReset,
    ProfileUpdate,
    Register,
    TokenRequest,
)
from app.security.auth import (
    DUMMY_HASH,
    access_token,
    cookie_csrf,
    current_user,
    digest,
    hasher,
    utc,
    verify_password,
)
from app.security.limits import auth_limit, limit
from app.services.mail import require_mail, send_action

router = APIRouter(prefix="/auth", tags=["Authentication"])


def profile(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "username": user.username,
        "role": user.role,
        "is_active": user.is_active,
        "is_verified": user.is_verified,
        "created_at": user.created_at.isoformat(),
    }


def issue_session(db: Session, user: User, response: Response, family: str | None = None):
    raw = secrets.token_urlsafe(48)
    session = AuthSession(
        user_id=user.id,
        refresh_token_hash=digest(raw),
        family_id=family or uid(),
        expires_at=now() + timedelta(days=settings().refresh_days),
    )
    db.add(session)
    db.commit()
    response.set_cookie(
        "pg_refresh",
        raw,
        httponly=True,
        secure=settings().cookie_secure,
        samesite="strict",
        path="/api/v1/auth",
        max_age=settings().refresh_days * 86400,
    )
    response.set_cookie(
        "pg_csrf",
        secrets.token_urlsafe(32),
        httponly=False,
        secure=settings().cookie_secure,
        samesite="strict",
        path="/",
        max_age=settings().refresh_days * 86400,
    )
    response.headers["Cache-Control"] = "no-store"
    return {
        "access_token": access_token(user, session),
        "token_type": "bearer",
        "user": profile(user),
    }


def revoke_all(db: Session, user_id: str):
    db.execute(
        update(AuthSession)
        .where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=now())
    )


@router.post("/register", status_code=201, dependencies=[Depends(auth_limit)])
def register(body: Register, response: Response, db: Session = Depends(get_db)):
    user = User(
        email=str(body.email).lower(),
        username=body.username.strip(),
        password_hash=hasher.hash(body.password),
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Unable to register this email") from None
    return issue_session(db, user, response)


@router.post("/login", dependencies=[Depends(auth_limit)])
def login(body: Login, response: Response, db: Session = Depends(get_db)):
    email = str(body.email).lower()
    limit("login-account:" + email, 10, 300)
    user = db.scalar(select(User).where(User.email == email))
    valid = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if not user or not valid or not user.is_active:
        raise HTTPException(401, "Invalid email or password")
    if hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hasher.hash(body.password)
    return issue_session(db, user, response)


@router.post("/refresh", dependencies=[Depends(auth_limit), Depends(cookie_csrf)])
def refresh(request: Request, response: Response, db: Session = Depends(get_db)):
    hashed = digest(request.cookies.get("pg_refresh", ""))
    session = db.scalar(select(AuthSession).where(AuthSession.refresh_token_hash == hashed))
    if not session or utc(session.expires_at) <= now():
        raise HTTPException(401, "Session expired")
    # Atomic consumption also prevents two racing requests accepting the same token.
    consumed = db.execute(
        update(AuthSession)
        .where(AuthSession.id == session.id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=now())
        .returning(AuthSession.id)
    )
    if consumed.scalar_one_or_none() is None:
        db.execute(
            update(AuthSession)
            .where(AuthSession.family_id == session.family_id)
            .values(revoked_at=now())
        )
        db.commit()
        raise HTTPException(401, "Refresh reuse detected; sign in again")
    user = db.get(User, session.user_id)
    if not user or not user.is_active:
        db.commit()
        raise HTTPException(401, "Account unavailable")
    return issue_session(db, user, response, session.family_id)


@router.post("/logout", dependencies=[Depends(cookie_csrf)])
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    db.execute(
        update(AuthSession)
        .where(AuthSession.refresh_token_hash == digest(request.cookies.get("pg_refresh", "")))
        .values(revoked_at=now())
    )
    db.commit()
    response.delete_cookie(
        "pg_refresh",
        path="/api/v1/auth",
        secure=settings().cookie_secure,
        httponly=True,
        samesite="strict",
    )
    response.delete_cookie("pg_csrf", path="/", secure=settings().cookie_secure, samesite="strict")
    return {"message": "Signed out"}


@router.get("/me")
def me(user: User = Depends(current_user)):
    return profile(user)


@router.patch("/me")
def update_me(
    body: ProfileUpdate, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    user.username = body.username.strip()
    db.commit()
    return profile(user)


@router.delete("/me")
def delete_me(
    body: DeleteAccount, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(403, "Password verification failed")
    db.delete(user)
    db.commit()
    return {"message": "Account and private scan history deleted"}


@router.post("/change-password", dependencies=[Depends(auth_limit)])
def change_password(
    body: PasswordChange, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(403, "Password verification failed")
    user.password_hash = hasher.hash(body.new_password)
    revoke_all(db, user.id)
    db.execute(update(APIKey).where(APIKey.user_id == user.id).values(revoked_at=now()))
    db.commit()
    return {"message": "Password changed; all sessions and API keys revoked"}


@router.post("/forgot-password", dependencies=[Depends(auth_limit)])
def forgot(body: EmailRequest, db: Session = Depends(get_db)):
    require_mail()
    limit("reset:" + str(body.email).lower(), 3, 3600)
    user = db.scalar(select(User).where(User.email == str(body.email).lower()))
    if user and user.is_active:
        send_action(db, user, "reset")
    return {"message": "If the account exists, a recovery email will be sent"}


def consume_action(db: Session, raw: str, purpose: str) -> User:
    token = db.scalar(
        select(ActionToken).where(
            ActionToken.token_hash == digest(raw), ActionToken.purpose == purpose
        )
    )
    if not token or utc(token.expires_at) <= now():
        raise HTTPException(400, "Invalid or expired token")
    result = db.execute(
        update(ActionToken)
        .where(ActionToken.id == token.id, ActionToken.used_at.is_(None))
        .values(used_at=now())
        .returning(ActionToken.id)
    )
    if result.scalar_one_or_none() is None:
        raise HTTPException(400, "Invalid or expired token")
    user = db.get(User, token.user_id)
    if not user or not user.is_active:
        raise HTTPException(400, "Account unavailable")
    return user


@router.post("/reset-password", dependencies=[Depends(auth_limit)])
def reset(body: PasswordReset, db: Session = Depends(get_db)):
    user = consume_action(db, body.token, "reset")
    user.password_hash = hasher.hash(body.new_password)
    revoke_all(db, user.id)
    db.execute(update(APIKey).where(APIKey.user_id == user.id).values(revoked_at=now()))
    db.execute(
        update(ActionToken)
        .where(ActionToken.user_id == user.id, ActionToken.purpose == "reset")
        .values(used_at=now())
    )
    db.add(
        AuditLog(
            actor_user_id=user.id,
            action="password_reset",
            resource_type="user",
            resource_id=user.id,
        )
    )
    db.commit()
    return {"message": "Password reset; sign in again"}


@router.post("/verification-email", dependencies=[Depends(auth_limit)])
def verification_email(user: User = Depends(current_user), db: Session = Depends(get_db)):
    limit("verify:" + user.id, 3, 3600)
    send_action(db, user, "verify")
    return {"message": "Verification email sent"}


@router.post("/verify-email", dependencies=[Depends(auth_limit)])
def verify_email(body: TokenRequest, db: Session = Depends(get_db)):
    user = consume_action(db, body.token, "verify")
    user.is_verified = True
    db.commit()
    return {"message": "Email verified"}
