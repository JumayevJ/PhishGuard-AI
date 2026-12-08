import secrets
import smtplib
from datetime import timedelta
from email.message import EmailMessage

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.entities import ActionToken, User, now
from app.security.auth import digest


def require_mail():
    if not settings().smtp_host or not settings().smtp_from:
        raise HTTPException(503, "Email delivery is not configured. Contact the operator.")


def send_action(db: Session, user: User, purpose: str):
    require_mail()
    token = secrets.token_urlsafe(40)
    row = ActionToken(
        user_id=user.id,
        purpose=purpose,
        token_hash=digest(token),
        expires_at=now() + timedelta(minutes=30),
    )
    db.add(row)
    message = EmailMessage()
    message["From"] = settings().smtp_from
    message["To"] = user.email
    message["Subject"] = "PhishGuard AI: " + (
        "reset your password" if purpose == "reset" else "verify your email"
    )
    path = "reset-password" if purpose == "reset" else "verify-email"
    message.set_content(
        f"Open this link within 30 minutes:\n{settings().public_origin}/{path}#token={token}\n\nIgnore this message if you did not request it."
    )
    try:
        with smtplib.SMTP(settings().smtp_host, settings().smtp_port, timeout=10) as smtp:
            smtp.starttls()
            if settings().smtp_user:
                smtp.login(settings().smtp_user, settings().smtp_password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        db.rollback()
        raise HTTPException(503, "Email delivery unavailable") from None
    db.commit()
