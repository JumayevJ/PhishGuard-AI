import secrets
from datetime import UTC, datetime, time, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.api.auth import profile, revoke_all
from app.core.config import settings
from app.db.session import get_db
from app.ml.inference import load_model
from app.models.entities import (
    APIKey,
    AuditLog,
    BackgroundJob,
    MLModel,
    Scan,
    ScanIndicator,
    User,
    now,
)
from app.schemas.requests import AdminUpdate, KeyRequest
from app.security.auth import admin_user, current_user, digest, verify_password
from app.security.limits import limit
from app.services.reputation import lookup

router = APIRouter(tags=["Platform"])


@router.get("/analytics/overview")
def overview(user: User = Depends(current_user), db: Session = Depends(get_db)):
    total = db.scalar(select(func.count()).select_from(Scan).where(Scan.user_id == user.id)) or 0
    counts = dict(
        db.execute(
            select(Scan.scan_type, func.count())
            .where(Scan.user_id == user.id)
            .group_by(Scan.scan_type)
        ).all()
    )
    risks = dict(
        db.execute(
            select(Scan.classification, func.count())
            .where(Scan.user_id == user.id)
            .group_by(Scan.classification)
        ).all()
    )
    return {
        "total_scans": total,
        "url_scans": counts.get("url", 0),
        "email_scans": counts.get("email", 0),
        "high_risk": risks.get("HIGH RISK", 0) + risks.get("LIKELY PHISHING", 0),
        "low_risk": risks.get("LOW RISK", 0),
        "suspicious": risks.get("SUSPICIOUS", 0),
    }


@router.get("/analytics/trends")
def trends(
    days: int = Query(14, ge=1, le=90),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    start = now().date() - timedelta(days=days - 1)
    start_timestamp = datetime.combine(start, time.min, tzinfo=UTC)
    rows = db.execute(
        select(func.date(Scan.created_at), func.count())
        .where(Scan.user_id == user.id, Scan.created_at >= start_timestamp)
        .group_by(func.date(Scan.created_at))
    ).all()
    counts = {str(day): count for day, count in rows}
    return [
        {
            "date": str(start + timedelta(days=i)),
            "scans": counts.get(str(start + timedelta(days=i)), 0),
        }
        for i in range(days)
    ]


@router.get("/analytics/risk-distribution")
def distribution(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [
        {"name": risk, "value": count}
        for risk, count in db.execute(
            select(Scan.classification, func.count())
            .where(Scan.user_id == user.id)
            .group_by(Scan.classification)
        )
    ]


@router.get("/analytics/indicators")
def indicators(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.execute(
        select(ScanIndicator.indicator_type, func.count())
        .join(Scan)
        .where(Scan.user_id == user.id)
        .group_by(ScanIndicator.indicator_type)
        .order_by(func.count().desc())
        .limit(10)
    )
    return [{"name": name, "count": count} for name, count in rows]


@router.get("/models")
def models(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(MLModel).order_by(MLModel.training_date.desc()))
    return [
        {
            "id": r.id,
            "name": r.name,
            "version": r.version,
            "model_type": r.model_type,
            "metrics": r.metrics,
            "dataset_metadata": r.dataset_metadata,
            "is_active": r.is_active,
            "training_date": r.training_date.isoformat(),
        }
        for r in rows
    ]


@router.get("/models/active")
def active(user: User = Depends(current_user)):
    result = []
    for kind in ("url", "email"):
        try:
            loaded = load_model(kind)
            result.append(
                {
                    "kind": kind,
                    "available": loaded is not None,
                    "metadata": loaded[1] if loaded else None,
                }
            )
        except Exception:
            result.append({"kind": kind, "available": False, "metadata": None})
    return result


@router.get("/models/{model_id}/metrics")
def metrics(model_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    model = db.get(MLModel, model_id)
    if not model:
        raise HTTPException(404, "Model not found")
    return model.metrics


@router.get("/threat-intelligence/providers")
def providers(user: User = Depends(current_user)):
    status = lookup()
    return [
        {
            "name": "Phishing.Database",
            "enabled": status["status"] == "current",
            "status": status["status"],
            "reason": f"Local exact-URL matching against {status['entries']} entries. No submitted URL is sent to the source.",
            "last_updated": status.get("downloaded_at"),
        }
    ] + [
        {
            "name": name,
            "enabled": False,
            "status": "Not configured",
            "reason": "Live integration requires operator review of provider terms, licensing and privacy. No URL or email data is transmitted.",
            "last_updated": None,
        }
        for name in ["PhishTank", "OpenPhish", "VirusTotal"]
    ]


@router.get("/threat-intelligence/status")
def intelligence_status(user: User = Depends(current_user)):
    return {
        "mode": "local-feed",
        "external_requests": False,
        "providers_enabled": int(lookup()["status"] == "current"),
    }


@router.get("/api-keys")
def keys(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [
        {
            "id": k.id,
            "name": k.name,
            "prefix": k.key_prefix,
            "scopes": k.scopes,
            "expires_at": k.expires_at.isoformat(),
            "revoked": k.revoked_at is not None,
        }
        for k in db.scalars(select(APIKey).where(APIKey.user_id == user.id))
    ]


@router.post("/api-keys", status_code=201)
def create_key(body: KeyRequest, user: User = Depends(current_user), db: Session = Depends(get_db)):
    limit("key:" + user.id, 10, 3600)
    raw = "pg_" + secrets.token_urlsafe(40)
    key = APIKey(
        user_id=user.id,
        name=body.name,
        key_prefix=raw[:10],
        key_hash=digest(raw),
        scopes=list(set(body.scopes)),
        expires_at=now() + timedelta(days=body.expires_days),
    )
    db.add(key)
    db.commit()
    return {"id": key.id, "key": raw, "message": "Copy now; this key is shown only once"}


@router.delete("/api-keys/{key_id}", status_code=204)
def revoke_key(key_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    key = db.scalar(select(APIKey).where(APIKey.id == key_id, APIKey.user_id == user.id))
    if not key:
        raise HTTPException(404, "API key not found")
    key.revoked_at = now()
    db.commit()


@router.get("/admin/users")
def users(
    page: int = Query(1, ge=1), user: User = Depends(admin_user), db: Session = Depends(get_db)
):
    return {
        "items": [
            profile(row)
            for row in db.scalars(
                select(User).order_by(User.created_at.desc()).offset((page - 1) * 30).limit(30)
            )
        ],
        "total": db.scalar(select(func.count()).select_from(User)),
        "page": page,
    }


@router.patch("/admin/users/{user_id}")
def edit_user(
    user_id: str, body: AdminUpdate, user: User = Depends(admin_user), db: Session = Depends(get_db)
):
    limit("admin:" + user.id, 10, 300)
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(403, "Password verification failed")
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(404, "User not found")
    if target.id == user.id:
        raise HTTPException(409, "Administrators cannot change their own role or account status")
    changes = body.model_dump(exclude={"current_password"}, exclude_none=True)
    for key, value in changes.items():
        setattr(target, key, value)
    revoke_all(db, target.id)
    db.add(
        AuditLog(
            actor_user_id=user.id,
            action="user_update",
            resource_type="user",
            resource_id=target.id,
            sanitized_metadata=changes,
        )
    )
    db.commit()
    return profile(target)


@router.get("/admin/statistics")
def statistics(user: User = Depends(admin_user), db: Session = Depends(get_db)):
    return {
        "users": db.scalar(select(func.count()).select_from(User)),
        "scans": db.scalar(select(func.count()).select_from(Scan)),
        "api_keys": db.scalar(select(func.count()).select_from(APIKey)),
        "jobs": db.scalar(select(func.count()).select_from(BackgroundJob)),
    }


@router.get("/admin/audit-logs")
def audit_logs(
    page: int = Query(1, ge=1), user: User = Depends(admin_user), db: Session = Depends(get_db)
):
    return [
        {
            "id": r.id,
            "action": r.action,
            "actor_user_id": r.actor_user_id,
            "resource_id": r.resource_id,
            "metadata": r.sanitized_metadata,
            "created_at": r.created_at.isoformat(),
        }
        for r in db.scalars(
            select(AuditLog).order_by(AuditLog.created_at.desc()).offset((page - 1) * 50).limit(50)
        )
    ]


@router.get("/admin/system-health")
def system_health(user: User = Depends(admin_user), db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    redis_status = "not configured"
    if settings().redis_url:
        from redis import Redis

        try:
            Redis.from_url(settings().redis_url, socket_timeout=2).ping()
            redis_status = "healthy"
        except Exception:
            redis_status = "unavailable"
    jobs = [
        {
            "id": j.id,
            "task_type": j.task_type,
            "status": j.status,
            "created_at": j.created_at.isoformat(),
        }
        for j in db.scalars(
            select(BackgroundJob).order_by(BackgroundJob.created_at.desc()).limit(20)
        )
    ]
    return {
        "database": "healthy",
        "redis": redis_status,
        "jobs": jobs,
        "email_delivery": bool(settings().smtp_host),
        "retention_days": settings().retention_days,
    }
