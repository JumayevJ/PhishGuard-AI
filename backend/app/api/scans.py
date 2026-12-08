from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, UploadFile
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.entities import Scan, User
from app.repositories.scans import owned_scan, save_scan, serialize
from app.schemas.requests import EmailScanRequest, URLRequest
from app.schemas.responses import ScanPage, ScanReport
from app.security.auth import current_user
from app.security.limits import limit
from app.services.reports import export_report
from app.services.scanner import scan_email, scan_eml, scan_url

router = APIRouter(tags=["Scans"])


@router.post("/scan/url", status_code=201, response_model=ScanReport)
def url_scan(body: URLRequest, user: User = Depends(current_user), db: Session = Depends(get_db)):
    limit("scan:" + user.id, 60)
    try:
        report = scan_url(body.url)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return serialize(save_scan(db, user.id, "url", report))


@router.post("/scan/email", status_code=201, response_model=ScanReport)
def email_scan(
    body: EmailScanRequest, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    limit("scan:" + user.id, 30)
    return serialize(
        save_scan(
            db, user.id, "email", scan_email(body.sender, body.subject, body.content, body.reply_to)
        )
    )


@router.post("/scan/email/upload", status_code=201, response_model=ScanReport)
def email_upload(
    file: UploadFile, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    limit("scan:" + user.id, 30)
    if not file.filename or not file.filename.lower().endswith(".eml"):
        raise HTTPException(422, "Only .eml files are supported")
    raw = file.file.read(1_000_001)
    if len(raw) > 1_000_000:
        raise HTTPException(413, "File exceeds 1 MB")
    try:
        report = scan_eml(raw)
    except (ValueError, RecursionError) as exc:
        raise HTTPException(422, "Malformed email: " + str(exc)[:100]) from None
    return serialize(save_scan(db, user.id, "email", report))


@router.get("/scans", response_model=ScanPage)
def scans(
    page: int = Query(1, ge=1),
    size: int = Query(20, ge=1, le=100),
    search: str = Query("", max_length=200),
    scan_type: Literal["url", "email"] | None = None,
    risk: str | None = Query(None, max_length=30),
    start: datetime | None = None,
    end: datetime | None = None,
    sort: Literal["newest", "oldest", "risk"] = "newest",
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    query = select(Scan).where(Scan.user_id == user.id)
    if search:
        query = query.where(Scan.sanitized_input.icontains(search, autoescape=True))
    if scan_type:
        query = query.where(Scan.scan_type == scan_type)
    if risk:
        query = query.where(Scan.classification == risk)
    if start:
        query = query.where(Scan.created_at >= start)
    if end:
        query = query.where(Scan.created_at <= end)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    order = (
        Scan.created_at.asc()
        if sort == "oldest"
        else Scan.risk_score.desc()
        if sort == "risk"
        else Scan.created_at.desc()
    )
    rows = db.scalars(query.order_by(order, Scan.id).offset((page - 1) * size).limit(size))
    return {
        "items": [serialize(row, False) for row in rows],
        "total": total,
        "page": page,
        "size": size,
    }


@router.get("/scans/{scan_id}", response_model=ScanReport)
def detail(scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return serialize(owned_scan(db, user.id, scan_id))


@router.delete("/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    db.delete(owned_scan(db, user.id, scan_id))
    db.commit()


@router.get("/scans/{scan_id}/report")
def report(
    scan_id: str,
    format: Literal["json", "csv", "pdf"] = "json",
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    limit("report:" + user.id, 30)
    scan = owned_scan(db, user.id, scan_id)
    content, media = export_report(serialize(scan), format)
    return Response(
        content,
        media_type=media,
        headers={
            "Content-Disposition": f'attachment; filename="phishguard-{scan.id}.{format}"',
            "Cache-Control": "no-store",
        },
    )
