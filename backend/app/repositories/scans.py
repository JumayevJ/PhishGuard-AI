from datetime import UTC

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import Scan, ScanIndicator


def save_scan(db: Session, user_id: str, kind: str, report: dict) -> Scan:
    scan = Scan(
        user_id=user_id,
        scan_type=kind,
        sanitized_input=report["sanitized_input"],
        risk_score=report["risk_score"],
        classification=report["classification"],
        prediction_probability=report["prediction_probability"],
        analysis_mode=report["analysis_mode"],
        model_version=report["model_version"],
        report=report,
    )
    db.add(scan)
    db.flush()
    for item in report["indicators"]:
        db.add(
            ScanIndicator(
                scan_id=scan.id,
                indicator_type=item["type"],
                severity=item["severity"],
                description=item["description"],
                feature_value={"weight": item["weight"]},
            )
        )
    db.commit()
    return scan


def owned_scan(db: Session, user_id: str, scan_id: str) -> Scan:
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user_id))
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan


def serialize(scan: Scan, detail: bool = True) -> dict:
    # SQLite returns our stored UTC timestamps without a timezone.
    created_at = scan.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=UTC)
    summary = {
        "id": scan.id,
        "scan_type": scan.scan_type,
        "sanitized_input": scan.sanitized_input,
        "risk_score": scan.risk_score,
        "classification": scan.classification,
        "analysis_mode": scan.analysis_mode,
        "model_version": scan.model_version,
        "prediction_probability": scan.prediction_probability,
        "created_at": created_at.astimezone(UTC).isoformat(),
        "status": scan.status,
    }
    return {**scan.report, **summary} if detail else summary
