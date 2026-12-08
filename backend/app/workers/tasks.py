from datetime import timedelta

from celery import Celery
from sqlalchemy import delete, select

from app.core.config import settings
from app.db.session import SessionLocal
from app.models.entities import ActionToken, AuthSession, BackgroundJob, Scan, now, uid

celery = Celery("phishguard", broker=settings().redis_url or "redis://localhost:6379/0")
celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    task_time_limit=120,
    task_soft_time_limit=100,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    timezone="UTC",
    enable_utc=True,
    beat_schedule={"daily-retention": {"task": "phishguard.retention", "schedule": 86400.0}},
)


@celery.task(
    bind=True,
    name="phishguard.retention",
    autoretry_for=(OSError,),
    retry_backoff=True,
    max_retries=3,
)
def cleanup(self):
    job_id = self.request.id or uid()
    with SessionLocal() as db:
        job = db.get(BackgroundJob, job_id)
        if job and job.status == "completed":
            return {"status": "already completed"}
        if not job:
            job = BackgroundJob(id=job_id, task_type="retention", status="running")
            db.add(job)
        else:
            job.status = "running"
        db.commit()
        try:
            deleted_ids = list(
                db.scalars(
                    delete(Scan)
                    .where(Scan.created_at < now() - timedelta(days=settings().retention_days))
                    .returning(Scan.id)
                )
            )
            db.execute(delete(AuthSession).where(AuthSession.expires_at < now()))
            db.execute(delete(ActionToken).where(ActionToken.expires_at < now()))
            job.status = "completed"
            job.completed_at = now()
            db.commit()
            return {"deleted_scans": len(deleted_ids)}
        except Exception:
            db.rollback()
            job = db.scalar(select(BackgroundJob).where(BackgroundJob.id == job_id))
            if job:
                job.status = "failed"
                db.commit()
            raise
