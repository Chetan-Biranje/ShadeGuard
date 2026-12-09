"""Celery tasks for asynchronous security scans."""

from __future__ import annotations

from apps.api.database import SessionLocal
from apps.api.models import Repository, Scan
from apps.api.services.scanner_service import execute_repository_scan
from apps.worker.celery_app import celery_app


@celery_app.task(name="shadeguard.run_scan")
def run_scan_task(scan_id: str, enabled_scanners: list[str] | None = None) -> dict[str, object]:
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if not scan:
            return {"status": "missing", "scan_id": scan_id}
        repo = db.get(Repository, scan.repository_id)
        if not repo:
            scan.status = "failed"
            scan.error_message = "Repository not found."
            db.commit()
            return {"status": "failed", "scan_id": scan_id}
        completed = execute_repository_scan(db, scan=scan, repo=repo, enabled_scanners=enabled_scanners)
        return {"status": completed.status, "scan_id": completed.id, "summary": completed.summary_counts}
    finally:
        db.close()
