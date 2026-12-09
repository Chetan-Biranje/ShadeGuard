"""Scan execution, scan history, and normalized finding triage routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from shadeguard_adapters.models import FindingStatus
from sqlalchemy import or_
from sqlalchemy.orm import Session

from apps.api.config import get_settings
from apps.api.database import get_db
from apps.api.models import Finding, Repository, Scan, User
from apps.api.schemas import FindingStatusUpdate, ScanCreateRequest
from apps.api.security import get_current_user, record_audit_log, require_roles
from apps.api.services.scanner_service import execute_repository_scan

router = APIRouter(prefix="/api/v1", tags=["scans", "findings"])


def _serialize_scan(scan: Scan, repo_name: str | None = None) -> dict[str, object]:
    return {
        "id": scan.id,
        "repository_id": scan.repository_id,
        "repository_name": repo_name,
        "status": scan.status,
        "scanners_used": scan.scanners_used,
        "scanner_statuses": scan.scanner_statuses,
        "summary_counts": scan.summary_counts,
        "regression_delta": scan.regression_delta,
        "policy_passed": scan.policy_passed,
        "policy_reasons": scan.policy_reasons,
        "duration_ms": scan.duration_ms,
        "error_message": scan.error_message,
        "started_at": scan.started_at.isoformat(),
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
    }


def _serialize_finding(f: Finding) -> dict[str, object]:
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "repository_id": f.repository_id,
        "fingerprint": f.fingerprint,
        "category": f.category,
        "scanner": f.scanner,
        "rule_id": f.rule_id,
        "title": f.title,
        "description": f.description,
        "severity": f.severity,
        "status": f.status,
        "file_path": f.file_path,
        "line_start": f.line_start,
        "line_end": f.line_end,
        "cwe_id": f.cwe_id,
        "cve_id": f.cve_id,
        "package_name": f.package_name,
        "package_version": f.package_version,
        "fixed_version": f.fixed_version,
        "redacted_snippet": f.redacted_snippet,
        "remediation": f.remediation,
        "is_regression": f.is_regression,
        "first_seen_at": f.first_seen_at.isoformat(),
    }


@router.post("/scans", status_code=status.HTTP_201_CREATED)
def trigger_scan(
    payload: ScanCreateRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "security_engineer", "developer")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    repo = (
        db.query(Repository)
        .filter(Repository.id == payload.repository_id, Repository.tenant_id == user.tenant_id)
        .first()
    )
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    if not repo.authorized:
        raise HTTPException(status_code=403, detail="Repository is not authorized for scanning.")

    scan = Scan(
        tenant_id=user.tenant_id,
        repository_id=repo.id,
        triggered_by=user.id,
        status="queued",
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    settings = get_settings()
    if settings.celery_enabled:
        from apps.worker.tasks import run_scan_task

        run_scan_task.delay(scan.id, payload.enabled_scanners)
    else:
        scan = execute_repository_scan(db, scan=scan, repo=repo, enabled_scanners=payload.enabled_scanners)

    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="scan.triggered",
        resource_type="scan",
        resource_id=scan.id,
        actor=user,
        details={"repository_id": repo.id, "status": scan.status},
        ip_address=request.client.host if request.client else None,
    )
    return _serialize_scan(scan, repo_name=repo.name)


@router.get("/scans")
def list_scans(
    repository_id: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    q = db.query(Scan).filter(Scan.tenant_id == user.tenant_id)
    if repository_id:
        q = q.filter(Scan.repository_id == repository_id)
    total = q.count()
    scans = q.order_by(Scan.started_at.desc()).offset(offset).limit(limit).all()

    repos = {r.id: r.name for r in db.query(Repository).filter(Repository.tenant_id == user.tenant_id).all()}
    return {
        "items": [_serialize_scan(s, repo_name=repos.get(s.repository_id)) for s in scans],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/scans/{scan_id}")
def get_scan(
    scan_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.tenant_id == user.tenant_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    repo = db.get(Repository, scan.repository_id)
    return _serialize_scan(scan, repo_name=repo.name if repo else None)


@router.get("/findings")
def list_findings(
    category: str | None = None,
    severity: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    repository_id: str | None = None,
    scan_id: str | None = None,
    q: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    query = db.query(Finding).filter(Finding.tenant_id == user.tenant_id)
    if category:
        query = query.filter(Finding.category == category)
    if severity:
        query = query.filter(Finding.severity == severity)
    if status_filter:
        query = query.filter(Finding.status == status_filter)
    if repository_id:
        query = query.filter(Finding.repository_id == repository_id)
    if scan_id:
        query = query.filter(Finding.scan_id == scan_id)
    if q:
        term = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Finding.title.ilike(term),
                Finding.rule_id.ilike(term),
                Finding.file_path.ilike(term),
                Finding.package_name.ilike(term),
            )
        )

    total = query.count()
    items = query.order_by(Finding.first_seen_at.desc()).offset(offset).limit(limit).all()
    return {
        "items": [_serialize_finding(f) for f in items],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.patch("/findings/{finding_id}")
def update_finding_status(
    finding_id: str,
    payload: FindingStatusUpdate,
    request: Request,
    user: User = Depends(require_roles("admin", "security_engineer", "developer")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    allowed = {s.value for s in FindingStatus}
    if payload.status not in allowed:
        raise HTTPException(status_code=400, detail=f"Invalid status. Allowed: {sorted(allowed)}")

    finding = db.query(Finding).filter(Finding.id == finding_id, Finding.tenant_id == user.tenant_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    finding.status = payload.status
    db.commit()
    db.refresh(finding)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="finding.status_updated",
        resource_type="finding",
        resource_id=finding.id,
        actor=user,
        details={"status": payload.status},
        ip_address=request.client.host if request.client else None,
    )
    return _serialize_finding(finding)
