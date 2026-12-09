"""Overview metrics, report exports, notifications, integrations, audit logs, settings, and scanner caps."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from shadeguard_adapters import (
    AggregatedScanResult,
    DependencyComponent,
    FindingCategory,
    NormalizedFinding,
    ScannerRegistry,
    Severity,
    export_html,
    export_json,
    export_pdf,
    export_sarif,
)
from sqlalchemy.orm import Session

from apps.api.config import get_settings
from apps.api.database import get_db
from apps.api.models import (
    AuditLog,
    DependencyRecord,
    Finding,
    Integration,
    Notification,
    Project,
    Repository,
    Scan,
    Tenant,
    User,
)
from apps.api.schemas import IntegrationCreateRequest, SettingsUpdateRequest
from apps.api.security import (
    SSRFBlockedError,
    encrypt_secret,
    get_current_user,
    record_audit_log,
    require_roles,
    validate_safe_outbound_url,
)

router = APIRouter(prefix="/api/v1", tags=["operations"])


@router.get("/scanners")
def list_scanners(user: User = Depends(get_current_user)) -> dict[str, object]:
    registry = ScannerRegistry()
    caps = registry.list_capabilities()
    return {"items": caps, "total": len(caps)}


@router.get("/overview")
def security_overview(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    findings = db.query(Finding).filter(Finding.tenant_id == user.tenant_id).all()
    open_findings = [f for f in findings if f.status == "open"]

    by_severity = {sev.value: 0 for sev in Severity}
    by_category = {cat.value: 0 for cat in FindingCategory}
    for f in open_findings:
        if f.severity in by_severity:
            by_severity[f.severity] += 1
        if f.category in by_category:
            by_category[f.category] += 1

    projects_count = db.query(Project).filter(Project.tenant_id == user.tenant_id).count()
    repos_count = db.query(Repository).filter(Repository.tenant_id == user.tenant_id).count()
    scans = (
        db.query(Scan)
        .filter(Scan.tenant_id == user.tenant_id)
        .order_by(Scan.started_at.desc())
        .limit(10)
        .all()
    )
    deps_count = db.query(DependencyRecord).filter(DependencyRecord.tenant_id == user.tenant_id).count()

    return {
        "counts": {
            "projects": projects_count,
            "repositories": repos_count,
            "scans": db.query(Scan).filter(Scan.tenant_id == user.tenant_id).count(),
            "open_findings": len(open_findings),
            "total_findings": len(findings),
            "dependencies": deps_count,
            "secrets_exposed": by_category["secret"],
        },
        "by_severity": by_severity,
        "by_category": by_category,
        "recent_scans": [
            {
                "id": s.id,
                "repository_id": s.repository_id,
                "status": s.status,
                "policy_passed": s.policy_passed,
                "summary_counts": s.summary_counts,
                "started_at": s.started_at.isoformat(),
            }
            for s in scans
        ],
    }


@router.get("/reports/export")
def export_scan_report(
    scan_id: str,
    report_format: str = Query(default="json", alias="format"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.tenant_id == user.tenant_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    repo = db.get(Repository, scan.repository_id)
    findings_rows = db.query(Finding).filter(Finding.scan_id == scan.id).all()
    deps_rows = db.query(DependencyRecord).filter(DependencyRecord.scan_id == scan.id).all()

    agg = AggregatedScanResult(
        target_path=repo.location if repo else scan.repository_id,
        duration_ms=scan.duration_ms or 0,
        findings=[
            NormalizedFinding(
                category=FindingCategory(f.category),
                scanner=f.scanner,
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                severity=Severity(f.severity),
                file_path=f.file_path,
                line_start=f.line_start,
                line_end=f.line_end,
                cwe_id=f.cwe_id,
                cve_id=f.cve_id,
                package_name=f.package_name,
                package_version=f.package_version,
                fixed_version=f.fixed_version,
                redacted_snippet=f.redacted_snippet,
                remediation=f.remediation,
            )
            for f in findings_rows
        ],
        components=[
            DependencyComponent(
                name=d.name,
                version=d.version,
                ecosystem=d.ecosystem,
                license_id=d.license_id,
                purl=d.purl,
                file_path=d.file_path,
                is_direct=d.is_direct,
            )
            for d in deps_rows
        ],
    )

    fmt = report_format.lower()
    if fmt == "json":
        return Response(
            content=export_json(agg),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="shadeguard-{scan.id[:8]}.json"'},
        )
    if fmt == "sarif":
        return Response(
            content=export_sarif(agg),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="shadeguard-{scan.id[:8]}.sarif"'},
        )
    if fmt == "html":
        return Response(
            content=export_html(agg),
            media_type="text/html",
            headers={"Content-Disposition": f'attachment; filename="shadeguard-{scan.id[:8]}.html"'},
        )
    if fmt == "pdf":
        return Response(
            content=export_pdf(agg),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="shadeguard-{scan.id[:8]}.pdf"'},
        )
    raise HTTPException(status_code=400, detail="Unsupported format. Choose json, sarif, html, or pdf.")


@router.get("/notifications")
def list_notifications(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    rows = (
        db.query(Notification)
        .filter(Notification.tenant_id == user.tenant_id)
        .order_by(Notification.created_at.desc())
        .limit(50)
        .all()
    )
    return {
        "items": [
            {
                "id": n.id,
                "severity": n.severity,
                "title": n.title,
                "message": n.message,
                "is_read": n.is_read,
                "created_at": n.created_at.isoformat(),
            }
            for n in rows
        ],
        "total": len(rows),
    }


@router.post("/notifications/{notif_id}/read")
def mark_notification_read(
    notif_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    notif = (
        db.query(Notification)
        .filter(Notification.id == notif_id, Notification.tenant_id == user.tenant_id)
        .first()
    )
    if not notif:
        raise HTTPException(status_code=404, detail="Notification not found.")
    notif.is_read = True
    db.commit()
    return {"status": "read"}


@router.get("/integrations")
def list_integrations(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    rows = (
        db.query(Integration)
        .filter(Integration.tenant_id == user.tenant_id)
        .order_by(Integration.created_at.desc())
        .all()
    )
    return {
        "items": [
            {
                "id": i.id,
                "provider": i.provider,
                "name": i.name,
                "endpoint_url": i.endpoint_url,
                "has_secret": bool(i.encrypted_secret),
                "enabled": i.enabled,
                "created_at": i.created_at.isoformat(),
            }
            for i in rows
        ],
        "total": len(rows),
    }


@router.post("/integrations", status_code=status.HTTP_201_CREATED)
def create_integration(
    payload: IntegrationCreateRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "security_engineer")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    settings = get_settings()
    endpoint = payload.endpoint_url.strip() if payload.endpoint_url else None
    if endpoint:
        try:
            endpoint = validate_safe_outbound_url(endpoint, allow_private=settings.allow_private_urls)
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=400, detail=f"Endpoint blocked by SSRF guard: {exc}") from exc

    encrypted = encrypt_secret(payload.secret) if payload.secret else None
    item = Integration(
        tenant_id=user.tenant_id,
        provider=payload.provider.strip().lower(),
        name=payload.name.strip(),
        endpoint_url=endpoint,
        encrypted_secret=encrypted,
        enabled=payload.enabled,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="integration.created",
        resource_type="integration",
        resource_id=item.id,
        actor=user,
        details={"provider": item.provider, "name": item.name},
        ip_address=request.client.host if request.client else None,
    )
    return {
        "id": item.id,
        "provider": item.provider,
        "name": item.name,
        "endpoint_url": item.endpoint_url,
        "has_secret": bool(item.encrypted_secret),
        "enabled": item.enabled,
    }


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_roles("admin", "security_engineer")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    q = db.query(AuditLog).filter(AuditLog.tenant_id == user.tenant_id)
    total = q.count()
    rows = q.order_by(AuditLog.created_at.desc()).offset(offset).limit(limit).all()
    return {
        "items": [
            {
                "id": a.id,
                "actor_email": a.actor_email,
                "action": a.action,
                "resource_type": a.resource_type,
                "resource_id": a.resource_id,
                "details": a.details_json,
                "ip_address": a.ip_address,
                "created_at": a.created_at.isoformat(),
            }
            for a in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/settings")
def get_tenant_settings(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    settings = get_settings()
    tenant = db.get(Tenant, user.tenant_id)
    return {
        "tenant_name": tenant.name if tenant else "ShadeX",
        "allow_remote_ai": tenant.allow_remote_ai if tenant else False,
        "allowed_scan_roots": [str(p) for p in settings.parsed_scan_roots()],
        "ollama_base_url": settings.ollama_base_url,
        "ollama_model": settings.ollama_model,
        "celery_enabled": settings.celery_enabled,
        "rate_limit_per_minute": settings.rate_limit_per_minute,
    }


@router.patch("/settings")
def update_tenant_settings(
    payload: SettingsUpdateRequest,
    request: Request,
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    tenant = db.get(Tenant, user.tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    if payload.allow_remote_ai is not None:
        tenant.allow_remote_ai = payload.allow_remote_ai
    db.commit()
    db.refresh(tenant)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="settings.updated",
        resource_type="tenant",
        resource_id=tenant.id,
        actor=user,
        details={"allow_remote_ai": tenant.allow_remote_ai},
        ip_address=request.client.host if request.client else None,
    )
    return {"allow_remote_ai": tenant.allow_remote_ai}
