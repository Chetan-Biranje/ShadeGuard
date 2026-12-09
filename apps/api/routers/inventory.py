"""Dependencies, SBOMs, license compliance, and security policy routes."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from apps.api.database import get_db
from apps.api.models import DependencyRecord, Finding, SBOMRecord, SecurityPolicy, User
from apps.api.schemas import PolicyCreateRequest
from apps.api.security import get_current_user, record_audit_log, require_roles

router = APIRouter(prefix="/api/v1", tags=["dependencies", "sbom", "policies"])


@router.get("/dependencies")
def list_dependencies(
    repository_id: str | None = None,
    ecosystem: str | None = None,
    q: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    query = db.query(DependencyRecord).filter(DependencyRecord.tenant_id == user.tenant_id)
    if repository_id:
        query = query.filter(DependencyRecord.repository_id == repository_id)
    if ecosystem:
        query = query.filter(DependencyRecord.ecosystem == ecosystem)
    if q:
        query = query.filter(DependencyRecord.name.ilike(f"%{q.strip()}%"))

    total = query.count()
    items = query.offset(offset).limit(limit).all()
    return {
        "items": [
            {
                "id": d.id,
                "scan_id": d.scan_id,
                "repository_id": d.repository_id,
                "name": d.name,
                "version": d.version,
                "ecosystem": d.ecosystem,
                "license_id": d.license_id or "Unknown",
                "purl": d.purl,
                "file_path": d.file_path,
                "is_direct": d.is_direct,
            }
            for d in items
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/sboms")
def list_sboms(
    repository_id: str | None = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    query = db.query(SBOMRecord).filter(SBOMRecord.tenant_id == user.tenant_id)
    if repository_id:
        query = query.filter(SBOMRecord.repository_id == repository_id)
    rows = query.order_by(SBOMRecord.created_at.desc()).all()
    return {
        "items": [
            {
                "id": s.id,
                "scan_id": s.scan_id,
                "repository_id": s.repository_id,
                "sbom_format": s.sbom_format,
                "spec_version": s.spec_version,
                "component_count": s.component_count,
                "created_at": s.created_at.isoformat(),
            }
            for s in rows
        ],
        "total": len(rows),
    }


@router.get("/sboms/{sbom_id}/download")
def download_sbom(
    sbom_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    rec = db.query(SBOMRecord).filter(SBOMRecord.id == sbom_id, SBOMRecord.tenant_id == user.tenant_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="SBOM record not found.")
    ext = "spdx.json" if rec.sbom_format == "spdx" else "cdx.json"
    return Response(
        content=json.dumps(rec.document_json, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="shadeguard-{rec.id[:8]}.{ext}"'},
    )


@router.get("/licenses/summary")
def license_summary(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    deps = db.query(DependencyRecord).filter(DependencyRecord.tenant_id == user.tenant_id).all()
    counts: dict[str, int] = {}
    for d in deps:
        lic = d.license_id or "Unknown"
        counts[lic] = counts.get(lic, 0) + 1
    violations = (
        db.query(Finding)
        .filter(Finding.tenant_id == user.tenant_id, Finding.category == "license")
        .order_by(Finding.first_seen_at.desc())
        .all()
    )
    return {
        "distribution": [{"license": k, "count": v} for k, v in sorted(counts.items(), key=lambda x: -x[1])],
        "violations": [
            {
                "id": v.id,
                "title": v.title,
                "severity": v.severity,
                "file_path": v.file_path,
                "package_name": v.package_name,
                "status": v.status,
            }
            for v in violations
        ],
    }


@router.get("/policies")
def list_policies(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    rows = (
        db.query(SecurityPolicy)
        .filter(SecurityPolicy.tenant_id == user.tenant_id)
        .order_by(SecurityPolicy.created_at.asc())
        .all()
    )
    return {
        "items": [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "enabled": p.enabled,
                "max_critical": p.max_critical,
                "max_high": p.max_high,
                "block_secrets": p.block_secrets,
                "blocked_licenses": p.blocked_licenses,
                "created_at": p.created_at.isoformat(),
            }
            for p in rows
        ],
        "total": len(rows),
    }


@router.post("/policies", status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: PolicyCreateRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "security_engineer")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    policy = SecurityPolicy(
        tenant_id=user.tenant_id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        enabled=payload.enabled,
        max_critical=payload.max_critical,
        max_high=payload.max_high,
        block_secrets=payload.block_secrets,
        blocked_licenses=payload.blocked_licenses,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="policy.created",
        resource_type="policy",
        resource_id=policy.id,
        actor=user,
        details={"name": policy.name},
        ip_address=request.client.host if request.client else None,
    )
    return {
        "id": policy.id,
        "name": policy.name,
        "enabled": policy.enabled,
        "max_critical": policy.max_critical,
        "max_high": policy.max_high,
        "block_secrets": policy.block_secrets,
        "blocked_licenses": policy.blocked_licenses,
    }
