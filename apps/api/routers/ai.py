"""AI Security Assistant routes with redaction and human patch approval gates."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from apps.api.database import get_db
from apps.api.models import AIRemediation, Finding, Repository, Tenant, User
from apps.api.schemas import AIAnalyzeRequest, AIDecisionRequest
from apps.api.security import get_current_user, record_audit_log, require_roles
from apps.api.services.ai_assistant import (
    RemoteAINotAuthorizedError,
    analyze_finding_with_guardrails,
)

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])


def _serialize_rem(rem: AIRemediation) -> dict[str, object]:
    return {
        "id": rem.id,
        "finding_id": rem.finding_id,
        "provider": rem.provider,
        "model": rem.model,
        "root_cause": rem.root_cause,
        "explanation": rem.explanation,
        "suggested_patch": rem.suggested_patch,
        "confidence": rem.confidence,
        "approval_status": rem.approval_status,
        "approved_by": rem.approved_by,
        "created_at": rem.created_at.isoformat(),
        "approved_at": rem.approved_at.isoformat() if rem.approved_at else None,
    }


@router.get("/remediations")
def list_remediations(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    rows = (
        db.query(AIRemediation)
        .filter(AIRemediation.tenant_id == user.tenant_id)
        .order_by(AIRemediation.created_at.desc())
        .all()
    )
    return {"items": [_serialize_rem(r) for r in rows], "total": len(rows)}


@router.post("/analyze", status_code=status.HTTP_201_CREATED)
def analyze_finding(
    payload: AIAnalyzeRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "security_engineer", "developer")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    finding = (
        db.query(Finding)
        .filter(Finding.id == payload.finding_id, Finding.tenant_id == user.tenant_id)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    repo = db.get(Repository, finding.repository_id)
    tenant = db.get(Tenant, user.tenant_id)
    if not repo or not tenant:
        raise HTTPException(status_code=404, detail="Associated repository or tenant not found.")

    try:
        output = analyze_finding_with_guardrails(
            finding=finding,
            repo=repo,
            tenant=tenant,
            requested_provider=payload.provider,
        )
    except RemoteAINotAuthorizedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"AI provider error: {exc}") from exc

    rem = AIRemediation(
        tenant_id=user.tenant_id,
        finding_id=finding.id,
        provider=output.provider,
        model=output.model,
        root_cause=output.root_cause,
        explanation=output.explanation,
        suggested_patch=output.suggested_patch,
        confidence=output.confidence,
        approval_status="pending_approval",
    )
    db.add(rem)
    db.commit()
    db.refresh(rem)

    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="ai.remediation_generated",
        resource_type="ai_remediation",
        resource_id=rem.id,
        actor=user,
        details={"finding_id": finding.id, "provider": output.provider},
        ip_address=request.client.host if request.client else None,
    )
    return _serialize_rem(rem)


@router.post("/remediations/{rem_id}/decision")
def decide_remediation(
    rem_id: str,
    payload: AIDecisionRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "security_engineer", "developer")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    if payload.decision not in {"approved", "rejected"}:
        raise HTTPException(status_code=400, detail="Decision must be 'approved' or 'rejected'.")

    rem = (
        db.query(AIRemediation)
        .filter(AIRemediation.id == rem_id, AIRemediation.tenant_id == user.tenant_id)
        .first()
    )
    if not rem:
        raise HTTPException(status_code=404, detail="AI remediation record not found.")

    rem.approval_status = payload.decision
    rem.approved_by = user.id
    rem.approved_at = datetime.now(UTC)
    db.commit()
    db.refresh(rem)

    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action=f"ai.remediation_{payload.decision}",
        resource_type="ai_remediation",
        resource_id=rem.id,
        actor=user,
        details={"finding_id": rem.finding_id},
        ip_address=request.client.host if request.client else None,
    )
    return _serialize_rem(rem)
