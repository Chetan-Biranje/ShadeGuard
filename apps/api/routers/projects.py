"""Project and authorized repository management routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from shadeguard_adapters.sandbox import PathConfinementError, resolve_authorized_target
from sqlalchemy.orm import Session

from apps.api.config import get_settings
from apps.api.database import get_db
from apps.api.models import Project, Repository, User
from apps.api.schemas import ProjectCreate, RepositoryCreate
from apps.api.security import (
    SSRFBlockedError,
    get_current_user,
    record_audit_log,
    require_roles,
    validate_safe_outbound_url,
)

router = APIRouter(prefix="/api/v1", tags=["projects", "repositories"])


@router.get("/projects")
def list_projects(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    projects = (
        db.query(Project)
        .filter(Project.tenant_id == user.tenant_id)
        .order_by(Project.created_at.desc())
        .all()
    )
    repos = db.query(Repository).filter(Repository.tenant_id == user.tenant_id).all()
    repo_counts: dict[str, int] = {}
    for r in repos:
        if r.project_id:
            repo_counts[r.project_id] = repo_counts.get(r.project_id, 0) + 1

    return {
        "items": [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "criticality": p.criticality,
                "repository_count": repo_counts.get(p.id, 0),
                "created_at": p.created_at.isoformat(),
            }
            for p in projects
        ],
        "total": len(projects),
    }


@router.post("/projects", status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    request: Request,
    user: User = Depends(require_roles("admin", "security_engineer", "developer")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    project = Project(
        tenant_id=user.tenant_id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        criticality=payload.criticality,
    )
    db.add(project)
    db.commit()
    db.refresh(project)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="project.created",
        resource_type="project",
        resource_id=project.id,
        actor=user,
        details={"name": project.name},
        ip_address=request.client.host if request.client else None,
    )
    return {
        "id": project.id,
        "name": project.name,
        "description": project.description,
        "criticality": project.criticality,
        "created_at": project.created_at.isoformat(),
    }


@router.get("/repositories")
def list_repositories(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    repos = (
        db.query(Repository)
        .filter(Repository.tenant_id == user.tenant_id)
        .order_by(Repository.created_at.desc())
        .all()
    )
    return {
        "items": [
            {
                "id": r.id,
                "project_id": r.project_id,
                "name": r.name,
                "source_type": r.source_type,
                "location": r.location,
                "default_branch": r.default_branch,
                "authorized": r.authorized,
                "allow_remote_ai": r.allow_remote_ai,
                "last_scanned_at": r.last_scanned_at.isoformat() if r.last_scanned_at else None,
                "created_at": r.created_at.isoformat(),
            }
            for r in repos
        ],
        "total": len(repos),
    }


@router.post("/repositories", status_code=status.HTTP_201_CREATED)
def create_repository(
    payload: RepositoryCreate,
    request: Request,
    user: User = Depends(require_roles("admin", "security_engineer", "developer")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    if not payload.authorized:
        raise HTTPException(
            status_code=400,
            detail="Only explicitly authorized repositories can be registered in ShadeGuard.",
        )

    settings = get_settings()
    validated_location = payload.location.strip()
    if payload.source_type == "local":
        try:
            resolved = resolve_authorized_target(validated_location, allowed_roots=settings.parsed_scan_roots())
            validated_location = str(resolved)
        except PathConfinementError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    elif payload.source_type == "git":
        try:
            validated_location = validate_safe_outbound_url(
                validated_location, allow_private=settings.allow_private_urls
            )
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=400, detail=f"SSRF validation blocked URL: {exc}") from exc
    else:
        raise HTTPException(status_code=400, detail="source_type must be 'local' or 'git'.")

    repo = Repository(
        tenant_id=user.tenant_id,
        project_id=payload.project_id,
        name=payload.name.strip(),
        source_type=payload.source_type,
        location=validated_location,
        default_branch=payload.default_branch.strip() or "main",
        authorized=True,
        allow_remote_ai=payload.allow_remote_ai,
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)

    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="repository.registered",
        resource_type="repository",
        resource_id=repo.id,
        actor=user,
        details={"source_type": repo.source_type, "location": repo.location},
        ip_address=request.client.host if request.client else None,
    )
    return {
        "id": repo.id,
        "name": repo.name,
        "source_type": repo.source_type,
        "location": repo.location,
        "default_branch": repo.default_branch,
        "authorized": repo.authorized,
        "allow_remote_ai": repo.allow_remote_ai,
        "created_at": repo.created_at.isoformat(),
    }


@router.delete("/repositories/{repo_id}")
def delete_repository(
    repo_id: str,
    request: Request,
    user: User = Depends(require_roles("admin", "security_engineer")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    repo = db.query(Repository).filter(Repository.id == repo_id, Repository.tenant_id == user.tenant_id).first()
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    db.delete(repo)
    db.commit()
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="repository.deleted",
        resource_type="repository",
        resource_id=repo_id,
        actor=user,
        ip_address=request.client.host if request.client else None,
    )
    return {"status": "deleted"}
