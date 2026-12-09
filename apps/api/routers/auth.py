"""Authentication, GitHub OAuth status, and user role management routes."""

from __future__ import annotations

import re
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from apps.api.config import get_settings
from apps.api.database import get_db
from apps.api.models import SecurityPolicy, Tenant, User
from apps.api.schemas import LoginRequest, RegisterRequest, RoleUpdateRequest
from apps.api.security import (
    VALID_ROLES,
    create_access_token,
    get_current_user,
    hash_password,
    record_audit_log,
    require_roles,
    verify_password,
)

router = APIRouter(prefix="/api/v1", tags=["auth"])


def _serialize_user(user: User) -> dict[str, object]:
    return {
        "id": user.id,
        "tenant_id": user.tenant_id,
        "email": user.email,
        "username": user.username,
        "role": user.role,
        "auth_provider": user.auth_provider,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat(),
    }


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict[str, object]:
    existing = db.query(User).filter((User.email == payload.email) | (User.username == payload.username)).first()
    if existing:
        raise HTTPException(status_code=409, detail="User with this email or username already exists.")

    slug = re.sub(r"[^a-z0-9-]+", "-", payload.tenant_name.lower()).strip("-") or "shadex-default"
    tenant = db.query(Tenant).filter(Tenant.slug == slug).first()
    is_first_in_tenant = False
    if not tenant:
        tenant = Tenant(name=payload.tenant_name, slug=slug, allow_remote_ai=False)
        db.add(tenant)
        db.commit()
        db.refresh(tenant)
        is_first_in_tenant = True
        db.add(
            SecurityPolicy(
                tenant_id=tenant.id,
                name="Default Defensive Gate",
                description="Block critical findings and exposed secrets.",
                max_critical=0,
                max_high=5,
                block_secrets=True,
                blocked_licenses=["GPL-3.0", "AGPL-3.0"],
            )
        )
        db.commit()
    else:
        user_count = db.query(User).filter(User.tenant_id == tenant.id).count()
        is_first_in_tenant = user_count == 0

    user = User(
        tenant_id=tenant.id,
        email=payload.email.strip().lower(),
        username=payload.username.strip(),
        password_hash=hash_password(payload.password),
        role="admin" if is_first_in_tenant else "developer",
        auth_provider="local",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_access_token(user)
    csrf_token = secrets.token_urlsafe(24)
    response.set_cookie("sg_session", token, httponly=True, samesite="lax")
    response.set_cookie("sg_csrf", csrf_token, httponly=False, samesite="lax")

    record_audit_log(
        db,
        tenant_id=tenant.id,
        action="auth.register",
        resource_type="user",
        resource_id=user.id,
        actor=user,
        ip_address=request.client.host if request.client else None,
    )
    return {"access_token": token, "token_type": "bearer", "user": _serialize_user(user)}


@router.post("/auth/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict[str, object]:
    user = db.query(User).filter(User.email == payload.email.strip().lower()).first()
    if not user or not user.password_hash or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account disabled.")

    token = create_access_token(user)
    csrf_token = secrets.token_urlsafe(24)
    response.set_cookie("sg_session", token, httponly=True, samesite="lax")
    response.set_cookie("sg_csrf", csrf_token, httponly=False, samesite="lax")

    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
        actor=user,
        ip_address=request.client.host if request.client else None,
    )
    return {"access_token": token, "token_type": "bearer", "user": _serialize_user(user)}


@router.post("/auth/logout")
def logout(response: Response) -> dict[str, str]:
    response.delete_cookie("sg_session")
    response.delete_cookie("sg_csrf")
    return {"status": "logged_out"}


@router.get("/auth/me")
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, object]:
    tenant = db.get(Tenant, user.tenant_id)
    return {
        "user": _serialize_user(user),
        "tenant": {
            "id": tenant.id if tenant else user.tenant_id,
            "name": tenant.name if tenant else "ShadeX",
            "allow_remote_ai": tenant.allow_remote_ai if tenant else False,
        },
    }


@router.get("/auth/github/status")
def github_oauth_status() -> dict[str, object]:
    settings = get_settings()
    configured = bool(settings.github_client_id and settings.github_client_secret)
    authorize_url = (
        f"https://github.com/login/oauth/authorize?client_id={settings.github_client_id}"
        f"&redirect_uri={settings.github_redirect_uri}&scope=read:user,user:email"
        if configured
        else None
    )
    return {
        "configured": configured,
        "redirect_uri": settings.github_redirect_uri,
        "authorize_url": authorize_url,
        "permissions_scope": "read:user,user:email (least-privilege)",
    }


@router.get("/users")
def list_users(
    user: User = Depends(require_roles("admin", "security_engineer")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    rows = db.query(User).filter(User.tenant_id == user.tenant_id).order_by(User.created_at.asc()).all()
    return {"items": [_serialize_user(u) for u in rows], "total": len(rows)}


@router.patch("/users/{user_id}/role")
def update_user_role(
    user_id: str,
    payload: RoleUpdateRequest,
    request: Request,
    admin_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    if payload.role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail=f"Invalid role. Allowed: {sorted(VALID_ROLES)}")
    target = db.query(User).filter(User.id == user_id, User.tenant_id == admin_user.tenant_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    target.role = payload.role
    db.commit()
    db.refresh(target)
    record_audit_log(
        db,
        tenant_id=admin_user.tenant_id,
        action="user.role_updated",
        resource_type="user",
        resource_id=target.id,
        actor=admin_user,
        details={"role": payload.role},
        ip_address=request.client.host if request.client else None,
    )
    return {"user": _serialize_user(target)}
