"""Security primitives: scrypt passwords, JWT auth, Fernet encryption, RBAC, SSRF, CSRF, rate limit."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
import socket
import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import jwt
from cryptography.fernet import Fernet
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

from apps.api.config import get_settings
from apps.api.database import get_db
from apps.api.models import AuditLog, User

bearer_scheme = HTTPBearer(auto_error=False)

VALID_ROLES = {"admin", "security_engineer", "developer", "viewer"}


class SSRFBlockedError(ValueError):
    """Raised when an outbound URL resolves to a blocked internal/unsafe address."""


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
    return f"scrypt${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_hex, hash_hex = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def create_access_token(user: User) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": user.id,
        "tenant_id": user.tenant_id,
        "role": user.role,
        "email": user.email,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.access_token_expire_minutes)).timestamp()),
    }
    return str(jwt.encode(payload, settings.secret_key, algorithm="HS256"))


def encrypt_secret(plaintext: str) -> str:
    fernet = Fernet(get_settings().fernet_key_bytes())
    return fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    fernet = Fernet(get_settings().fernet_key_bytes())
    return fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def validate_safe_outbound_url(url: str, allow_private: bool = False) -> str:
    """Validate URL scheme and resolved IP addresses to prevent SSRF."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise SSRFBlockedError("Only valid http:// or https:// URLs are allowed.")
    host = parsed.hostname.lower()
    if not allow_private and host in {"localhost", "localhost.localdomain"}:
        raise SSRFBlockedError("Loopback hostnames are blocked by SSRF policy.")

    try:
        addr_infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"Unable to resolve host '{host}'.") from exc

    for info in addr_infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        if not allow_private and (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise SSRFBlockedError(f"Resolved IP {ip_str} is disallowed by SSRF policy.")
    return url.strip()


def record_audit_log(
    db: Session,
    *,
    tenant_id: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    actor: User | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> None:
    entry = AuditLog(
        tenant_id=tenant_id,
        actor_id=actor.id if actor else None,
        actor_email=actor.email if actor else None,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details_json=details or {},
        ip_address=ip_address,
    )
    db.add(entry)
    db.commit()


def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    token = creds.credentials if creds else request.cookies.get("sg_session")
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
        user_id = str(payload["sub"])
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token.") from exc

    user = db.get(User, user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Inactive or missing user.")
    return user


def require_roles(*allowed_roles: str):
    def _checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' lacks permission for this action.",
            )
        return user

    return _checker


class RateLimiterMiddleware(BaseHTTPMiddleware):
    """Sliding-window per-client IP rate limiter."""

    def __init__(self, app: Any, max_requests_per_minute: int = 240) -> None:
        super().__init__(app)
        self.max_requests = max_requests_per_minute
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        bucket = self._hits[client_ip]
        while bucket and now - bucket[0] > 60.0:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded."})
        bucket.append(now)
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attaches defensive HTTP security headers and cookie CSRF check on mutations."""

    UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
    CSRF_EXEMPT_PATHS = {"/api/v1/auth/login", "/api/v1/auth/register"}

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        # Enforce double-submit CSRF token when cookie auth is used without Bearer header
        if request.method in self.UNSAFE_METHODS and request.url.path not in self.CSRF_EXEMPT_PATHS:
            has_bearer = request.headers.get("Authorization", "").startswith("Bearer ")
            has_session_cookie = "sg_session" in request.cookies
            if has_session_cookie and not has_bearer:
                cookie_csrf = request.cookies.get("sg_csrf", "")
                header_csrf = request.headers.get("X-CSRF-Token", "")
                if not cookie_csrf or not hmac.compare_digest(cookie_csrf, header_csrf):
                    return JSONResponse(status_code=403, content={"detail": "CSRF token validation failed."})

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return response
