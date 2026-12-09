"""Pydantic request/response schemas for the ShadeGuard REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    username: str = Field(min_length=2, max_length=100)
    password: str = Field(min_length=8, max_length=128)
    tenant_name: str = Field(default="ShadeX Default", min_length=2, max_length=120)


class LoginRequest(BaseModel):
    email: str
    password: str


class UserOut(BaseModel):
    id: str
    tenant_id: str
    email: str
    username: str
    role: str
    auth_provider: str
    is_active: bool
    created_at: datetime


class RoleUpdateRequest(BaseModel):
    role: str


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = ""
    criticality: str = "medium"


class RepositoryCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    project_id: str | None = None
    source_type: str = "local"  # local | git
    location: str = Field(min_length=1, max_length=500)
    default_branch: str = "main"
    authorized: bool = True
    allow_remote_ai: bool = False


class ScanCreateRequest(BaseModel):
    repository_id: str
    enabled_scanners: list[str] | None = None


class FindingStatusUpdate(BaseModel):
    status: str  # open | triaged | false_positive | resolved | accepted_risk


class PolicyCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = ""
    enabled: bool = True
    max_critical: int = 0
    max_high: int = 5
    block_secrets: bool = True
    blocked_licenses: list[str] = Field(default_factory=lambda: ["GPL-3.0", "AGPL-3.0"])


class AIAnalyzeRequest(BaseModel):
    finding_id: str
    provider: str = "auto"  # auto | ollama | cloud | local


class AIDecisionRequest(BaseModel):
    decision: str  # approved | rejected


class IntegrationCreateRequest(BaseModel):
    provider: str
    name: str = Field(min_length=1, max_length=160)
    endpoint_url: str | None = None
    secret: str | None = None
    enabled: bool = True


class SettingsUpdateRequest(BaseModel):
    allow_remote_ai: bool | None = None


class GenericMessage(BaseModel):
    message: str
    data: dict[str, Any] = Field(default_factory=dict)
