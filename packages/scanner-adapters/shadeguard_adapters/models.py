"""Normalized data models and schemas for ShadeGuard scanner adapters."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, computed_field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class FindingCategory(StrEnum):
    SAST = "sast"
    SCA = "sca"
    SECRET = "secret"
    CONTAINER = "container"
    IAC = "iac"
    API = "api"
    LICENSE = "license"


class FindingStatus(StrEnum):
    OPEN = "open"
    TRIAGED = "triaged"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"
    ACCEPTED_RISK = "accepted_risk"


class ScannerMetadata(BaseModel):
    id: str
    name: str
    categories: list[FindingCategory]
    description: str
    external_binary: str | None = None
    license: str = "Apache-2.0"
    homepage: str = "https://shadeguard.chetanbiranje.dev"
    version: str = "0.1.0"


class NormalizedFinding(BaseModel):
    category: FindingCategory
    scanner: str
    rule_id: str
    title: str
    description: str
    severity: Severity
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    cwe_id: str | None = None
    cve_id: str | None = None
    package_name: str | None = None
    package_version: str | None = None
    fixed_version: str | None = None
    redacted_snippet: str | None = None
    remediation: str | None = None
    confidence: str = "high"
    metadata: dict[str, Any] = Field(default_factory=dict)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def fingerprint(self) -> str:
        raw = "|".join(
            [
                self.category.value,
                self.rule_id,
                self.file_path or "",
                str(self.line_start or 0),
                self.package_name or "",
                self.title,
            ]
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


class DependencyComponent(BaseModel):
    name: str
    version: str
    ecosystem: str
    license_id: str | None = None
    purl: str
    file_path: str
    is_direct: bool = True


class ScanConfig(BaseModel):
    enabled_scanners: list[str] | None = None
    include_external: bool = True
    max_file_size_bytes: int = 1_048_576
    timeout_seconds: int = 120
    max_files: int = 5000
    exclude_dirs: list[str] = Field(
        default_factory=lambda: [
            ".git",
            ".venv",
            "venv",
            "node_modules",
            "__pycache__",
            ".next",
            "dist",
            "build",
            ".mypy_cache",
            ".pytest_cache",
            ".ruff_cache",
        ]
    )
    blocked_licenses: list[str] = Field(default_factory=lambda: ["GPL-3.0", "AGPL-3.0"])


class PolicyRule(BaseModel):
    name: str = "default-policy"
    max_critical: int = 0
    max_high: int = 5
    block_secrets: bool = True
    blocked_licenses: list[str] = Field(default_factory=lambda: ["GPL-3.0", "AGPL-3.0"])


class PolicyEvaluation(BaseModel):
    policy_name: str
    passed: bool
    reasons: list[str] = Field(default_factory=list)


class AdapterExecutionResult(BaseModel):
    scanner_id: str
    scanner_name: str
    available: bool
    status: str  # completed | unavailable | failed | skipped
    findings: list[NormalizedFinding] = Field(default_factory=list)
    components: list[DependencyComponent] = Field(default_factory=list)
    duration_ms: int = 0
    error: str | None = None


class AggregatedScanResult(BaseModel):
    target_path: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    duration_ms: int = 0
    findings: list[NormalizedFinding] = Field(default_factory=list)
    components: list[DependencyComponent] = Field(default_factory=list)
    scanner_results: list[AdapterExecutionResult] = Field(default_factory=list)
    policy_evaluation: PolicyEvaluation | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def summary_counts(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        counts["total"] = len(self.findings)
        return counts
