"""ShadeGuard Scanner Plugin SDK and typed REST API client."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from shadeguard_adapters.base import ScannerAdapter, iter_workspace_files
from shadeguard_adapters.models import (
    DependencyComponent,
    FindingCategory,
    NormalizedFinding,
    ScanConfig,
    ScannerMetadata,
    Severity,
)
from shadeguard_adapters.redaction import redact_text
from shadeguard_adapters.registry import ScannerRegistry


@dataclass(frozen=True)
class PatternRule:
    """Declarative regex rule for contributor scanner plugins."""

    rule_id: str
    title: str
    description: str
    pattern: str
    severity: Severity
    category: FindingCategory = FindingCategory.SAST
    file_extensions: tuple[str, ...] = (".py", ".js", ".ts")
    cwe_id: str | None = None
    remediation: str | None = None


class PatternScannerPlugin(ScannerAdapter):
    """Convenience base class allowing contributors to build custom regex-based scanners quickly."""

    def __init__(
        self,
        plugin_id: str,
        name: str,
        description: str,
        rules: list[PatternRule],
        categories: list[FindingCategory] | None = None,
    ) -> None:
        self._id = plugin_id
        self._name = name
        self._description = description
        self._rules = [(rule, re.compile(rule.pattern)) for rule in rules]
        self._categories = categories or sorted({r.category for r in rules}, key=lambda c: c.value)

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id=self._id,
            name=self._name,
            categories=self._categories or [FindingCategory.SAST],
            description=self._description,
            external_binary=None,
            license="Apache-2.0",
        )

    def is_available(self) -> bool:
        return True

    def scan(
        self,
        target_path: Path,
        config: ScanConfig,
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        findings: list[NormalizedFinding] = []
        for fpath in iter_workspace_files(target_path, config):
            try:
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = fpath.name if target_path.is_file() else fpath.relative_to(target_path).as_posix()
            suffix = fpath.suffix.lower()
            for rule, compiled in self._rules:
                if rule.file_extensions and suffix not in rule.file_extensions:
                    continue
                for idx, line in enumerate(text.splitlines(), start=1):
                    if compiled.search(line):
                        findings.append(
                            NormalizedFinding(
                                category=rule.category,
                                scanner=self._id,
                                rule_id=rule.rule_id,
                                title=rule.title,
                                description=rule.description,
                                severity=rule.severity,
                                file_path=rel,
                                line_start=idx,
                                cwe_id=rule.cwe_id,
                                redacted_snippet=redact_text(line.strip()),
                                remediation=rule.remediation,
                            )
                        )
        return findings, []


def register_plugin(registry: ScannerRegistry, adapter: ScannerAdapter) -> ScannerRegistry:
    """Register a custom ScannerAdapter into an active ScannerRegistry."""
    registry.register(adapter)
    return registry


class ShadeGuardClient:
    """Typed REST API client for interacting with a ShadeGuard server."""

    def __init__(self, base_url: str, token: str | None = None, timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def health(self) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(f"{self.base_url}/health", headers=self._headers())
            resp.raise_for_status()
            return dict(resp.json())

    def login(self, email: str, password: str) -> str:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/api/v1/auth/login",
                json={"email": email, "password": password},
            )
            resp.raise_for_status()
            data = resp.json()
            self.token = str(data["access_token"])
            return self.token

    def trigger_scan(self, repository_id: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/api/v1/scans",
                headers=self._headers(),
                json={"repository_id": repository_id},
            )
            resp.raise_for_status()
            return dict(resp.json())

    def list_findings(self, severity: str | None = None, category: str | None = None) -> dict[str, Any]:
        params: dict[str, str] = {}
        if severity:
            params["severity"] = severity
        if category:
            params["category"] = category
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(
                f"{self.base_url}/api/v1/findings",
                headers=self._headers(),
                params=params,
            )
            resp.raise_for_status()
            return dict(resp.json())


__all__ = [
    "PatternRule",
    "PatternScannerPlugin",
    "ShadeGuardClient",
    "register_plugin",
]
