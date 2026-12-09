"""External security engine adapters (Semgrep, Trivy, Gitleaks, Syft, Grype, OSV-Scanner, Checkov)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from shadeguard_adapters.base import ScannerAdapter
from shadeguard_adapters.models import (
    DependencyComponent,
    FindingCategory,
    NormalizedFinding,
    ScanConfig,
    ScannerMetadata,
    Severity,
)
from shadeguard_adapters.redaction import mask_secret, redact_text
from shadeguard_adapters.sandbox import SandboxedRunner


def _map_severity(raw: str | None) -> Severity:
    val = (raw or "medium").strip().lower()
    if val in {"critical", "error"}:
        return Severity.CRITICAL if val == "critical" else Severity.HIGH
    if val == "high":
        return Severity.HIGH
    if val in {"medium", "warning", "warn"}:
        return Severity.MEDIUM
    if val in {"low", "note"}:
        return Severity.LOW
    return Severity.INFO


class SemgrepAdapter(ScannerAdapter):
    """Adapter for Semgrep SAST engine (LGPL-2.1, invoked as external CLI)."""

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id="semgrep",
            name="Semgrep SAST",
            categories=[FindingCategory.SAST],
            description="Static analysis via external Semgrep CLI (--json).",
            external_binary="semgrep",
            license="LGPL-2.1 (external binary)",
            homepage="https://semgrep.dev",
        )

    def is_available(self) -> bool:
        return SandboxedRunner.which("semgrep") is not None

    def scan(
        self, target_path: Path, config: ScanConfig
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        res = SandboxedRunner.run(
            ["semgrep", "scan", "--config", "auto", "--json", "--quiet", str(target_path)],
            cwd=target_path if target_path.is_dir() else target_path.parent,
            timeout_seconds=config.timeout_seconds,
        )
        if not res.stdout.strip():
            return [], []
        return self.parse_output(res.stdout), []

    @staticmethod
    def parse_output(raw_json: str) -> list[NormalizedFinding]:
        data = json.loads(raw_json)
        findings: list[NormalizedFinding] = []
        for item in data.get("results", []):
            extra = item.get("extra") or {}
            meta = extra.get("metadata") or {}
            cwes = meta.get("cwe") or []
            cwe_id = cwes[0].split(":")[0] if isinstance(cwes, list) and cwes else None
            findings.append(
                NormalizedFinding(
                    category=FindingCategory.SAST,
                    scanner="semgrep",
                    rule_id=str(item.get("check_id", "semgrep.rule")),
                    title=str(extra.get("message", "Semgrep finding"))[:180],
                    description=str(extra.get("message", "")),
                    severity=_map_severity(extra.get("severity")),
                    file_path=item.get("path"),
                    line_start=(item.get("start") or {}).get("line"),
                    line_end=(item.get("end") or {}).get("line"),
                    cwe_id=cwe_id,
                    redacted_snippet=redact_text(str(extra.get("lines", ""))),
                    remediation=meta.get("fix") or "Review rule guidance and apply secure coding fix.",
                )
            )
        return findings


class TrivyAdapter(ScannerAdapter):
    """Adapter for Aqua Trivy (Apache-2.0, filesystem/config/vulnerability scanner)."""

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id="trivy",
            name="Trivy FS & Misconfig",
            categories=[FindingCategory.SCA, FindingCategory.CONTAINER, FindingCategory.IAC],
            description="Vulnerability, misconfiguration, and license scanning via Trivy CLI.",
            external_binary="trivy",
            license="Apache-2.0",
            homepage="https://trivy.dev",
        )

    def is_available(self) -> bool:
        return SandboxedRunner.which("trivy") is not None

    def scan(
        self, target_path: Path, config: ScanConfig
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        res = SandboxedRunner.run(
            ["trivy", "fs", "--format", "json", "--quiet", str(target_path)],
            cwd=target_path if target_path.is_dir() else target_path.parent,
            timeout_seconds=config.timeout_seconds,
        )
        if not res.stdout.strip():
            return [], []
        return self.parse_output(res.stdout), []

    @staticmethod
    def parse_output(raw_json: str) -> list[NormalizedFinding]:
        data = json.loads(raw_json)
        findings: list[NormalizedFinding] = []
        for result in data.get("Results", []):
            target = result.get("Target")
            for vuln in result.get("Vulnerabilities") or []:
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.SCA,
                        scanner="trivy",
                        rule_id=str(vuln.get("VulnerabilityID", "TRIVY-VULN")),
                        title=str(vuln.get("Title") or vuln.get("VulnerabilityID") or "Package vulnerability"),
                        description=str(vuln.get("Description", "")),
                        severity=_map_severity(vuln.get("Severity")),
                        file_path=target,
                        cve_id=vuln.get("VulnerabilityID"),
                        package_name=vuln.get("PkgName"),
                        package_version=vuln.get("InstalledVersion"),
                        fixed_version=vuln.get("FixedVersion"),
                        remediation=f"Upgrade {vuln.get('PkgName')} to {vuln.get('FixedVersion')}"
                        if vuln.get("FixedVersion")
                        else "Monitor upstream advisory for patch.",
                    )
                )
            for misconf in result.get("Misconfigurations") or []:
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.IAC,
                        scanner="trivy",
                        rule_id=str(misconf.get("ID", "TRIVY-MISCONF")),
                        title=str(misconf.get("Title", "Configuration issue")),
                        description=str(misconf.get("Description", "")),
                        severity=_map_severity(misconf.get("Severity")),
                        file_path=target,
                        line_start=(misconf.get("CauseMetadata") or {}).get("StartLine"),
                        remediation=misconf.get("Resolution"),
                    )
                )
        return findings


class GitleaksAdapter(ScannerAdapter):
    """Adapter for Gitleaks secret detector (MIT)."""

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id="gitleaks",
            name="Gitleaks Secret Scanner",
            categories=[FindingCategory.SECRET],
            description="Detects secrets in workspaces and git history via Gitleaks CLI.",
            external_binary="gitleaks",
            license="MIT",
            homepage="https://gitleaks.io",
        )

    def is_available(self) -> bool:
        return SandboxedRunner.which("gitleaks") is not None

    def scan(
        self, target_path: Path, config: ScanConfig
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        res = SandboxedRunner.run(
            [
                "gitleaks",
                "detect",
                "--source",
                str(target_path),
                "--no-git",
                "--report-format",
                "json",
                "--report-path",
                "-",
            ],
            cwd=target_path if target_path.is_dir() else target_path.parent,
            timeout_seconds=config.timeout_seconds,
        )
        if not res.stdout.strip():
            return [], []
        return self.parse_output(res.stdout), []

    @staticmethod
    def parse_output(raw_json: str) -> list[NormalizedFinding]:
        data = json.loads(raw_json)
        if not isinstance(data, list):
            return []
        findings: list[NormalizedFinding] = []
        for item in data:
            secret_val = str(item.get("Secret", ""))
            findings.append(
                NormalizedFinding(
                    category=FindingCategory.SECRET,
                    scanner="gitleaks",
                    rule_id=str(item.get("RuleID", "gitleaks-rule")),
                    title=str(item.get("Description", "Secret detected")),
                    description=(
                        f"Gitleaks detected secret "
                        f"({mask_secret(secret_val) if secret_val else '***REDACTED***'})."
                    ),
                    severity=Severity.CRITICAL,
                    file_path=item.get("File"),
                    line_start=item.get("StartLine"),
                    line_end=item.get("EndLine"),
                    cwe_id="CWE-798",
                    redacted_snippet=redact_text(str(item.get("Match", ""))),
                    remediation="Revoke the exposed credential and purge it from repository history.",
                )
            )
        return findings


class SyftAdapter(ScannerAdapter):
    """Adapter for Anchore Syft SBOM generator (Apache-2.0)."""

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id="syft",
            name="Syft SBOM Extractor",
            categories=[FindingCategory.SCA],
            description="Generates normalized software component inventory via Syft CLI.",
            external_binary="syft",
            license="Apache-2.0",
            homepage="https://github.com/anchore/syft",
        )

    def is_available(self) -> bool:
        return SandboxedRunner.which("syft") is not None

    def scan(
        self, target_path: Path, config: ScanConfig
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        res = SandboxedRunner.run(
            ["syft", str(target_path), "-o", "syft-json"],
            cwd=target_path if target_path.is_dir() else target_path.parent,
            timeout_seconds=config.timeout_seconds,
        )
        if not res.stdout.strip():
            return [], []
        return [], self.parse_output(res.stdout)

    @staticmethod
    def parse_output(raw_json: str) -> list[DependencyComponent]:
        data = json.loads(raw_json)
        components: list[DependencyComponent] = []
        for art in data.get("artifacts", []):
            name = str(art.get("name", ""))
            ver = str(art.get("version", ""))
            eco = str(art.get("type", "generic"))
            purl = str(art.get("purl") or f"pkg:{eco}/{name}@{ver}")
            licenses = art.get("licenses") or []
            lic_id = licenses[0].get("value") if licenses and isinstance(licenses[0], dict) else None
            locs = art.get("locations") or []
            fpath = locs[0].get("path", "") if locs and isinstance(locs[0], dict) else ""
            components.append(
                DependencyComponent(
                    name=name,
                    version=ver,
                    ecosystem=eco,
                    license_id=lic_id,
                    purl=purl,
                    file_path=fpath,
                )
            )
        return components


class GrypeAdapter(ScannerAdapter):
    """Adapter for Anchore Grype vulnerability scanner (Apache-2.0)."""

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id="grype",
            name="Grype Vulnerability Scanner",
            categories=[FindingCategory.SCA, FindingCategory.CONTAINER],
            description="Dependency & container vulnerability analysis via Grype CLI.",
            external_binary="grype",
            license="Apache-2.0",
            homepage="https://github.com/anchore/grype",
        )

    def is_available(self) -> bool:
        return SandboxedRunner.which("grype") is not None

    def scan(
        self, target_path: Path, config: ScanConfig
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        res = SandboxedRunner.run(
            ["grype", f"dir:{target_path}", "-o", "json"],
            cwd=target_path if target_path.is_dir() else target_path.parent,
            timeout_seconds=config.timeout_seconds,
        )
        if not res.stdout.strip():
            return [], []
        return self.parse_output(res.stdout), []

    @staticmethod
    def parse_output(raw_json: str) -> list[NormalizedFinding]:
        data = json.loads(raw_json)
        findings: list[NormalizedFinding] = []
        for match in data.get("matches", []):
            vuln = match.get("vulnerability") or {}
            art = match.get("artifact") or {}
            fix_versions = (vuln.get("fix") or {}).get("versions") or []
            findings.append(
                NormalizedFinding(
                    category=FindingCategory.SCA,
                    scanner="grype",
                    rule_id=str(vuln.get("id", "GRYPE-VULN")),
                    title=f"{art.get('name')}@{art.get('version')} affected by {vuln.get('id')}",
                    description=str(vuln.get("description", "")),
                    severity=_map_severity(vuln.get("severity")),
                    cve_id=vuln.get("id"),
                    package_name=art.get("name"),
                    package_version=art.get("version"),
                    fixed_version=fix_versions[0] if fix_versions else None,
                )
            )
        return findings


class OSVScannerAdapter(ScannerAdapter):
    """Adapter for Google OSV-Scanner (Apache-2.0)."""

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id="osv-scanner",
            name="OSV-Scanner",
            categories=[FindingCategory.SCA],
            description="Open Source Vulnerabilities (OSV) dependency scanning via osv-scanner CLI.",
            external_binary="osv-scanner",
            license="Apache-2.0",
            homepage="https://google.github.io/osv-scanner/",
        )

    def is_available(self) -> bool:
        return SandboxedRunner.which("osv-scanner") is not None

    def scan(
        self, target_path: Path, config: ScanConfig
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        res = SandboxedRunner.run(
            ["osv-scanner", "--format", "json", "-r", str(target_path)],
            cwd=target_path if target_path.is_dir() else target_path.parent,
            timeout_seconds=config.timeout_seconds,
        )
        if not res.stdout.strip():
            return [], []
        return self.parse_output(res.stdout), []

    @staticmethod
    def parse_output(raw_json: str) -> list[NormalizedFinding]:
        data: dict[str, Any] = json.loads(raw_json)
        findings: list[NormalizedFinding] = []
        for result in data.get("results", []):
            source_path = (result.get("source") or {}).get("path")
            for pkg_entry in result.get("packages", []):
                pkg = pkg_entry.get("package") or {}
                for vuln in pkg_entry.get("vulnerabilities", []):
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.SCA,
                            scanner="osv-scanner",
                            rule_id=str(vuln.get("id", "OSV-VULN")),
                            title=str(vuln.get("summary") or f"{pkg.get('name')} vulnerability {vuln.get('id')}"),
                            description=str(vuln.get("details", "")),
                            severity=Severity.HIGH,
                            file_path=source_path,
                            cve_id=vuln.get("id"),
                            package_name=pkg.get("name"),
                            package_version=pkg.get("version"),
                        )
                    )
        return findings


class CheckovAdapter(ScannerAdapter):
    """Adapter for Checkov IaC scanner (Apache-2.0)."""

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id="checkov",
            name="Checkov IaC",
            categories=[FindingCategory.IAC, FindingCategory.CONTAINER],
            description="Infrastructure-as-Code & Kubernetes policy scanning via Checkov CLI.",
            external_binary="checkov",
            license="Apache-2.0",
            homepage="https://www.checkov.io",
        )

    def is_available(self) -> bool:
        return SandboxedRunner.which("checkov") is not None

    def scan(
        self, target_path: Path, config: ScanConfig
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        res = SandboxedRunner.run(
            ["checkov", "-d", str(target_path), "-o", "json", "--quiet"],
            cwd=target_path if target_path.is_dir() else target_path.parent,
            timeout_seconds=config.timeout_seconds,
        )
        if not res.stdout.strip():
            return [], []
        return self.parse_output(res.stdout), []

    @staticmethod
    def parse_output(raw_json: str) -> list[NormalizedFinding]:
        data = json.loads(raw_json)
        blocks = data if isinstance(data, list) else [data]
        findings: list[NormalizedFinding] = []
        for block in blocks:
            results = (block.get("results") or {}) if isinstance(block, dict) else {}
            for check in results.get("failed_checks", []):
                line_range = check.get("file_line_range") or [1, 1]
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.IAC,
                        scanner="checkov",
                        rule_id=str(check.get("check_id", "CKV_UNKNOWN")),
                        title=str(check.get("check_name", "Checkov policy failure")),
                        description=f"Checkov rule {check.get('check_id')} failed on {check.get('resource')}.",
                        severity=_map_severity(check.get("severity")),
                        file_path=check.get("file_path"),
                        line_start=line_range[0] if line_range else 1,
                        line_end=line_range[1] if len(line_range) > 1 else None,
                        remediation=check.get("guideline"),
                    )
                )
        return findings
