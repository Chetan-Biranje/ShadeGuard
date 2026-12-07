"""Scanner adapter contract and local engine integrations."""

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Protocol

from .runner import ScanError

SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass(frozen=True)
class Finding:
    engine: str
    category: str
    rule_id: str
    severity: str
    path: str
    line: int | None = None
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    fingerprint: str = field(init=False)

    def __post_init__(self) -> None:
        identity = (
            self.engine,
            self.category,
            self.rule_id,
            self.path,
            self.line,
            self.package,
        )
        digest = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
        object.__setattr__(self, "fingerprint", digest)


class Adapter(Protocol):
    executable: str
    accepted: tuple[int, ...]

    def command(self, snapshot: Path, work: Path, cache: Path | None) -> list[str]: ...
    def normalize(self, report: Any, snapshot: Path) -> list[Finding]: ...


def safe_identifier(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9@._:+/ ,()~!<>=*-]{1,240}", value):
        return "[redacted]"
    return value


def relative_path(value: str, snapshot: Path) -> str:
    path = PurePosixPath(value)
    if path.is_absolute():
        path = path.relative_to(snapshot)
    if not path.parts or ".." in path.parts:
        raise ValueError("unexpected scanner path")
    return "[redacted]" if any(ord(char) < 32 for char in str(path)) else str(path)


def positive_line(value: Any) -> int:
    if type(value) is not int or value < 1:
        raise ValueError("invalid line")
    return value


def records(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
        raise ValueError("expected result array")
    return value


class Semgrep:
    executable = "semgrep"
    accepted: tuple[int, ...] = (0,)

    def command(self, snapshot: Path, work: Path, cache: Path | None) -> list[str]:
        rules = Path(__file__).with_name("rules.yml")
        return [
            "scan",
            "--json",
            "--strict",
            "--metrics=off",
            "--disable-version-check",
            "--no-rewrite-rule-ids",
            "--no-git-ignore",
            "--disable-nosem",
            "--jobs=1",
            "--config",
            str(rules),
            str(snapshot),
        ]

    def normalize(self, report: Any, snapshot: Path) -> list[Finding]:
        if records(report["errors"]):
            raise ScanError("Semgrep reported scan errors")
        levels = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
        return [
            Finding(
                self.executable,
                "sast",
                safe_identifier(row["check_id"]),
                levels.get(row["extra"]["severity"], "UNKNOWN"),
                relative_path(row["path"], snapshot),
                positive_line(row["start"]["line"]),
            )
            for row in records(report["results"])
        ]


class Gitleaks:
    executable = "gitleaks"
    accepted: tuple[int, ...] = (0, 42)

    def command(self, snapshot: Path, work: Path, cache: Path | None) -> list[str]:
        config = work / "gitleaks.toml"
        config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
        ignore = work / "gitleaksignore"
        ignore.touch()
        return [
            "dir",
            "--config",
            str(config),
            "--gitleaks-ignore-path",
            str(ignore),
            "--redact=100",
            "--ignore-gitleaks-allow",
            "--exit-code=42",
            "--report-format=json",
            "--report-path=-",
            "--no-banner",
            str(snapshot),
        ]

    def normalize(self, report: Any, snapshot: Path) -> list[Finding]:
        return [
            Finding(
                self.executable,
                "secret",
                safe_identifier(row["RuleID"]),
                "HIGH",
                relative_path(row["File"], snapshot),
                positive_line(row["StartLine"]),
            )
            for row in records([] if report is None else report)
        ]


class Trivy:
    executable = "trivy"
    accepted: tuple[int, ...] = (0,)

    def command(self, snapshot: Path, work: Path, cache: Path | None) -> list[str]:
        if cache is None:
            raise ScanError("provide a directory containing a preloaded Trivy database")
        config = work / "trivy.yaml"
        config.write_text("{}\n", encoding="utf-8")
        ignore = work / "trivyignore"
        ignore.touch()
        return [
            "--config",
            str(config),
            "--cache-dir",
            str(cache),
            "fs",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--exit-code",
            "0",
            "--offline-scan",
            "--skip-db-update",
            "--skip-java-db-update",
            "--skip-version-check",
            "--ignorefile",
            str(ignore),
            str(snapshot),
        ]

    def normalize(self, report: Any, snapshot: Path) -> list[Finding]:
        if report["SchemaVersion"] != 2:
            raise ValueError("unsupported report version")
        results = report.get("Results")
        findings = []
        for group in records([] if results is None else results):
            vulnerabilities = group.get("Vulnerabilities")
            for row in records([] if vulnerabilities is None else vulnerabilities):
                path = relative_path(group["Target"], snapshot)
                severity = row["Severity"]
                findings.append(
                    Finding(
                        self.executable,
                        "dependency",
                        safe_identifier(row["VulnerabilityID"]),
                        severity if severity in SEVERITIES else "UNKNOWN",
                        path,
                        package=safe_identifier(row["PkgName"]),
                        installed_version=safe_identifier(row["InstalledVersion"]),
                        fixed_version=safe_identifier(row["FixedVersion"])
                        if row.get("FixedVersion")
                        else None,
                    )
                )
        return findings


ADAPTERS: dict[str, Adapter] = {
    adapter.executable: adapter for adapter in (Semgrep(), Trivy(), Gitleaks())
}
