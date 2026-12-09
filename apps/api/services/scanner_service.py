"""Scan execution, regression tracking, SBOM persistence, and policy evaluation service."""

from __future__ import annotations

import tempfile
from datetime import UTC, datetime
from pathlib import Path

from shadeguard_adapters import (
    AggregatedScanResult,
    PolicyRule,
    SandboxedRunner,
    ScanConfig,
    ScannerRegistry,
    generate_cyclonedx_sbom,
    generate_spdx_sbom,
)
from sqlalchemy.orm import Session

from apps.api.config import get_settings
from apps.api.models import (
    DependencyRecord,
    Finding,
    Notification,
    Repository,
    SBOMRecord,
    Scan,
    SecurityPolicy,
)
from apps.api.security import validate_safe_outbound_url


def execute_repository_scan(
    db: Session,
    *,
    scan: Scan,
    repo: Repository,
    enabled_scanners: list[str] | None = None,
) -> Scan:
    """Run authorized repository scan, compute regressions, persist findings & SBOMs, and evaluate policy."""
    settings = get_settings()
    scan.status = "running"
    db.commit()

    registry = ScannerRegistry()
    active_policy_row = (
        db.query(SecurityPolicy)
        .filter(SecurityPolicy.tenant_id == repo.tenant_id, SecurityPolicy.enabled.is_(True))
        .order_by(SecurityPolicy.created_at.asc())
        .first()
    )
    policy_rule = PolicyRule(
        name=active_policy_row.name if active_policy_row else "default-policy",
        max_critical=active_policy_row.max_critical if active_policy_row else 0,
        max_high=active_policy_row.max_high if active_policy_row else 5,
        block_secrets=active_policy_row.block_secrets if active_policy_row else True,
        blocked_licenses=(
            active_policy_row.blocked_licenses if active_policy_row else ["GPL-3.0", "AGPL-3.0"]
        ),
    )
    scan_config = ScanConfig(
        enabled_scanners=enabled_scanners,
        blocked_licenses=policy_rule.blocked_licenses,
    )

    # Fetch previous completed scan fingerprints for regression detection
    prev_scan = (
        db.query(Scan)
        .filter(
            Scan.repository_id == repo.id,
            Scan.status == "completed",
            Scan.id != scan.id,
        )
        .order_by(Scan.completed_at.desc())
        .first()
    )
    prev_fingerprints: set[str] = set()
    if prev_scan:
        prev_fingerprints = {
            row[0]
            for row in db.query(Finding.fingerprint).filter(Finding.scan_id == prev_scan.id).all()
        }

    try:
        if repo.source_type == "local":
            result = registry.run_scan(
                target_path=repo.location,
                config=scan_config,
                allowed_roots=settings.parsed_scan_roots(),
                policy=policy_rule,
            )
        elif repo.source_type == "git":
            safe_url = validate_safe_outbound_url(repo.location, allow_private=settings.allow_private_urls)
            with tempfile.TemporaryDirectory(prefix="shadeguard_git_") as tmpdir:
                clone_dir = Path(tmpdir) / "repo"
                cmd_res = SandboxedRunner.run(
                    [
                        "git",
                        "clone",
                        "--depth",
                        "1",
                        "--branch",
                        repo.default_branch,
                        "--",
                        safe_url,
                        str(clone_dir),
                    ],
                    cwd=Path(tmpdir),
                    timeout_seconds=120,
                )
                if cmd_res.returncode != 0:
                    raise RuntimeError(f"Git clone failed: {cmd_res.stderr.strip()}")
                result = registry.run_scan(
                    target_path=clone_dir,
                    config=scan_config,
                    allowed_roots=[Path(tmpdir)],
                    policy=policy_rule,
                )
        else:
            raise ValueError(f"Unsupported repository source_type: {repo.source_type}")

        _persist_scan_artifacts(db, scan, repo, result, prev_fingerprints)
    except Exception as exc:
        scan.status = "failed"
        scan.error_message = str(exc)
        scan.completed_at = datetime.now(UTC)
        db.commit()
        db.refresh(scan)
        return scan

    return scan


def _persist_scan_artifacts(
    db: Session,
    scan: Scan,
    repo: Repository,
    result: AggregatedScanResult,
    prev_fingerprints: set[str],
) -> None:
    now = datetime.now(UTC)
    new_count = 0
    current_fingerprints: set[str] = set()

    for f in result.findings:
        is_regression = bool(prev_fingerprints) and f.fingerprint not in prev_fingerprints
        if is_regression:
            new_count += 1
        current_fingerprints.add(f.fingerprint)
        db.add(
            Finding(
                tenant_id=repo.tenant_id,
                scan_id=scan.id,
                repository_id=repo.id,
                fingerprint=f.fingerprint,
                category=f.category.value,
                scanner=f.scanner,
                rule_id=f.rule_id,
                title=f.title[:255],
                description=f.description,
                severity=f.severity.value,
                status="open",
                file_path=f.file_path,
                line_start=f.line_start,
                line_end=f.line_end,
                cwe_id=f.cwe_id,
                cve_id=f.cve_id,
                package_name=f.package_name,
                package_version=f.package_version,
                fixed_version=f.fixed_version,
                redacted_snippet=f.redacted_snippet,
                remediation=f.remediation,
                metadata_json=f.metadata,
                is_regression=is_regression,
                first_seen_at=now,
                last_seen_at=now,
            )
        )

    for comp in result.components:
        db.add(
            DependencyRecord(
                tenant_id=repo.tenant_id,
                scan_id=scan.id,
                repository_id=repo.id,
                name=comp.name,
                version=comp.version,
                ecosystem=comp.ecosystem,
                license_id=comp.license_id,
                purl=comp.purl,
                file_path=comp.file_path,
                is_direct=comp.is_direct,
            )
        )

    spdx_doc = generate_spdx_sbom(result.components, project_name=repo.name)
    cdx_doc = generate_cyclonedx_sbom(result.components, project_name=repo.name)
    db.add(
        SBOMRecord(
            tenant_id=repo.tenant_id,
            scan_id=scan.id,
            repository_id=repo.id,
            sbom_format="spdx",
            spec_version="SPDX-2.3",
            component_count=len(result.components),
            document_json=spdx_doc,
        )
    )
    db.add(
        SBOMRecord(
            tenant_id=repo.tenant_id,
            scan_id=scan.id,
            repository_id=repo.id,
            sbom_format="cyclonedx",
            spec_version="1.5",
            component_count=len(result.components),
            document_json=cdx_doc,
        )
    )

    resolved_since_prev = len(prev_fingerprints - current_fingerprints) if prev_fingerprints else 0
    scan.status = "completed"
    scan.scanners_used = [s.scanner_id for s in result.scanner_results if s.status == "completed"]
    scan.scanner_statuses = [
        {
            "scanner_id": s.scanner_id,
            "scanner_name": s.scanner_name,
            "available": s.available,
            "status": s.status,
            "duration_ms": s.duration_ms,
            "finding_count": len(s.findings),
            "error": s.error,
        }
        for s in result.scanner_results
    ]
    scan.summary_counts = result.summary_counts
    scan.regression_delta = {
        "new_findings": new_count,
        "resolved_since_previous": resolved_since_prev,
    }
    scan.policy_passed = result.policy_evaluation.passed if result.policy_evaluation else True
    scan.policy_reasons = result.policy_evaluation.reasons if result.policy_evaluation else []
    scan.duration_ms = result.duration_ms
    scan.completed_at = now
    repo.last_scanned_at = now

    if scan.policy_passed is False:
        db.add(
            Notification(
                tenant_id=repo.tenant_id,
                severity="high",
                title=f"Policy gate failed for {repo.name}",
                message="; ".join(scan.policy_reasons) or "Security policy threshold exceeded.",
            )
        )

    db.commit()
    db.refresh(scan)
