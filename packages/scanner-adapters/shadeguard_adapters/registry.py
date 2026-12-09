"""Scanner registry, scan orchestration, deduplication, and policy evaluation."""

from __future__ import annotations

import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from shadeguard_adapters.base import ScannerAdapter
from shadeguard_adapters.builtin import (
    BuiltinContainerIaCAdapter,
    BuiltinSASTAdapter,
    BuiltinSCAAdapter,
    BuiltinSecretAdapter,
)
from shadeguard_adapters.external import (
    CheckovAdapter,
    GitleaksAdapter,
    GrypeAdapter,
    OSVScannerAdapter,
    SemgrepAdapter,
    SyftAdapter,
    TrivyAdapter,
)
from shadeguard_adapters.models import (
    SEVERITY_ORDER,
    AdapterExecutionResult,
    AggregatedScanResult,
    DependencyComponent,
    FindingCategory,
    NormalizedFinding,
    PolicyEvaluation,
    PolicyRule,
    ScanConfig,
    ScannerMetadata,
    Severity,
)
from shadeguard_adapters.sandbox import resolve_authorized_target


class ScannerRegistry:
    """Manages built-in and contributor-registered scanner adapters."""

    def __init__(self, include_defaults: bool = True) -> None:
        self._adapters: dict[str, ScannerAdapter] = {}
        if include_defaults:
            for adapter in (
                BuiltinSASTAdapter(),
                BuiltinSecretAdapter(),
                BuiltinSCAAdapter(),
                BuiltinContainerIaCAdapter(),
                SemgrepAdapter(),
                TrivyAdapter(),
                GitleaksAdapter(),
                SyftAdapter(),
                GrypeAdapter(),
                OSVScannerAdapter(),
                CheckovAdapter(),
            ):
                self.register(adapter)

    def register(self, adapter: ScannerAdapter) -> None:
        meta = adapter.metadata()
        self._adapters[meta.id] = adapter

    def list_capabilities(self) -> list[dict[str, object]]:
        caps: list[dict[str, object]] = []
        for adapter in self._adapters.values():
            meta: ScannerMetadata = adapter.metadata()
            caps.append(
                {
                    "id": meta.id,
                    "name": meta.name,
                    "categories": [c.value for c in meta.categories],
                    "description": meta.description,
                    "external_binary": meta.external_binary,
                    "available": adapter.is_available(),
                    "license": meta.license,
                }
            )
        return caps

    def run_scan(
        self,
        target_path: str | Path,
        config: ScanConfig | None = None,
        allowed_roots: Sequence[str | Path] | None = None,
        policy: PolicyRule | None = None,
    ) -> AggregatedScanResult:
        cfg = config or ScanConfig()
        resolved_target = resolve_authorized_target(target_path, allowed_roots=allowed_roots)
        started_at = datetime.now(UTC)
        t0 = time.perf_counter()

        all_findings: dict[str, NormalizedFinding] = {}
        all_components: dict[str, DependencyComponent] = {}
        scanner_results: list[AdapterExecutionResult] = []

        for scanner_id, adapter in self._adapters.items():
            meta = adapter.metadata()
            if cfg.enabled_scanners and scanner_id not in cfg.enabled_scanners:
                continue
            if meta.external_binary and not cfg.include_external:
                scanner_results.append(
                    AdapterExecutionResult(
                        scanner_id=scanner_id,
                        scanner_name=meta.name,
                        available=adapter.is_available(),
                        status="skipped",
                    )
                )
                continue
            if not adapter.is_available():
                scanner_results.append(
                    AdapterExecutionResult(
                        scanner_id=scanner_id,
                        scanner_name=meta.name,
                        available=False,
                        status="unavailable",
                        error=f"External binary '{meta.external_binary}' is not installed on PATH.",
                    )
                )
                continue

            st = time.perf_counter()
            try:
                fnds, comps = adapter.scan(resolved_target, cfg)
                dur = int((time.perf_counter() - st) * 1000)
                for f in fnds:
                    all_findings[f.fingerprint] = f
                for c in comps:
                    all_components[f"{c.purl}:{c.file_path}"] = c
                scanner_results.append(
                    AdapterExecutionResult(
                        scanner_id=scanner_id,
                        scanner_name=meta.name,
                        available=True,
                        status="completed",
                        findings=fnds,
                        components=comps,
                        duration_ms=dur,
                    )
                )
            except Exception as exc:
                dur = int((time.perf_counter() - st) * 1000)
                scanner_results.append(
                    AdapterExecutionResult(
                        scanner_id=scanner_id,
                        scanner_name=meta.name,
                        available=True,
                        status="failed",
                        duration_ms=dur,
                        error=str(exc),
                    )
                )

        sorted_findings = sorted(
            all_findings.values(),
            key=lambda f: (-SEVERITY_ORDER[f.severity], f.file_path or "", f.line_start or 0),
        )
        completed_at = datetime.now(UTC)
        total_ms = int((time.perf_counter() - t0) * 1000)

        result = AggregatedScanResult(
            target_path=str(resolved_target),
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=total_ms,
            findings=sorted_findings,
            components=list(all_components.values()),
            scanner_results=scanner_results,
        )
        if policy:
            result.policy_evaluation = evaluate_policy(result, policy)
        return result


def evaluate_policy(scan_result: AggregatedScanResult, policy: PolicyRule) -> PolicyEvaluation:
    counts = scan_result.summary_counts
    reasons: list[str] = []

    if counts[Severity.CRITICAL.value] > policy.max_critical:
        reasons.append(
            f"Critical findings ({counts[Severity.CRITICAL.value]}) exceed limit ({policy.max_critical})."
        )
    if counts[Severity.HIGH.value] > policy.max_high:
        reasons.append(
            f"High findings ({counts[Severity.HIGH.value]}) exceed limit ({policy.max_high})."
        )
    if policy.block_secrets:
        secret_count = sum(1 for f in scan_result.findings if f.category == FindingCategory.SECRET)
        if secret_count > 0:
            reasons.append(f"Exposed secret findings ({secret_count}) blocked by policy.")

    blocked = {lic.upper() for lic in policy.blocked_licenses}
    lic_violations = [
        f"{c.name}@{c.version} ({c.license_id})"
        for c in scan_result.components
        if c.license_id and c.license_id.upper() in blocked
    ]
    if lic_violations:
        reasons.append(f"Disallowed licenses detected: {', '.join(lic_violations[:5])}.")

    return PolicyEvaluation(
        policy_name=policy.name,
        passed=len(reasons) == 0,
        reasons=reasons,
    )
