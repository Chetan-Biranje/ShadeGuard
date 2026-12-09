"""ShadeGuard unified scanner adapters package."""

from shadeguard_adapters.base import ScannerAdapter
from shadeguard_adapters.exporters import export_html, export_json, export_pdf, export_sarif
from shadeguard_adapters.models import (
    AdapterExecutionResult,
    AggregatedScanResult,
    DependencyComponent,
    FindingCategory,
    FindingStatus,
    NormalizedFinding,
    PolicyEvaluation,
    PolicyRule,
    ScanConfig,
    ScannerMetadata,
    Severity,
)
from shadeguard_adapters.redaction import REDACTED_TOKEN, mask_secret, redact_text
from shadeguard_adapters.registry import ScannerRegistry, evaluate_policy
from shadeguard_adapters.sandbox import PathConfinementError, SandboxedRunner, resolve_authorized_target
from shadeguard_adapters.sbom import generate_cyclonedx_sbom, generate_spdx_sbom

__all__ = [
    "AdapterExecutionResult",
    "AggregatedScanResult",
    "DependencyComponent",
    "FindingCategory",
    "FindingStatus",
    "NormalizedFinding",
    "PathConfinementError",
    "PolicyEvaluation",
    "PolicyRule",
    "REDACTED_TOKEN",
    "SandboxedRunner",
    "ScanConfig",
    "ScannerAdapter",
    "ScannerMetadata",
    "ScannerRegistry",
    "Severity",
    "evaluate_policy",
    "export_html",
    "export_json",
    "export_pdf",
    "export_sarif",
    "generate_cyclonedx_sbom",
    "generate_spdx_sbom",
    "mask_secret",
    "redact_text",
    "resolve_authorized_target",
]
