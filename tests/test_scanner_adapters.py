"""Tests for ShadeGuard scanner adapters, redaction, SBOMs, exporters, and Plugin SDK."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from shadeguard_adapters import (
    REDACTED_TOKEN,
    FindingCategory,
    PathConfinementError,
    PolicyRule,
    ScanConfig,
    ScannerRegistry,
    Severity,
    export_html,
    export_pdf,
    export_sarif,
    generate_cyclonedx_sbom,
    generate_spdx_sbom,
    redact_text,
    resolve_authorized_target,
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
from shadeguard_sdk import PatternRule, PatternScannerPlugin, register_plugin


def test_secret_redaction() -> None:
    raw = 'token = "ghp_SyntheticTokenValueForTesting123456" password = "mySecretPassword99"'
    redacted = redact_text(raw)
    assert "SyntheticTokenValueForTesting123456" not in redacted
    assert "mySecretPassword99" not in redacted
    assert REDACTED_TOKEN in redacted


def test_builtin_scan_on_vulnerable_sample() -> None:
    sample_dir = Path("examples/vulnerable-sample").resolve()
    registry = ScannerRegistry()
    res = registry.run_scan(
        target_path=sample_dir,
        config=ScanConfig(include_external=False),
        allowed_roots=[Path.cwd().resolve()],
        policy=PolicyRule(max_critical=0, max_high=5),
    )

    assert len(res.findings) >= 10
    assert len(res.components) >= 3
    categories = {f.category for f in res.findings}
    assert FindingCategory.SAST in categories
    assert FindingCategory.SECRET in categories
    assert FindingCategory.SCA in categories
    assert FindingCategory.CONTAINER in categories
    assert FindingCategory.IAC in categories
    assert FindingCategory.API in categories

    # Ensure raw synthetic secret is redacted everywhere in findings
    for f in res.findings:
        assert "SyntheticTestTokenForShadeGuard00001" not in (f.redacted_snippet or "")
        assert "SyntheticTestTokenForShadeGuard00001" not in f.description

    assert res.policy_evaluation is not None
    assert res.policy_evaluation.passed is False


def test_sbom_and_report_exports() -> None:
    sample_dir = Path("examples/vulnerable-sample").resolve()
    res = ScannerRegistry().run_scan(sample_dir, config=ScanConfig(include_external=False))

    spdx = generate_spdx_sbom(res.components, project_name="sample")
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert len(spdx["packages"]) == len(res.components)

    cdx = generate_cyclonedx_sbom(res.components, project_name="sample")
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.5"
    assert len(cdx["components"]) == len(res.components)

    sarif = json.loads(export_sarif(res))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(res.findings)

    html_doc = export_html(res)
    assert "ShadeGuard Security Report" in html_doc

    pdf_bytes = export_pdf(res)
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_bytes


def test_path_confinement_blocks_escape(tmp_path: Path) -> None:
    allowed = tmp_path / "workspace"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    with pytest.raises(PathConfinementError):
        resolve_authorized_target(outside, allowed_roots=[allowed])


def test_plugin_sdk_custom_scanner(tmp_path: Path) -> None:
    target = tmp_path / "demo.py"
    target.write_text("print('TODO_SECURITY_CHECK')\n", encoding="utf-8")

    plugin = PatternScannerPlugin(
        plugin_id="custom-demo",
        name="Custom Demo",
        description="Custom rule test",
        rules=[
            PatternRule(
                rule_id="CUSTOM-001",
                title="Marker detected",
                description="Found marker",
                pattern=r"TODO_SECURITY_CHECK",
                severity=Severity.LOW,
            )
        ],
    )
    reg = register_plugin(ScannerRegistry(include_defaults=False), plugin)
    res = reg.run_scan(tmp_path, allowed_roots=[tmp_path])
    assert len(res.findings) == 1
    assert res.findings[0].rule_id == "CUSTOM-001"


def test_external_adapter_parsers() -> None:
    semgrep_json = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.exec-detected",
                    "path": "app.py",
                    "start": {"line": 12},
                    "end": {"line": 12},
                    "extra": {
                        "message": "Detected exec()",
                        "severity": "ERROR",
                        "lines": "exec(x)",
                        "metadata": {"cwe": ["CWE-95: Eval"]},
                    },
                }
            ]
        }
    )
    assert SemgrepAdapter.parse_output(semgrep_json)[0].cwe_id == "CWE-95"

    trivy_json = json.dumps(
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-0001",
                            "PkgName": "demo",
                            "InstalledVersion": "1.0.0",
                            "FixedVersion": "1.0.1",
                            "Severity": "HIGH",
                            "Title": "Demo vuln",
                            "Description": "Desc",
                        }
                    ],
                }
            ]
        }
    )
    assert TrivyAdapter.parse_output(trivy_json)[0].cve_id == "CVE-2024-0001"

    gitleaks_json = json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "API Key",
                "Secret": "sk_live_synthetic1234567890",
                "File": "cfg.py",
                "StartLine": 4,
                "EndLine": 4,
                "Match": "key=sk_live_synthetic1234567890",
            }
        ]
    )
    gl_findings = GitleaksAdapter.parse_output(gitleaks_json)
    assert "synthetic1234567890" not in gl_findings[0].description

    syft_json = json.dumps(
        {
            "artifacts": [
                {
                    "name": "fastapi",
                    "version": "0.115.0",
                    "type": "python",
                    "purl": "pkg:pypi/fastapi@0.115.0",
                    "licenses": [{"value": "MIT"}],
                    "locations": [{"path": "requirements.txt"}],
                }
            ]
        }
    )
    assert SyftAdapter.parse_output(syft_json)[0].license_id == "MIT"

    grype_json = json.dumps(
        {
            "matches": [
                {
                    "vulnerability": {"id": "CVE-2024-1111", "severity": "Critical", "fix": {"versions": ["2.0.0"]}},
                    "artifact": {"name": "pkg", "version": "1.0.0"},
                }
            ]
        }
    )
    assert GrypeAdapter.parse_output(grype_json)[0].fixed_version == "2.0.0"

    osv_json = json.dumps(
        {
            "results": [
                {
                    "source": {"path": "package-lock.json"},
                    "packages": [
                        {
                            "package": {"name": "lodash", "version": "4.17.20"},
                            "vulnerabilities": [{"id": "GHSA-1234", "summary": "Proto pollution"}],
                        }
                    ],
                }
            ]
        }
    )
    assert OSVScannerAdapter.parse_output(osv_json)[0].package_name == "lodash"

    checkov_json = json.dumps(
        {
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_AWS_19",
                        "check_name": "S3 encryption",
                        "resource": "aws_s3_bucket.b",
                        "severity": "HIGH",
                        "file_path": "/main.tf",
                        "file_line_range": [1, 5],
                    }
                ]
            }
        }
    )
    assert CheckovAdapter.parse_output(checkov_json)[0].rule_id == "CKV_AWS_19"
