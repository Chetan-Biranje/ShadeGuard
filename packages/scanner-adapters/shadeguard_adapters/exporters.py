"""Report exporters for JSON, SARIF 2.1.0, HTML, and PDF 1.4."""

from __future__ import annotations

import html
import json
from typing import Any

from shadeguard_adapters.models import AggregatedScanResult, Severity

SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}


def export_json(scan_result: AggregatedScanResult) -> str:
    return scan_result.model_dump_json(indent=2)


def export_sarif(scan_result: AggregatedScanResult) -> str:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in scan_result.findings:
        if finding.rule_id not in rules_map:
            rules_map[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "properties": {"category": finding.category.value, "cwe": finding.cwe_id},
            }
        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": finding.file_path or "repository"},
                "region": {"startLine": max(1, finding.line_start or 1)},
            }
        }
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL_MAP.get(finding.severity, "warning"),
                "message": {"text": f"[{finding.severity.value.upper()}] {finding.title}: {finding.description}"},
                "locations": [location],
                "partialFingerprints": {"shadeGuardFingerprint": finding.fingerprint},
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ShadeGuard",
                        "organization": "ShadeX",
                        "version": "0.1.0",
                        "informationUri": "https://shadeguard.chetanbiranje.dev",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def export_html(scan_result: AggregatedScanResult) -> str:
    counts = scan_result.summary_counts
    rows_html: list[str] = []
    for f in scan_result.findings:
        rows_html.append(
            "<tr>"
            f"<td><span class='sev sev-{html.escape(f.severity.value)}'>"
            f"{html.escape(f.severity.value.upper())}</span></td>"
            f"<td>{html.escape(f.category.value)}</td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td>{html.escape(f.title)}</td>"
            f"<td><code>{html.escape(f.file_path or '-')}</code>:{f.line_start or '-'}</td>"
            f"<td>{html.escape(f.remediation or '-')}</td>"
            "</tr>"
        )
    table_body = "\n".join(rows_html) or "<tr><td colspan='6'>No findings reported.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>ShadeGuard Security Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #0f172a; background: #f8fafc; }}
    h1 {{ margin-bottom: 0.25rem; }}
    .meta {{ color: #475569; margin-bottom: 1.5rem; }}
    .cards {{ display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 1.5rem; }}
    .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 0.75rem 1.25rem; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; }}
    th, td {{ padding: 0.65rem 0.75rem; border-bottom: 1px solid #e2e8f0; text-align: left; font-size: 0.9rem; }}
    th {{ background: #f1f5f9; }}
    .sev {{ padding: 0.2rem 0.5rem; border-radius: 4px; font-weight: 600; font-size: 0.75rem; }}
    .sev-critical {{ background: #fee2e2; color: #991b1b; }}
    .sev-high {{ background: #ffedd5; color: #9a3412; }}
    .sev-medium {{ background: #fef9c3; color: #854d0e; }}
    .sev-low {{ background: #dbeafe; color: #1e40af; }}
    .sev-info {{ background: #e2e8f0; color: #334155; }}
  </style>
</head>
<body>
  <h1>ShadeGuard Security Report</h1>
  <div class="meta">
    Target: <code>{html.escape(scan_result.target_path)}</code> | Duration: {scan_result.duration_ms} ms
  </div>
  <div class="cards">
    <div class="card"><strong>Total:</strong> {counts['total']}</div>
    <div class="card"><strong>Critical:</strong> {counts['critical']}</div>
    <div class="card"><strong>High:</strong> {counts['high']}</div>
    <div class="card"><strong>Medium:</strong> {counts['medium']}</div>
    <div class="card"><strong>Low:</strong> {counts['low']}</div>
    <div class="card"><strong>Components:</strong> {len(scan_result.components)}</div>
  </div>
  <table>
    <thead>
      <tr><th>Severity</th><th>Category</th><th>Rule</th><th>Title</th><th>Location</th><th>Remediation</th></tr>
    </thead>
    <tbody>{table_body}</tbody>
  </table>
</body>
</html>"""


def _pdf_escape(text: str) -> str:
    ascii_safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def export_pdf(scan_result: AggregatedScanResult) -> bytes:
    """Generate a clean standards-compliant PDF 1.4 report with zero native C dependencies."""
    counts = scan_result.summary_counts
    lines: list[str] = [
        "ShadeGuard Security Report - Secure Code. Safer Software.",
        f"Target: {scan_result.target_path}",
        f"Duration: {scan_result.duration_ms} ms | Components: {len(scan_result.components)}",
        (
            f"Summary - Total: {counts['total']} | Critical: {counts['critical']} | "
            f"High: {counts['high']} | Medium: {counts['medium']} | Low: {counts['low']}"
        ),
        "-" * 78,
    ]
    for f in scan_result.findings[:45]:
        loc = f"{f.file_path or '-'}:{f.line_start or '-'}"
        lines.append(f"[{f.severity.value.upper()}] {f.rule_id} ({f.category.value}) {f.title[:48]} @ {loc}")
    if len(scan_result.findings) > 45:
        lines.append(f"... and {len(scan_result.findings) - 45} additional findings (see JSON/SARIF export).")

    content_ops = ["BT", "/F1 10 Tf", "40 760 Td", "14 TL"]
    for idx, line in enumerate(lines):
        escaped = _pdf_escape(line[:110])
        content_ops.append(f"({escaped}) Tj" if idx == 0 else f"T* ({escaped}) Tj")
    content_ops.append("ET")
    stream_bytes = "\n".join(content_ops).encode("latin-1")

    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        (
            f"4 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream endobj\n"
        ),
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]

    buffer = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(buffer))
        buffer.extend(obj)

    xref_start = len(buffer)
    buffer.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buffer.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buffer.extend(
        f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_start}\n%%EOF\n".encode("ascii")
    )
    return bytes(buffer)
