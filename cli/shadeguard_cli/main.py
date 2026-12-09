"""ShadeGuard CLI (`shadeguard`) for local authorized workspace scanning, SBOMs, and reports."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table
from shadeguard_adapters import (
    PathConfinementError,
    PolicyRule,
    ScanConfig,
    ScannerRegistry,
    export_html,
    export_json,
    export_pdf,
    export_sarif,
    generate_cyclonedx_sbom,
    generate_spdx_sbom,
)

app = typer.Typer(
    name="shadeguard",
    help="ShadeGuard CLI — Secure Code. Safer Software. Scan authorized repositories locally.",
    no_args_is_help=True,
)
console = Console()


class ReportFormat(StrEnum):
    TABLE = "table"
    JSON = "json"
    SARIF = "sarif"
    HTML = "html"
    PDF = "pdf"


class SBOMFormat(StrEnum):
    SPDX = "spdx"
    CYCLONEDX = "cyclonedx"


@app.command()
def scanners() -> None:
    """List built-in and external scanner adapters and their availability."""
    registry = ScannerRegistry()
    table = Table(title="ShadeGuard Scanner Adapters")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Name")
    table.add_column("Categories")
    table.add_column("External Binary")
    table.add_column("Available")
    table.add_column("License")

    for cap in registry.list_capabilities():
        avail_str = "[green]yes[/green]" if cap["available"] else "[yellow]no[/yellow]"
        cats = ", ".join(str(c) for c in cap["categories"])  # type: ignore[attr-defined]
        table.add_row(
            str(cap["id"]),
            str(cap["name"]),
            cats,
            str(cap["external_binary"] or "built-in"),
            avail_str,
            str(cap["license"]),
        )
    console.print(table)


@app.command()
def scan(
    target: Path = typer.Argument(Path("."), help="Authorized local file or workspace directory to scan."),
    report_format: ReportFormat = typer.Option(ReportFormat.TABLE, "--format", "-f", help="Output format."),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write report to a file."),
    scanners_opt: str | None = typer.Option(None, "--scanners", help="Comma-separated scanner IDs."),
    no_external: bool = typer.Option(False, "--no-external", help="Run built-in analyzers only."),
    max_critical: int = typer.Option(0, "--max-critical", help="Policy limit for critical findings."),
    max_high: int = typer.Option(5, "--max-high", help="Policy limit for high findings."),
    fail_on_policy: bool = typer.Option(False, "--fail-on-policy", help="Exit non-zero if policy fails."),
) -> None:
    """Scan an authorized local workspace for SAST, secrets, SCA, container, IaC, API, and license issues."""
    registry = ScannerRegistry()
    enabled = [s.strip() for s in scanners_opt.split(",") if s.strip()] if scanners_opt else None
    config = ScanConfig(enabled_scanners=enabled, include_external=not no_external)
    policy = PolicyRule(max_critical=max_critical, max_high=max_high)

    try:
        result = registry.run_scan(target_path=target, config=config, policy=policy)
    except PathConfinementError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if report_format == ReportFormat.PDF:
        pdf_bytes = export_pdf(result)
        if not out:
            console.print("[red]Error:[/red] --out is required when --format pdf is used.")
            raise typer.Exit(code=2)
        out.write_bytes(pdf_bytes)
        console.print(f"Wrote PDF report to {out}")
    elif report_format in {ReportFormat.JSON, ReportFormat.SARIF, ReportFormat.HTML}:
        if report_format == ReportFormat.JSON:
            rendered = export_json(result)
        elif report_format == ReportFormat.SARIF:
            rendered = export_sarif(result)
        else:
            rendered = export_html(result)

        if out:
            out.write_text(rendered, encoding="utf-8")
            console.print(f"Wrote {report_format.value.upper()} report to {out}")
        else:
            typer.echo(rendered)
    else:
        counts = result.summary_counts
        console.print(
            f"[bold]ShadeGuard Scan Complete[/bold] — {result.target_path} "
            f"({result.duration_ms} ms) | Total: {counts['total']} | "
            f"[red]Critical: {counts['critical']}[/red] | "
            f"[orange1]High: {counts['high']}[/orange1] | "
            f"[yellow]Medium: {counts['medium']}[/yellow] | "
            f"Low: {counts['low']}"
        )
        table = Table(title="Normalized Findings")
        table.add_column("Severity")
        table.add_column("Category")
        table.add_column("Rule")
        table.add_column("Title")
        table.add_column("Location")

        for f in result.findings:
            loc = f"{f.file_path or '-'}:{f.line_start or '-'}"
            table.add_row(f.severity.value.upper(), f.category.value, f.rule_id, f.title, loc)
        console.print(table)

        if result.policy_evaluation:
            status = "[green]PASSED[/green]" if result.policy_evaluation.passed else "[red]FAILED[/red]"
            console.print(f"Policy ({result.policy_evaluation.policy_name}): {status}")
            for reason in result.policy_evaluation.reasons:
                console.print(f"  - {reason}")

    if fail_on_policy and result.policy_evaluation and not result.policy_evaluation.passed:
        raise typer.Exit(code=1)


@app.command()
def sbom(
    target: Path = typer.Argument(Path("."), help="Authorized workspace directory to inspect."),
    sbom_format: SBOMFormat = typer.Option(SBOMFormat.CYCLONEDX, "--format", "-f", help="SPDX or CycloneDX."),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write SBOM JSON to file."),
) -> None:
    """Generate an SPDX 2.3 or CycloneDX 1.5 SBOM from discovered dependencies."""
    registry = ScannerRegistry()
    result = registry.run_scan(
        target_path=target,
        config=ScanConfig(enabled_scanners=["builtin-sca"], include_external=False),
    )
    project_name = target.resolve().name or "shadeguard-target"
    doc = (
        generate_spdx_sbom(result.components, project_name=project_name)
        if sbom_format == SBOMFormat.SPDX
        else generate_cyclonedx_sbom(result.components, project_name=project_name)
    )
    rendered = json.dumps(doc, indent=2)
    if out:
        out.write_text(rendered, encoding="utf-8")
        console.print(f"Wrote {sbom_format.value.upper()} SBOM to {out}")
    else:
        typer.echo(rendered)


if __name__ == "__main__":
    app()
