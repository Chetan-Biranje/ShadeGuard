"""Tests for ShadeGuard CLI, MCP defensive server, and GitHub webhook verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from shadeguard_cli.main import app
from typer.testing import CliRunner

from integrations.github.webhook import verify_github_signature
from integrations.mcp.server import process_jsonrpc_request


def test_cli_scanners_and_sarif_export(tmp_path: Path) -> None:
    runner = CliRunner()
    scanners_res = runner.invoke(app, ["scanners"])
    assert scanners_res.exit_code == 0
    assert "builtin-sast" in scanners_res.stdout

    sarif_out = tmp_path / "out.sarif"
    scan_res = runner.invoke(
        app,
        ["scan", "examples/vulnerable-sample", "--format", "sarif", "--out", str(sarif_out), "--no-external"],
    )
    assert scan_res.exit_code == 0
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"

    sbom_out = tmp_path / "sbom.spdx.json"
    sbom_res = runner.invoke(
        app,
        ["sbom", "examples/vulnerable-sample", "--format", "spdx", "--out", str(sbom_out)],
    )
    assert sbom_res.exit_code == 0
    assert json.loads(sbom_out.read_text(encoding="utf-8"))["spdxVersion"] == "SPDX-2.3"


def test_mcp_server_tools() -> None:
    init_resp = process_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "shadeguard-mcp"

    list_resp = process_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp is not None
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"list_scanners", "scan_workspace", "generate_sbom", "redact_snippet"} <= tool_names

    scan_resp = process_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "scan_workspace", "arguments": {"target_path": "examples/vulnerable-sample"}},
        }
    )
    assert scan_resp is not None
    payload = json.loads(scan_resp["result"]["content"][0]["text"])
    assert payload["summary"]["total"] >= 10


def test_github_webhook_signature() -> None:
    body = b'{"action":"opened"}'
    secret = "webhook-test-secret"
    sig = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    assert verify_github_signature(body, secret, sig) is True
    assert verify_github_signature(body, secret, "sha256=deadbeef") is False
