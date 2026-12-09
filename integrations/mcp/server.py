"""ShadeGuard defensive security MCP server (stdio JSON-RPC 2.0)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from shadeguard_adapters import (
    PathConfinementError,
    ScanConfig,
    ScannerRegistry,
    generate_cyclonedx_sbom,
    generate_spdx_sbom,
    redact_text,
)

SERVER_INFO = {"name": "shadeguard-mcp", "version": "0.1.0"}

TOOLS = [
    {
        "name": "list_scanners",
        "description": "List ShadeGuard defensive scanner adapters and host availability.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "scan_workspace",
        "description": (
            "Scan an authorized local directory for SAST, secrets (redacted), "
            "SCA, container, IaC, and API issues."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Authorized local workspace path"},
                "include_external": {"type": "boolean", "default": False},
            },
            "required": ["target_path"],
        },
    },
    {
        "name": "generate_sbom",
        "description": "Generate SPDX 2.3 or CycloneDX 1.5 SBOM JSON for an authorized workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string"},
                "format": {"type": "string", "enum": ["spdx", "cyclonedx"], "default": "cyclonedx"},
            },
            "required": ["target_path"],
        },
    },
    {
        "name": "redact_snippet",
        "description": "Redact credentials and private keys from a code snippet before sharing.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
]


def _allowed_roots() -> list[Path]:
    raw = os.environ.get("SHADEGUARD_ALLOWED_SCAN_ROOTS")
    if raw:
        return [Path(p.strip()).expanduser().resolve() for p in raw.split(",") if p.strip()]
    return [Path.cwd().resolve()]


def handle_tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    registry = ScannerRegistry()
    if name == "list_scanners":
        return {"scanners": registry.list_capabilities()}

    if name == "redact_snippet":
        return {"redacted": redact_text(str(arguments.get("text", "")))}

    if name == "scan_workspace":
        target = str(arguments["target_path"])
        include_ext = bool(arguments.get("include_external", False))
        res = registry.run_scan(
            target_path=target,
            config=ScanConfig(include_external=include_ext),
            allowed_roots=_allowed_roots(),
        )
        return {
            "target_path": res.target_path,
            "summary": res.summary_counts,
            "findings": [f.model_dump() for f in res.findings],
        }

    if name == "generate_sbom":
        target = str(arguments["target_path"])
        fmt = str(arguments.get("format", "cyclonedx")).lower()
        res = registry.run_scan(
            target_path=target,
            config=ScanConfig(enabled_scanners=["builtin-sca"], include_external=False),
            allowed_roots=_allowed_roots(),
        )
        proj = Path(res.target_path).name
        doc = (
            generate_spdx_sbom(res.components, proj)
            if fmt == "spdx"
            else generate_cyclonedx_sbom(res.components, proj)
        )
        return {"format": fmt, "sbom": doc}

    raise ValueError(f"Unknown MCP tool: {name}")


def process_jsonrpc_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": SERVER_INFO,
                "capabilities": {"tools": {}},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            tool_name = str(params["name"])
            args = dict(params.get("arguments") or {})
            output = handle_tool_call(tool_name, args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(output, indent=2)}]},
            }
        except (PathConfinementError, ValueError, KeyError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    for line in sys.stdin:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
            resp = process_jsonrpc_request(msg)
        except Exception as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
