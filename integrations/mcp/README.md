# ShadeGuard Defensive Security MCP Server

Exposes read/scan defensive workflows over stdio JSON-RPC 2.0:

- `list_scanners`
- `scan_workspace` (strictly confined to `SHADEGUARD_ALLOWED_SCAN_ROOTS`)
- `generate_sbom` (SPDX 2.3 & CycloneDX 1.5)
- `redact_snippet`

## Example MCP Client Configuration

```json
{
  "mcpServers": {
    "shadeguard": {
      "command": "python",
      "args": ["integrations/mcp/server.py"],
      "env": {
        "SHADEGUARD_ALLOWED_SCAN_ROOTS": "/path/to/authorized/workspace"
      }
    }
  }
}
```
