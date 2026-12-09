# Implementation Plan — ShadeGuard

## Milestone 1: Core Scanner Pipeline & Phase 1 CLI
- Implement `packages/scanner-adapters`:
  - `NormalizedFinding`, `DependencyComponent`, `ScanResult`, `ScannerAdapter` ABC
  - `SecretRedactor` utility for automatic credential masking
  - `SandboxedRunner` (`shell=False`, timeouts, bounded output)
  - Built-in deterministic analyzers:
    - SAST & OpenAPI spec security analyzer
    - Secret leakage analyzer with entropy + pattern matching + auto-redaction
    - SCA dependency & license analyzer (`requirements.txt`, `pyproject.toml`, `package.json`, `package-lock.json`, `go.mod`)
    - Container/Dockerfile, Kubernetes, Terraform, and Cloud config analyzer
    - SPDX 2.3 and CycloneDX 1.5 SBOM generator
  - External scanner adapters (`semgrep`, `trivy`, `gitleaks`, `syft`, `grype`, `osv-scanner`, `checkov`) with capability probing
  - Report exporters: JSON, SARIF 2.1.0, HTML, PDF 1.4
- Implement `packages/sdk`: Plugin SDK and typed REST client
- Implement `cli`: `shadeguard` Typer CLI (`scan`, `sbom`, `scanners`, `policy-check`)

## Milestone 2: FastAPI Backend & Security Controls
- Implement `apps/api`:
  - SQLAlchemy 2.0 schema & database session management (PostgreSQL / SQLite)
  - Auth & RBAC (`scrypt` passwords, JWT tokens, GitHub OAuth status/exchange)
  - Security controls (Fernet encryption, SSRF outbound guard, path confinement, rate limiting, CSRF check, audit logging)
  - Scan orchestration + regression diffing + policy enforcement
  - Celery worker (`apps/worker`)
- Verify with Pytest integration & security unit tests

## Milestone 3: Next.js Dashboard & AI Assistant
- Implement `apps/api` AI provider adapter (Ollama + optional cloud + local deterministic guidance fallback, human approval workflow)
- Implement `packages/ui` and `apps/web` Next.js TypeScript Tailwind dashboard covering all 19 views wired directly to the API

## Milestone 4: Ecosystem Integrations & Verification
- Implement `integrations/mcp` (defensive MCP server over stdio JSON-RPC)
- Implement `integrations/github` (Actions workflow, GitHub App manifest, HMAC-SHA256 webhook verifier)
- Implement `extensions/vscode` (VS Code diagnostics extension scaffold)
- Implement `infrastructure/docker-compose.yml` & Dockerfiles
- Run Ruff, Mypy, Bandit, Pytest, TypeScript typecheck/lint/build, and document exact verified state
