# ShadeGuard

> **Secure Code. Safer Software.**
> Unified, modular, self-hostable defensive application security platform by **ShadeX**.

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

ShadeGuard helps engineering teams inspect repositories they own or are authorized to audit—normalizing SAST, SCA, secret detection, container/Dockerfile/IaC auditing, license compliance, and SBOM generation into one API-first platform with human-in-the-loop AI remediation guidance.

## Key Capabilities

- **Normalized Scanner Pipeline (`packages/scanner-adapters`)**: Unified `ScannerAdapter` interface and `NormalizedFinding` schema across SAST, secret leakage (with automatic redaction), SCA/dependencies, Dockerfile/container configs, IaC/Kubernetes/Cloud configs, API specs, and SPDX/CycloneDX SBOMs.
- **External Engine Adapters + Built-in Analyzers**: Integrates external CLI engines (`semgrep`, `trivy`, `gitleaks`, `syft`, `grype`, `osv-scanner`, `checkov`) via sandboxed subprocess execution with strict resource limits, paired with pure-Python deterministic baseline analyzers so Phase 1 CLI and API scans work immediately even before external binaries are installed.
- **ShadeGuard CLI (`cli`)**: Scan local authorized workspaces, evaluate policy gates, and export JSON, SARIF 2.1.0, HTML, PDF-ready print reports, and SPDX/CycloneDX SBOMs.
- **API-First Backend (`apps/api`, `apps/worker`)**: FastAPI + SQLAlchemy + Celery/Redis architecture with RBAC, signed session tokens, encrypted credentials, rate limiting, SSRF protection, tenant isolation, and immutable audit logs.
- **Security Dashboard (`apps/web`)**: Next.js + TypeScript + Tailwind UI covering Security Overview, Projects, Repositories, Vulnerabilities, Dependencies, Exposed Secrets, Container Security, Infrastructure Security, SBOM Explorer, License Compliance, Security Policies, AI Assistant, Scan History, Reports, Notifications, Integrations, Audit Logs, User Management, and Settings.
- **Developer Ecosystem**: Scanner Plugin SDK (`packages/sdk`), defensive MCP server (`integrations/mcp`), GitHub App & Actions (`integrations/github`), and VS Code extension (`extensions/vscode`).

## Repository Layout

```text
ShadeGuard/
├── apps/
│   ├── api/                 # FastAPI backend, auth, RBAC, REST API, SSRF/CSRF guards
│   ├── web/                 # Next.js TypeScript security dashboard
│   └── worker/              # Celery async scan execution worker
├── packages/
│   ├── scanner-adapters/    # Common ScannerAdapter interface, built-in & external adapters
│   ├── sdk/                 # Scanner Plugin SDK & Python REST client
│   └── ui/                  # Shared UI tokens and reusable components
├── cli/                     # ShadeGuard CLI (`shadeguard`)
├── extensions/vscode/       # VS Code extension scaffold
├── integrations/
│   ├── github/              # GitHub App manifest, webhook verifier & Actions workflow
│   └── mcp/                 # Defensive security MCP server
├── infrastructure/          # Dockerfiles and Docker Compose stack
├── docs/                    # PRD, architecture, threat model, schema, API spec, notices
├── examples/                # Sample authorized test repository & policy configs
├── scripts/                 # Developer setup, lint, test, and security check scripts
└── tests/                   # Automated Pytest suites
```

## Quick Start (Local Development)

See [docs/SETUP.md](docs/SETUP.md) for full instructions.

```bash
# 1. Activate the Python virtual environment
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

# 2. Install local workspace packages & dev dependencies
pip install -e ./packages/scanner-adapters -e ./packages/sdk -e ./cli

# 3. Run a local authorized workspace scan via CLI
shadeguard scan ./examples/vulnerable-sample --format sarif --out scan.sarif

# 4. Start the API server
uvicorn apps.api.main:app --reload --port 8000
```

## Security & Authorization Scope

ShadeGuard is strictly a **defensive** security platform intended exclusively for repositories and local workspaces you own or have explicit authorization to inspect. It enforces workspace path confinement, SSRF protections, secret redaction before storage/AI processing, and human approval gates before any remediation patch is applied. See [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Documentation

- [Product Requirements Document (PRD)](docs/PRD.md)
- [Architecture Design](docs/ARCHITECTURE.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Database Schema](docs/DATABASE_SCHEMA.md)
- [API Specification](docs/API_SPEC.md)
- [Implementation Plan](docs/IMPLEMENTATION_PLAN.md)
- [Third-Party License Notices](docs/THIRD_PARTY_NOTICES.md)
- [Known Limitations & Status](docs/KNOWN_LIMITATIONS.md)
