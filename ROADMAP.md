# ShadeGuard Roadmap

## Phase 1: Core Pipeline & CLI (MVP Foundation)
- Normalized finding schema & secret redaction engine
- Common `ScannerAdapter` interface & Plugin SDK (`packages/sdk`)
- Built-in deterministic baseline analyzers (SAST, Secrets, SCA, Dockerfile, IaC, API Spec, License, SBOM)
- External engine adapters (Semgrep, Trivy, Gitleaks, Syft, Grype, OSV-Scanner, Checkov)
- `shadeguard` CLI with JSON, SARIF 2.1.0, HTML, and SPDX/CycloneDX export

## Phase 2: Platform Backend & Security Dashboard
- FastAPI REST API with PostgreSQL/SQLite SQLAlchemy persistence
- Local authentication + GitHub OAuth + RBAC + Audit Logs
- Celery/Redis async scan execution & policy evaluation
- Next.js + Tailwind dashboard covering all 19 security views backed by live API endpoints

## Phase 3: AI Security Assistant & Reporting
- Provider-independent AI adapter (local Ollama + optional cloud providers)
- Mandatory credential/PII redaction & explicit authorization check before external AI calls
- Root cause explanations, false-positive review, human-approved patch suggestions
- Report generation (JSON, SARIF, HTML, PDF export)

## Phase 4: Ecosystem Integrations
- Defensive MCP server (`integrations/mcp`)
- GitHub App manifest, webhook signature verification, and GitHub Actions workflow (`integrations/github`)
- VS Code extension (`extensions/vscode`)
- Docker Compose deployment stack (`infrastructure/`)

## Phase 5: Hardening & 1.0 Release
- Multi-worker horizontal scaling & caching
- Extended CVE feed synchronization for offline air-gapped deployments
- End-to-end Playwright suite & load benchmarks
- Stable 1.0.0 release
