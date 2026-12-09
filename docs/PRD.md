# Product Requirements Document (PRD) — ShadeGuard

**Organization:** ShadeX  
**Product:** ShadeGuard (`Secure Code. Safer Software.`)  
**Repository:** `Chetan-Biranje/ShadeGuard`  
**License:** Apache 2.0  

## 1. Problem Statement

Engineering teams rely on fragmented security tools across SAST, SCA, secret scanning, container auditing, IaC/Kubernetes security, API spec analysis, license compliance, and SBOM generation. Findings live in incompatible JSON/SARIF formats, lack centralized policy gates, expose raw secrets in logs, and offer limited developer-friendly remediation guidance—especially in self-hosted or privacy-sensitive environments.

## 2. Target Users

1. **Application Developers**: Run local CLI scans, inspect IDE diagnostics, understand root causes, and apply human-reviewed fixes.
2. **DevSecOps / Security Engineers**: Configure policies, enforce CI/CD gates, triage vulnerabilities, audit exposed secrets, and export SARIF/PDF/SBOM compliance artifacts.
3. **Engineering Leads / Maintainers**: Track security posture trends, regression rates, open-source license compliance, and audit logs across repositories.

## 3. Core Functional Requirements

| ID | Module | Requirement | Priority |
|---|---|---|---|
| FR-01 | SAST & API Review | Detect code and OpenAPI/API spec weaknesses with file, line, CWE, and remediation hints. | P0 |
| FR-02 | Secret Detection | Detect API keys/tokens/private keys and redact matched values (`***REDACTED***`) before persistence or display. | P0 |
| FR-03 | SCA & Dependencies | Parse manifests/lockfiles (`requirements.txt`, `package.json`, `package-lock.json`, `pyproject.toml`, `go.mod`) and flag known vulnerable or unpinned packages. | P0 |
| FR-04 | Container & IaC | Audit Dockerfiles, Kubernetes YAML, Terraform `.tf`, and cloud config files for misconfigurations. | P0 |
| FR-05 | SBOM & Licenses | Generate valid SPDX 2.3 and CycloneDX 1.5 SBOMs and evaluate open-source license policy compliance. | P0 |
| FR-06 | Scanner Adapter Interface | Provide a documented `ScannerAdapter` ABC + plugin registry supporting Semgrep, Trivy, Gitleaks, Syft, Grype, OSV-Scanner, Checkov, and built-in deterministic analyzers. | P0 |
| FR-07 | Policy & Lifecycle | Support policy rules (max severity, license deny-lists, secret block) and vulnerability lifecycle states (`open`, `triaged`, `false_positive`, `resolved`, `accepted_risk`). | P0 |
| FR-08 | CLI & Reports | Provide `shadeguard` CLI with JSON, SARIF 2.1.0, HTML, and printable PDF report generation. | P0 |
| FR-09 | Backend API & Auth | Provide FastAPI REST API with RBAC (`admin`, `security_engineer`, `developer`, `viewer`), local auth, GitHub OAuth scaffold, tenant isolation, and audit logging. | P1 |
| FR-10 | Security Dashboard | Provide Next.js web UI covering all 19 security views with search, filters, severity badges, pagination, charts, loading/error states, and zero fake data. | P1 |
| FR-11 | AI Security Assistant | Provide local-first Ollama + optional cloud AI adapter with strict credential redaction, explicit remote-transmission consent, and human approval before patch application. | P1 |
| FR-12 | Ecosystem Integrations | Provide MCP server, GitHub App/Actions integration, VS Code extension, and Docker Compose deployment. | P2 |

## 4. Non-Functional Requirements

- **Defensive-Only Boundary**: Only authorized local paths and explicitly registered repositories may be scanned. No offensive exploitation or unauthorized network scanning.
- **No Fake Results**: Every dashboard widget, scan result, and report must reflect real persisted or live-executed scanner output. Unavailable external binaries must be reported transparently as `unavailable` capabilities.
- **Sandboxed Subprocesses**: Scanner binaries execute with `shell=False`, explicit timeouts, bounded output capture, and restricted environment variables.
- **Self-Hostable**: Runs locally via Python/Node or via Docker Compose with PostgreSQL, Redis, Celery, and optional Ollama.
