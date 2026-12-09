# Architecture Design — ShadeGuard

## 1. System Overview

ShadeGuard follows a modular, API-first architecture organized into decoupled packages and applications:

```text
+-------------------+      +-------------------+      +----------------------+
|   Next.js Web UI  | ---> |   FastAPI API     | ---> |  PostgreSQL / SQLite |
|   (apps/web)      |      |   (apps/api)      |      |  (SQLAlchemy ORM)    |
+-------------------+      +-------------------+      +----------------------+
                                |        |
                                v        v
+-------------------+      +-------------------+      +----------------------+
|  ShadeGuard CLI   |      |  Celery Worker    | ---> |        Redis         |
|  (cli)            |      |  (apps/worker)    |      +----------------------+
+-------------------+      +-------------------+
         |                          |
         +------------+-------------+
                      v
        +------------------------------------+
        |   packages/scanner-adapters        |
        |   + packages/sdk                   |
        +------------------------------------+
          |               |                |
          v               v                v
   Built-in Engines   External CLIs    SBOM / Reports
   (SAST/Secrets/     (Semgrep, Trivy, (SPDX, CycloneDX,
    SCA/Docker/IaC)    Gitleaks, Syft,  SARIF, HTML, PDF)
                       Grype, OSV, Checkov)
```

## 2. Subsystems

### 2.1 Scanner Adapter Layer (`packages/scanner-adapters` & `packages/sdk`)
- **`ScannerAdapter` ABC**: Defines `metadata()`, `is_available()`, and `scan(target_path, config)`.
- **Built-in Deterministic Engines**: Always available in pure Python so scans function reliably offline and without external binaries:
  - `BuiltinSASTAdapter`: AST & pattern-based rules for Python, JS/TS, shell, and SQL injection/eval/deserialization/XSS/weak crypto + OpenAPI security checks.
  - `BuiltinSecretAdapter`: High-precision regex + Shannon entropy detector with automatic in-memory redaction (`redacted_preview`) before emitting `NormalizedFinding`.
  - `BuiltinSCAAdapter`: Dependency parser (`requirements.txt`, `pyproject.toml`, `package.json`, `package-lock.json`, `go.mod`) with curated local advisory index + license identification.
  - `BuiltinContainerIaCAdapter`: Dockerfile, Kubernetes YAML, Terraform HCL, and cloud configuration auditor.
  - `BuiltinSBOMGenerator`: Emits standards-compliant **SPDX 2.3** and **CycloneDX 1.5** JSON documents from discovered components.
- **External Engine Adapters**: Invokes `semgrep`, `trivy`, `gitleaks`, `syft`, `grype`, `osv-scanner`, and `checkov` via `SandboxedRunner` (`shell=False`, timeout enforcement, normalized JSON/SARIF parsing).

### 2.2 API & Security Controls (`apps/api`)
- **Authentication**: Password hashing via `hashlib.scrypt` with per-user salts + constant-time comparison; signed JWT access/session tokens; GitHub OAuth2 state-verified exchange scaffold.
- **RBAC & Tenant Isolation**: Every organization-scoped resource filters by `tenant_id` derived from the authenticated principal. Roles: `admin`, `security_engineer`, `developer`, `viewer`.
- **SSRF & Path Guards**:
  - Local workspace scanning restricts paths to configured `ALLOWED_SCAN_ROOTS` via canonical `Path.resolve()` checks.
  - Remote repository/webhook URLs pass `validate_safe_outbound_url()` (HTTPS/HTTP only, DNS resolution check blocking loopback, private RFC1918, link-local `169.254.0.0/16`, and multicast ranges).
- **Encrypted Credentials**: Integration tokens and webhook secrets encrypted at rest using Fernet (`AES-128-CBC + HMAC-SHA256`) derived from `SHADEGUARD_ENCRYPTION_KEY`.
- **Rate Limiting & CSRF**: Sliding-window per-IP/user rate limiter middleware and double-submit / header CSRF validation for cookie-authenticated mutations.
- **Audit Logging**: Append-only `audit_logs` table recording actor, action, resource, IP, status, and timestamp.

### 2.3 AI Security Assistant (`apps/api/services/ai_assistant.py`)
- **Provider-Independent Adapter**: `AIProvider` interface with `OllamaProvider` (local default), `OpenAICompatibleProvider` (opt-in), and deterministic `LocalRuleGuidanceProvider` fallback when no LLM runtime is active.
- **Privacy Guard**: `redact_for_ai()` strips secrets/tokens/PII and verifies `allow_remote_ai=True` on the repository/tenant policy before any non-local provider call.
- **Human-in-the-Loop Patching**: Patch proposals are stored with `status="pending_approval"` and require explicit engineer approval before export or application.
