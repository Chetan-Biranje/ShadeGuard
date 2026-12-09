# Threat Model — ShadeGuard

**Methodology:** STRIDE + Defensive Boundary Verification

## 1. Trust Boundaries

1. **Untrusted Input Boundary**: Uploaded/scanned repository files, dependency manifests, IaC files, and user-supplied API parameters. Scanned source code must **never** be executed (`exec`/`eval`/unsafe `yaml.load`).
2. **Subprocess Execution Boundary**: Invoking third-party scanner binaries (`semgrep`, `trivy`, `gitleaks`, `syft`, `grype`, `osv-scanner`, `checkov`).
3. **Network Egress Boundary**: Webhook deliveries, GitHub API calls, and optional cloud AI providers.
4. **Persistence & AI Context Boundary**: Storing findings and passing code snippets to AI models without leaking secrets.
5. **Tenant & Role Boundary**: Isolating multi-tenant organizations and enforcing least-privilege RBAC.

## 2. STRIDE Analysis & Mitigations

| Threat | Category | Vector | Mitigation in ShadeGuard |
|---|---|---|---|
| Arbitrary Command Execution via Repo Path / Branch Name | Tampering / EoP | Malicious repo path `; rm -rf /` passed to scanner CLI | `subprocess.run(..., shell=False)` with validated `list[str]` args; `--` flag separation; canonical path confinement to `ALLOWED_SCAN_ROOTS`. |
| Path Traversal in Local Scan API | Information Disclosure | `target_path=../../../../etc/passwd` | `os.path.realpath` / `Path.resolve().is_relative_to(root)` enforcement on every local scan request. |
| Server-Side Request Forgery (SSRF) | Information Disclosure | Webhook or repo URL pointing to `http://169.254.169.254/latest/meta-data` or `127.0.0.1` | `validate_safe_outbound_url()` resolves hostnames and rejects loopback, RFC1918, link-local, unspecified, and non-HTTP(S) schemes. |
| Secret Leakage via Findings / AI Prompts | Information Disclosure | Detected AWS/GitHub tokens saved in plaintext or sent to external LLM | `SecretRedactor` masks detected credentials immediately (`abcd...***REDACTED***`) before DB storage, report output, and AI prompt construction. |
| Unauthorized Remote Code Exfiltration | Information Disclosure | Private code silently sent to cloud AI API | `allow_remote_ai` defaults to `False`; remote AI providers raise `RemoteAINotAuthorizedError` unless explicitly enabled by admin/repo policy. |
| Malicious AI Remediation Patch | Integrity / Tampering | Auto-applying LLM-suggested diff without review | All remediation suggestions require explicit human approval (`approve` endpoint) and never auto-commit. |
| Cross-Tenant Data Access | EoP / Info Disclosure | Guessing UUIDs of another tenant's scan/findings | Mandatory `tenant_id` scoping on all SQLAlchemy queries + RBAC dependency checks. |
| Deserialization / YAML RCE | Tampering | Malicious Kubernetes YAML with Python tags | Strictly `yaml.safe_load()` for all YAML parsing; no `pickle` usage. |
| Brute Force / API DoS | Denial of Service | High-rate login or scan triggers | Sliding-window rate limiting middleware + subprocess CPU/memory/timeout limits (`MAX_SCAN_TIMEOUT_SECONDS`, `MAX_SCAN_FILES`). |
| Stored Credential Compromise | Information Disclosure | Plaintext GitHub/AI tokens in DB | Encrypted at rest via Fernet authenticated encryption; secrets masked in API responses. |
