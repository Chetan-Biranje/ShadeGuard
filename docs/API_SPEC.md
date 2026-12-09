# API Specification — ShadeGuard REST API v1

**Base URL:** `/api/v1`  
**Auth:** `Authorization: Bearer <jwt>` (or secure session cookie + `X-CSRF-Token` on mutations)

## Endpoints

### Health & Capabilities
- `GET /health` — Service liveness/readiness & database connectivity.
- `GET /api/v1/scanners` — List registered scanner adapters, version, categories, and binary availability status.

### Authentication & Users
- `POST /api/v1/auth/register` — Register local user (bootstrap admin for first tenant user, developer thereafter).
- `POST /api/v1/auth/login` — Authenticate local user, returns JWT + user profile.
- `GET /api/v1/auth/github/status` — Check GitHub OAuth configuration status.
- `GET /api/v1/auth/me` — Current authenticated user & tenant context.
- `GET /api/v1/users` — List tenant users (Admin).
- `PATCH /api/v1/users/{user_id}/role` — Update user role (Admin).

### Projects & Repositories
- `GET /api/v1/projects` / `POST /api/v1/projects`
- `GET /api/v1/repositories` / `POST /api/v1/repositories` — Validates local path confinement or SSRF-safe Git URL.
- `DELETE /api/v1/repositories/{repo_id}`

### Scans & Findings
- `POST /api/v1/scans` — Trigger a real scan on an authorized repository (sync in local dev or Celery queued).
- `GET /api/v1/scans` — Paginated scan history with status & summary counts.
- `GET /api/v1/scans/{scan_id}` — Scan detail, regression delta vs previous scan, and policy evaluation.
- `GET /api/v1/findings` — Searchable, filterable, paginated findings (`category`, `severity`, `status`, `repository_id`, `q`).
- `PATCH /api/v1/findings/{finding_id}` — Update lifecycle status (`open`, `triaged`, `false_positive`, `resolved`, `accepted_risk`).

### Dependencies, SBOM & Licenses
- `GET /api/v1/dependencies` — Discovered packages, versions, ecosystems, and license compliance status.
- `GET /api/v1/sboms` / `GET /api/v1/sboms/{sbom_id}/download` — Export SPDX 2.3 or CycloneDX 1.5 JSON.
- `GET /api/v1/licenses/summary` — License distribution and policy compliance summary.

### Policies, AI Assistant & Reports
- `GET /api/v1/policies` / `POST /api/v1/policies` / `PATCH /api/v1/policies/{policy_id}`
- `POST /api/v1/ai/analyze` — Redacts secrets, checks authorization, generates root cause & patch suggestion (`pending_approval`).
- `POST /api/v1/ai/remediations/{rem_id}/decision` — Human approval (`approved` / `rejected`) required before applying any patch.
- `GET /api/v1/ai/remediations` — List AI remediation records.
- `GET /api/v1/reports/export` — Export scan report in `json`, `sarif`, `html`, or `pdf` (valid PDF 1.4 binary).

### Operations, Integrations, Notifications & Audit
- `GET /api/v1/overview` — Aggregated real metrics for the Security Overview dashboard.
- `GET /api/v1/notifications` / `POST /api/v1/notifications/{id}/read`
- `GET /api/v1/integrations` / `POST /api/v1/integrations` (encrypts secret fields at rest, validates webhook URLs against SSRF).
- `GET /api/v1/audit-logs` — Paginated immutable audit log viewer (Admin / Security Engineer).
- `GET /api/v1/settings` / `PATCH /api/v1/settings` — Tenant security defaults (`allow_remote_ai`, scan root info).
