# Database Schema — ShadeGuard

PostgreSQL is the primary production database (with SQLite supported for zero-dependency local single-node development via SQLAlchemy 2.0 ORM).

## Core Tables

### `tenants`
- `id` (String UUID, PK)
- `name` (String, unique)
- `slug` (String, unique, indexed)
- `allow_remote_ai` (Boolean, default `False`)
- `created_at` (DateTime UTC)

### `users`
- `id` (String UUID, PK)
- `tenant_id` (FK -> `tenants.id`, indexed)
- `email` (String, unique, indexed)
- `username` (String, unique)
- `password_hash` (String, nullable for OAuth-only users)
- `role` (Enum: `admin`, `security_engineer`, `developer`, `viewer`)
- `auth_provider` (String: `local` | `github`)
- `is_active` (Boolean, default `True`)
- `created_at` (DateTime UTC)

### `projects`
- `id` (String UUID, PK)
- `tenant_id` (FK -> `tenants.id`, indexed)
- `name` (String)
- `description` (Text)
- `criticality` (String: `low` | `medium` | `high` | `critical`)
- `created_at` (DateTime UTC)

### `repositories`
- `id` (String UUID, PK)
- `tenant_id` (FK -> `tenants.id`, indexed)
- `project_id` (FK -> `projects.id`, nullable, indexed)
- `name` (String)
- `source_type` (String: `local` | `git`)
- `location` (String — validated local path or safe HTTPS URL)
- `default_branch` (String, default `main`)
- `authorized` (Boolean, default `True`)
- `allow_remote_ai` (Boolean, default `False`)
- `last_scanned_at` (DateTime UTC, nullable)
- `created_at` (DateTime UTC)

### `scans`
- `id` (String UUID, PK)
- `tenant_id` (FK -> `tenants.id`, indexed)
- `repository_id` (FK -> `repositories.id`, indexed)
- `triggered_by` (FK -> `users.id`, nullable)
- `status` (String: `queued` | `running` | `completed` | `failed`)
- `scanners_used` (JSON list of strings)
- `summary_counts` (JSON dict: severity counts)
- `policy_passed` (Boolean, nullable)
- `duration_ms` (Integer, nullable)
- `error_message` (Text, nullable)
- `started_at` (DateTime UTC)
- `completed_at` (DateTime UTC, nullable)

### `findings`
- `id` (String UUID, PK)
- `tenant_id` (FK -> `tenants.id`, indexed)
- `scan_id` (FK -> `scans.id`, indexed)
- `repository_id` (FK -> `repositories.id`, indexed)
- `fingerprint` (String, indexed — stable hash for regression tracking)
- `category` (String: `sast` | `sca` | `secret` | `container` | `iac` | `api` | `license`)
- `scanner` (String)
- `rule_id` (String, indexed)
- `title` (String)
- `description` (Text)
- `severity` (String: `critical` | `high` | `medium` | `low` | `info`)
- `status` (String: `open` | `triaged` | `false_positive` | `resolved` | `accepted_risk`)
- `file_path` (String, nullable)
- `line_start` (Integer, nullable)
- `line_end` (Integer, nullable)
- `cwe_id` (String, nullable)
- `cve_id` (String, nullable)
- `package_name` (String, nullable)
- `package_version` (String, nullable)
- `fixed_version` (String, nullable)
- `redacted_snippet` (Text, nullable)
- `remediation` (Text, nullable)
- `metadata_json` (JSON)
- `first_seen_at` (DateTime UTC)
- `last_seen_at` (DateTime UTC)

### `dependencies` & `sboms`
- `dependencies`: Normalized component inventory (`scan_id`, `repository_id`, `name`, `version`, `ecosystem`, `license_id`, `purl`, `is_direct`).
- `sboms`: Stored SPDX 2.3 / CycloneDX 1.5 JSON artifacts (`scan_id`, `format`, `spec_version`, `document_json`, `created_at`).

### `security_policies`
- `id`, `tenant_id`, `name`, `description`, `enabled`, `max_critical`, `max_high`, `block_secrets`, `blocked_licenses` (JSON list), `created_at`.

### `ai_remediations`
- `id`, `tenant_id`, `finding_id`, `provider`, `model`, `root_cause`, `explanation`, `suggested_patch`, `confidence`, `approval_status` (`pending_approval` | `approved` | `rejected`), `approved_by`, `created_at`, `approved_at`.

### `integrations`, `notifications`, `audit_logs`
- `integrations`: Encrypted credentials (`encrypted_config`), provider type (`github`, `ollama`, `webhook`, `slack`).
- `notifications`: Alert records linked to scan/policy events (`read` status).
- `audit_logs`: Immutable security audit trail (`actor_id`, `action`, `resource_type`, `resource_id`, `details_json`, `ip_address`, `created_at`).
