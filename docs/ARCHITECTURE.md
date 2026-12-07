# Architecture

Phase 1 is a single Python package with no application runtime dependencies. The CLI stages the target, executes adapters serially, validates JSON output and emits a normalized report. Adapters implement executable resolution inputs, an argument-vector builder, acceptable status codes, and normalization. The runner applies a wall-clock timeout, kills the engine process group and bounds stdout. The snapshot excludes linked files, VCS metadata, selected vendor directories and special files.

## Hosted architecture

Next.js, React, TypeScript, Tailwind and shadcn/ui provide the dashboard. FastAPI owns authorization and domain logic. PostgreSQL and SQLAlchemy store tenant-scoped records. Celery workers consume scan IDs from Redis, then reload authorization and lease the scan before staging source. Workers launch a disposable scan sandbox with read-only source, no credentials, egress restrictions, and CPU, memory, storage and time limits. A transaction persists normalized results, lifecycle transitions and outbox events. GitHub webhooks and user requests enqueue the same scan flow.

API calls derive tenant membership from the server-side session. GitHub OAuth links an identity, while GitHub App installations grant narrowly scoped repository access. Local authentication uses a memory-hard password hash and session rotation. Separate credentials for the request service, worker and migrations. A Compose profile will provide a local deployment with internal service networks and explicit backups and migrations.

Provider-independent AI processes a minimized, redacted payload. Local Ollama is the first provider. A cloud provider requires per-request authorization for private code. Suggested patches are stored as proposals tied to source revisions, reviewed by a human, and applied through a separate permission-checked operation.

## Repository layout

| Directory | Responsibility |
| --- | --- |
| cli | Phase 1 command and scanner runtime |
| packages/scanner-adapters | Adapter contribution contract |
| packages/sdk, packages/ui | Planned typed client and shared frontend components |
| apps/web, apps/api, apps/worker | Planned hosted services |
| extensions/vscode, integrations/github, integrations/mcp | Planned developer integrations |
| infrastructure | Planned deployment assets |
| docs, tests, examples, scripts, .github | Design, verification and maintenance |
