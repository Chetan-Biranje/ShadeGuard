# Implementation plan

1. Ship the CLI, adapter contract, working-tree staging, normalized JSON and severity gate. Verify unit tests and record real-engine acceptance before tagging a supported release. Select exact scanner release versions after reviewing their advisories and exercising the live smoke test.
2. Add the PostgreSQL migrations, async job lifecycle, auth, repository authorization and read-only dashboard flows. Exercise retry, concurrent job deduplication and tenant separation. Enforce a sandbox before enabling scanning of hosted repositories.
3. Add lifecycle transitions and fingerprints that tolerate line movement, secure reporting, policy gates, audit, notifications, Ollama review, redaction checks and human patch approval.
4. Add the GitHub App and Actions integration, webhooks, VS Code, defensive MCP, scanner SDK and new engine adapters. Add SBOM, license, container, IaC, Kubernetes and API specification reviews.
5. Complete deployment hardening, accessibility, tests, operational documentation and governance before a stable release.

## Phase 1 verification boundary

Unit tests use synthetic analyzer payloads for deterministic parser and CLI checks. The production path calls executables on PATH and never substitutes test payloads. Run the opt-in live smoke test with installed analyzers and a preloaded Trivy database. Python static checks and Bandit are configured in CI. The proposed API and schema are design artifacts pending server implementation and integration testing.

## Known limitations

JSON is the only implemented export. Line-based fingerprints may change when code moves. Phase 1 has no historical scans, file inventory completeness guarantee, AI, dashboard, tenant isolation, service deployment, or integration credentials. Engine-specific output contracts and database freshness are part of release validation. Findings with the same rule, path, line and package share a fingerprint.

## Verified MVP baseline

On 7 December 2026, the live smoke script passed with Semgrep Community Edition 1.188.0, Trivy 0.77.0 with a preloaded vulnerability database, and Gitleaks 8.30.1. The smoke test confirmed a finding in each category and checked that the test credential value was absent from the JSON. Gitleaks also passed a separate zero-findings run. Ruff, strict mypy, Bandit with the documented subprocess exclusions, and 11 Pytest tests passed on Python 3.12. The wheel included the CLI entry point and the original Semgrep rules.
