# Product requirements

ShadeGuard turns findings from established security engines into a common workflow for developers and AppSec teams. A user can identify affected code or dependencies, decide what needs fixing, and verify remediation after a rescan.

## Phase 1 acceptance

- An operator explicitly confirms authorization to scan a local directory and can select individual engines.
- A successful run consumes actual engine reports. Failed or malformed engine output prevents the run from passing a CI gate.
- Findings expose scanner, rule or advisory ID, severity, relative path, and location or dependency versions where applicable. Credential matches, code snippets and raw diagnostics are excluded from reports.
- Installation instructions describe preloading vulnerability databases. Unit tests exercise success, failure, redaction, limits and gating. Live acceptance requires all three engines to report their categories against controlled fixtures.

## Platform requirements

| Area | Planned capabilities |
| --- | --- |
| Security coverage | Container images, Dockerfiles, IaC, Kubernetes, OpenAPI, cloud configuration, license compliance, SPDX and CycloneDX, and supply chain checks |
| Triage | Project and repository ownership, finding status, assignments, severity, policy exceptions, regressions, scan history and notification delivery |
| Dashboard | Overview, projects, repositories, vulnerabilities, dependencies, exposed secrets, container and infrastructure security, SBOM, licenses, policies, AI assistant, scans, reports, notifications, integrations, audit, users and settings |
| Dashboard usability | Keyboard navigation, accessible tables and charts with equivalent tabular data, severity labels, filtering, pagination and explicit loading and error states |
| Developer tools | REST API, CLI, VS Code, GitHub App, GitHub Actions, webhooks, defensive MCP and scanner SDK |
| Reports | JSON first, then SARIF, HTML and PDF |
| Assistant | Root cause, remediation, false-positive review, prioritization, reporting and learning. Ollama first, cloud opt-in, human approval for changes |

Track completion rate by engine, triage time, remediation verification rate, false-positive reopen rate and number of reports with redaction violations. Establish baselines during the pilot.
