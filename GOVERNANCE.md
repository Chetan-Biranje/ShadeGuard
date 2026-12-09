# ShadeGuard Governance

## Project Structure

- **Organization**: ShadeX
- **Repository**: `Chetan-Biranje/ShadeGuard`
- **Website**: `shadeguard.chetanbiranje.dev`
- **License**: Apache License 2.0

## Roles

- **Lead Maintainer**: Responsible for release approvals, security advisories, and architectural direction (`Chetan Biranje`).
- **Module Maintainers**: Review pull requests for specific subsystems (`scanner-adapters`, `apps/api`, `apps/web`, `cli`, `integrations`).
- **Contributors**: Community members submitting issues, documentation, rules, or code via pull requests.

## Decision-Making

1. Architectural and security-boundary changes require an RFC or Architecture Decision Record (ADR) in `docs/`.
2. Any change affecting authentication, tenant isolation, SSRF guards, or scanner sandboxing requires maintainer security review.
3. All third-party tools or libraries must pass license compatibility verification against Apache 2.0 (see `docs/THIRD_PARTY_NOTICES.md`).
