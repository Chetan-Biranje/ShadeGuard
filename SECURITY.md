# Security Policy

## Defensive Use Scope

ShadeGuard is designed strictly for **authorized defensive security analysis** of source repositories, containers, and infrastructure configurations owned or explicitly authorized by the operator.

## Reporting a Vulnerability

If you discover a security vulnerability in ShadeGuard (such as an authentication bypass, SSRF, path traversal, command injection in a scanner adapter, or secret leakage in logs/AI prompts):

1. **Do not** open a public GitHub issue with exploit details.
2. Report privately via GitHub Security Advisories on `Chetan-Biranje/ShadeGuard` or email `security@chetanbiranje.dev`.
3. Include reproduction steps, affected component/version, and potential impact.

We aim to acknowledge reports within 48 hours and publish coordinated remediation guidance once verified.

## Security Design Guarantees

- All external scanner invocations use argument arrays (`shell=False`) with timeout and memory/output bounds.
- Secret findings are automatically redacted (`***REDACTED***`) before persistence or AI summarization.
- Remote repository URLs and webhooks undergo SSRF validation (blocking loopback, link-local, RFC1918 private ranges, and non-HTTP(S) schemes unless explicitly allowlisted for self-hosted internal testing).
- AI remediation suggestions require explicit human approval before any patch is applied.
