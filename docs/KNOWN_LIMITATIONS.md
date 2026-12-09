# Known Limitations & Incomplete Features

This document transparently tracks current boundaries of the ShadeGuard MVP so operators never mistake unconfigured integrations for verified production guarantees.

1. **External Scanner Binaries**: Adapters for Semgrep, Trivy, Gitleaks, Syft, Grype, OSV-Scanner, and Checkov are implemented and tested against fixture outputs, and invoke real binaries when present on `PATH`. If a binary is not installed on the host, ShadeGuard reports it as `unavailable` and runs its built-in deterministic Python analyzers without fabricating external scanner findings.
2. **Offline Vulnerability Feed**: The built-in SCA analyzer checks a curated baseline advisory table for high-impact CVEs and flags unpinned dependencies; full real-time CVE coverage requires running `trivy`, `grype`, or `osv-scanner` with synced vulnerability databases.
3. **GitHub OAuth & Live Git Cloning**: Local authentication works out of the box. GitHub OAuth requires setting `SHADEGUARD_GITHUB_CLIENT_ID` and `SHADEGUARD_GITHUB_CLIENT_SECRET`. Remote Git cloning requires `git` on `PATH` and passes SSRF URL validation.
4. **AI Assistant Backends**: Ollama integration connects to `OLLAMA_BASE_URL` (default `http://localhost:11434`). When Ollama is unreachable and remote AI is disabled/unconfigured, the AI endpoint falls back to deterministic rule-based root-cause explanations (`provider="local-rule-engine"`) and explicitly states this in the response metadata.
5. **PDF Export**: Built-in PDF export generates a standards-compliant PDF 1.4 text/summary document with zero external C-library dependencies (e.g., WeasyPrint/GTK not required on Windows). Rich multi-page chart PDFs are planned for Phase 5.
6. **VS Code Extension**: Implemented as a TypeScript extension bridge invoking the `shadeguard` CLI; publishing `.vsix` to the VS Code Marketplace is not part of this repository setup.
