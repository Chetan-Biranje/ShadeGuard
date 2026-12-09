# Changelog

All notable changes to ShadeGuard are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.0-alpha] - 2026-12-07

### Added
- Initial project governance, documentation suite (PRD, Architecture, Threat Model, Database Schema, API Spec, Implementation Plan).
- `packages/scanner-adapters`: Common `ScannerAdapter` interface, `NormalizedFinding` model, automatic secret redaction, built-in deterministic SAST, SCA, secret, Dockerfile, IaC, API spec, license, and SBOM (SPDX 2.3 & CycloneDX 1.5) analyzers, plus CLI adapters for Semgrep, Trivy, Gitleaks, Syft, Grype, OSV-Scanner, and Checkov.
- `packages/sdk`: Scanner Plugin SDK and typed API client.
- `cli`: `shadeguard` CLI for local authorized workspace scanning, policy evaluation, SBOM export, and SARIF/JSON/HTML/PDF-printable report export.
- `apps/api`: FastAPI backend with SQLAlchemy models, local auth + GitHub OAuth scaffold, RBAC, encrypted credentials, rate limiting, CSRF/SSRF protection, audit logging, and AI provider adapter (Ollama + optional cloud providers with redaction).
- `apps/worker`: Celery worker tasks for asynchronous scan orchestration.
- `apps/web`: Next.js + TypeScript + Tailwind security dashboard wired to backend API endpoints.
- `integrations/mcp`, `integrations/github`, `extensions/vscode`, and `infrastructure/docker-compose.yml`.
