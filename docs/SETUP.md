# Developer Setup Guide

## Prerequisites

- Python 3.11+ (tested on Python 3.13)
- Node.js 20+ and npm
- Git
- Optional external scanners on `PATH`: `semgrep`, `trivy`, `gitleaks`, `syft`, `grype`, `osv-scanner`, `checkov`
- Optional Docker & Docker Compose for containerized PostgreSQL, Redis, Celery, and Ollama

## 1. Python Setup

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -e ./packages/scanner-adapters -e ./packages/sdk -e ./cli
pip install -r apps/api/requirements.txt
```

## 2. Run Phase 1 CLI

```bash
shadeguard scanners
shadeguard scan ./examples/vulnerable-sample --format json
shadeguard scan ./examples/vulnerable-sample --format sarif --out scan.sarif
shadeguard sbom ./examples/vulnerable-sample --format cyclonedx --out sbom.cdx.json
```

## 3. Start Backend API

```bash
# Optional environment variables:
# SHADEGUARD_DATABASE_URL=sqlite:///./shadeguard.db
# SHADEGUARD_SECRET_KEY=<random-secret>
# SHADEGUARD_ALLOWED_SCAN_ROOTS=C:\path\to\workspace

uvicorn apps.api.main:app --reload --port 8000
```

## 4. Start Frontend Dashboard (`apps/web`)

```bash
cd apps/web
npm install
npm run dev
```

Open `http://localhost:3000`.
