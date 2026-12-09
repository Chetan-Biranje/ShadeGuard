$ErrorActionPreference = "Stop"
Write-Host "==> Running Ruff lint..."
.\.venv\Scripts\ruff.exe check packages cli apps integrations tests
Write-Host "==> Running Mypy type checks..."
.\.venv\Scripts\mypy.exe packages/scanner-adapters packages/sdk cli apps/api
Write-Host "==> Running Bandit security checks..."
.\.venv\Scripts\bandit.exe -r packages apps cli integrations -x tests -ll
Write-Host "==> Running Pytest suite..."
.\.venv\Scripts\pytest.exe -q
