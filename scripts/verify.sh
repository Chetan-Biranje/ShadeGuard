#!/usr/bin/env bash
set -euo pipefail
ruff check packages cli apps integrations tests
mypy packages/scanner-adapters packages/sdk cli apps/api
bandit -r packages apps cli integrations -x tests -ll
pytest -q
