# Contributing to ShadeGuard

Thank you for contributing to **ShadeGuard** by **ShadeX**!

## Ways to Contribute

- Implement new scanner adapters using `packages/sdk` and `packages/scanner-adapters`.
- Add defensive detection rules (SAST, IaC, Dockerfile, secret patterns, API spec checks).
- Improve dashboard UX, accessibility, and report exporters.
- Report bugs or propose features via `.github/ISSUE_TEMPLATE/`.

## Development Workflow

1. Fork `Chetan-Biranje/ShadeGuard` and create a feature branch from `main`.
2. Follow [docs/SETUP.md](docs/SETUP.md) to configure Python and Node environments.
3. Keep changes defensive-only: never add offensive exploitation, credential harvesting, or unauthorized scanning features.
4. Ensure all lint, type check, security check, and unit/integration tests pass before opening a PR:
   - Python: `ruff check .`, `mypy`, `bandit`, `pytest`
   - Web: `npm run lint`, `npm run typecheck`, `npm test`
5. Verify third-party license compatibility for any new dependency and update [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).

## Pull Request Guidelines

- Reference the related issue in your PR description.
- Include unit tests covering new rules, adapters, or API endpoints.
- Never commit real secrets, API keys, or proprietary target data (use clearly synthetic test fixtures in `examples/` or `tests/`).
