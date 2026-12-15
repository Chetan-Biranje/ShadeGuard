# ShadeGuard

ShadeGuard is a ShadeX application security project for repositories you own or are authorized to inspect. Phase 1 provides a local Python CLI for static analysis, dependency vulnerability scanning, and working-tree secret detection.

## Features

- Static analysis with Semgrep
- Dependency vulnerability scanning with Trivy
- Working-tree secret detection with Gitleaks and credential value redaction
- Normalized JSON findings and severity-based CI gates

## Install and run

Use Python 3.11+ on a POSIX system. Install Semgrep Community Edition, Trivy, and Gitleaks from their upstream releases into a trusted location on your PATH. ShadeGuard ships its own small Python Semgrep ruleset and does not distribute the engines or download them at runtime.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
shadeguard --help
shadeguard scan ./authorized-project --authorized --engine semgrep --engine gitleaks --fail-on HIGH
```

Use Trivy's own download mode to provision an operator-controlled cache outside the scan target. Downloading databases requires registry access. Provision the Java index as well when your project needs it.

```sh
trivy --cache-dir "$TRIVY_CACHE" image --download-db-only
trivy --cache-dir "$TRIVY_CACHE" image --download-java-db-only
shadeguard scan ./authorized-project --authorized --trivy-cache "$TRIVY_CACHE" > ./scan.json
```

Without an explicit engine selection, ShadeGuard runs all three. Exit status **0** means all selected engines completed, **1** means a finding met the configured severity threshold, and **2** means an invalid request, staging failure, or incomplete scan. Inspect per-engine status in the JSON before consuming findings. Redirect JSON outside the target directory. Keep reports private because relative paths and package details can identify project internals.

### CLI exit codes

For a synthetic workspace such as `./sample-workspace`, interpret the status from [Install and run](#install-and-run) alongside the per-engine results.

| Code | Meaning | Next step |
| --- | --- | --- |
| 0 | All selected engines completed without triggering the configured failure threshold. | Review lower-severity findings too. |
| 1 | A finding reached the configured severity threshold. | Review the matching finding. |
| 2 | Invalid request, staging failure or incomplete scan. | Check the error and engine status before relying on results. |

See [CLI tests](tests/test_phase1.py) for failure cases.

## Development

```sh
python -m pip install -e '.[dev]'
python -m pytest
ruff check cli src tests
mypy --strict cli src
bandit -r cli -s B404,B603
```

The Bandit exclusions cover the deliberate use of subprocess with an argument array built by trusted adapters, without a shell. For a real-engine acceptance run after provisioning binaries and the cache, run `scripts/live-smoke.sh "$TRIVY_CACHE"`.

## Scope

Phase 1 scans a private copy of the working tree with documented exclusions. It does not scan Git history or remote URLs. The starter SAST rules cover two Python checks and do not provide comprehensive language coverage. Engines may apply their own ignore behavior and file-size limits. The CLI uses local scanner settings, a scrubbed environment and bounded execution, but it does not enforce OS-level sandboxing, network isolation, CPU limits, or memory limits. Use trusted binaries in a network-isolated environment when those controls are required. The dashboard, API, worker, database, third-party integrations and server deployment are planned.

See the [product requirements](docs/PRD.md), [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT-MODEL.md), [proposed database](docs/schema.sql), [proposed API](docs/openapi.yaml), [implementation plan](docs/IMPLEMENTATION.md), and [engine notices](THIRD_PARTY_NOTICES.md).

## First contribution

See [CONTRIBUTING.md](CONTRIBUTING.md) for the contribution workflow. Start with [this documentation issue](https://github.com/Chetan-Biranje/ShadeGuard/issues/2).

## Screenshots

<!-- Add a sanitized screenshot from a synthetic or public scan. -->

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [Getting started](docs/getting-started.md).
Report vulnerabilities using [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). Copyright 2026 Chetan Biranje.

## AI assistance

AI tools may assist with work in this repository. Contributors should review and verify AI-assisted changes before submitting them.
