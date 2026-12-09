# Third-Party License Notices

ShadeGuard is licensed under the **Apache License 2.0**.

## Integrated External Security Engines (Invoked as Optional External CLIs)

ShadeGuard **does not bundle** third-party scanner binaries in its source distribution; instead, `packages/scanner-adapters` invokes user-installed binaries via subprocess interfaces. Contributors and operators must comply with each upstream engine's license when installing them in containers or CI environments:

| Engine | Upstream Repository | License | Compatibility Notes |
|---|---|---|---|
| Semgrep | `semgrep/semgrep` | LGPL-2.1 | Invoked as external CLI subprocess; no static linking. |
| Trivy | `aquasecurity/trivy` | Apache-2.0 | Permissive; compatible with Apache-2.0. |
| Gitleaks | `gitleaks/gitleaks` | MIT | Permissive; compatible with Apache-2.0. |
| Syft | `anchore/syft` | Apache-2.0 | Permissive; compatible with Apache-2.0. |
| Grype | `anchore/grype` | Apache-2.0 | Permissive; compatible with Apache-2.0. |
| OSV-Scanner | `google/osv-scanner` | Apache-2.0 | Permissive; compatible with Apache-2.0. |
| Checkov | `bridgecrewio/checkov` | Apache-2.0 | Permissive; compatible with Apache-2.0. |

## Core Runtime Dependencies

- **Python**: FastAPI (MIT), SQLAlchemy (MIT), Pydantic (MIT), Typer (MIT), Cryptography (Apache-2.0 / BSD), PyJWT (MIT), HTTPX (BSD-3-Clause), Celery (BSD-3-Clause), PyYAML (MIT).
- **Frontend**: Next.js (MIT), React (MIT), TypeScript (Apache-2.0), Tailwind CSS (MIT), Lucide Icons (ISC).
