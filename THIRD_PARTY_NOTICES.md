# Third-party engines

This source distribution contains original ShadeGuard rules and adapters. It does not bundle scanner binaries, upstream rule packs, scanner databases or commercial engine components. Operators install and maintain their chosen engine releases separately. These are upstream project license identifiers, with links to review at the exact tag before redistribution.

| Component | Upstream license | Phase 1 evaluation |
| --- | --- | --- |
| [Semgrep Community Edition](https://github.com/semgrep/semgrep) | LGPL-2.1 | Local JSON CLI adapter. Rules downloaded from the registry can have separate terms. |
| [Trivy](https://github.com/aquasecurity/trivy) | Apache-2.0 | Filesystem vulnerability JSON v2 adapter. Treat the vulnerability database and its upstream data separately. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | MIT | v8 CLI using the directory command introduced in the v8.19 series. |
| [Syft](https://github.com/anchore/syft) | Apache-2.0 | Candidate for SPDX and CycloneDX. |
| [Grype](https://github.com/anchore/grype) | Apache-2.0 | Candidate for SBOM-based dependency and container vulnerability scans. |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Apache-2.0 | Candidate for lockfile advisory coverage. Evaluate offline mode before enabling. |
| [Checkov](https://github.com/bridgecrewio/checkov) | Apache-2.0 | Candidate for IaC and Kubernetes checks. Evaluate local-only execution. |

Before distributing a release with bundled dependencies, inventory the exact artifacts and transitive dependencies, verify signatures and license terms, preserve license and notice files, and meet relevant LGPL source and replacement obligations. Review registry rules, advisories and database terms separately. Engine compatibility requires a successful live acceptance run for the selected versions.
