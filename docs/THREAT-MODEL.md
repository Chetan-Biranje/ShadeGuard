# Threat model

Assets include private source, credentials found in source, GitHub installation tokens, scan artifacts, configuration and audit integrity. Trust boundaries run between the operator and workspace, scanner binaries and staged source, tenant users and platform services, workers and repository providers, and AI providers and platform data.

| Threat | Phase 1 control | Hosted requirement |
| --- | --- | --- |
| Unauthorized targets | Required confirmation, local directory only, no Git clone or remote scan commands | Verify ownership and installation permission at scheduling and execution |
| Traversal and special files | Descriptor-relative file reads, skip symbolic and hard links, reject absolute paths outside snapshot and parent traversal in reports | Immutable snapshots, read-only mounts and isolated worker identity |
| Secrets and private code disclosure | Raw reports stay in memory, scanner stderr discarded, child environment scrubbed, metrics disabled, fixed allowlist of output fields | Egress deny by default, encrypted credentials, retention limits, redaction verification |
| Scanner compromise or resource exhaustion | Trusted executables, bounded source and stdout, wall-clock timeout and process group cleanup | Non-root sandbox, no network, seccomp, cgroups and bounded temporary disk |
| False clean result | Invalid reports and missing or failed engines fail the gate | Versioned contracts, explicit partial coverage and database freshness policy |
| Cross-tenant access | No hosted users or accounts yet | Tenant-scoped keys and foreign keys, RLS and authorization tests across all data paths |
| Session abuse and malicious provider requests | No server in Phase 1 | CSRF tokens on cookie endpoints, rotated sessions, SSRF-resistant outbound clients, rate limits and signed webhook replay defense |
| Prompt injection or unsafe patch | No AI calls in Phase 1 | Treat source as data, prohibit tool calls from model output, require human approval tied to a revision |

The operator controls PATH and the cache directory. Avoid scanning a changing tree or directory containing mounted external files. Snapshot staging is not a hostile-filesystem sandbox. Relative filenames can contain sensitive metadata. Untrusted rule configuration and workspace-defined plugins are outside the Phase 1 interface.
