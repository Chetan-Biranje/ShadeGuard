"""Built-in deterministic defensive security analyzers (SAST, Secrets, SCA, Container/IaC, API)."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

import yaml

from shadeguard_adapters.base import ScannerAdapter, iter_workspace_files
from shadeguard_adapters.models import (
    DependencyComponent,
    FindingCategory,
    NormalizedFinding,
    ScanConfig,
    ScannerMetadata,
    Severity,
)
from shadeguard_adapters.redaction import (
    REDACTED_TOKEN,
    SECRET_VALUE_PATTERNS,
    mask_secret,
    redact_text,
    shannon_entropy,
)


def _relpath(fpath: Path, root: Path) -> str:
    if root.is_file():
        return fpath.name
    try:
        return fpath.relative_to(root).as_posix()
    except ValueError:
        return fpath.as_posix()


def _safe_read_text(fpath: Path) -> str | None:
    try:
        raw = fpath.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


class BuiltinSASTAdapter(ScannerAdapter):
    """AST-based Python SAST, multi-language code pattern rules, and OpenAPI spec reviewer."""

    CODE_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".sh", ".bash"}
    SPEC_NAMES = {"openapi.yaml", "openapi.yml", "openapi.json", "swagger.yaml", "swagger.yml", "swagger.json"}

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id="builtin-sast",
            name="ShadeGuard Built-in SAST & API Reviewer",
            categories=[FindingCategory.SAST, FindingCategory.API],
            description="Deterministic Python AST and multi-language SAST plus OpenAPI security checks.",
            external_binary=None,
            license="Apache-2.0",
        )

    def is_available(self) -> bool:
        return True

    def scan(
        self,
        target_path: Path,
        config: ScanConfig,
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        findings: list[NormalizedFinding] = []
        for fpath in iter_workspace_files(target_path, config):
            rel = _relpath(fpath, target_path)
            name_lower = fpath.name.lower()
            if name_lower in self.SPEC_NAMES:
                text = _safe_read_text(fpath)
                if text:
                    findings.extend(self._scan_openapi_spec(rel, text))
                continue

            if fpath.suffix.lower() not in self.CODE_SUFFIXES:
                continue
            text = _safe_read_text(fpath)
            if not text:
                continue

            if fpath.suffix.lower() == ".py":
                findings.extend(self._scan_python_ast(rel, text))
            elif fpath.suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
                findings.extend(self._scan_js_ts(rel, text))
            elif fpath.suffix.lower() in {".sh", ".bash"}:
                findings.extend(self._scan_shell(rel, text))
        return findings, []

    def _scan_python_ast(self, rel: str, text: str) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        lines = text.splitlines()
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError:
            return findings

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                call_name = self._call_name(node.func)
                lineno = getattr(node, "lineno", 1)
                snippet = redact_text(lines[lineno - 1].strip()) if 0 < lineno <= len(lines) else None

                if call_name in {"eval", "exec"}:
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.SAST,
                            scanner="builtin-sast",
                            rule_id="SG-SAST-001",
                            title=f"Dangerous dynamic code execution via {call_name}()",
                            description=f"Calling {call_name}() on untrusted input allows arbitrary Python execution.",
                            severity=Severity.HIGH,
                            file_path=rel,
                            line_start=lineno,
                            line_end=getattr(node, "end_lineno", lineno),
                            cwe_id="CWE-95",
                            redacted_snippet=snippet,
                            remediation="Replace eval()/exec() with ast.literal_eval() or an explicit dispatch table.",
                        )
                    )
                elif call_name in {"os.system", "os.popen"}:
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.SAST,
                            scanner="builtin-sast",
                            rule_id="SG-SAST-002",
                            title=f"Shell command execution via {call_name}()",
                            description=(
                                "OS shell invocation is vulnerable to command injection "
                                "if arguments include user input."
                            ),
                            severity=Severity.HIGH,
                            file_path=rel,
                            line_start=lineno,
                            line_end=getattr(node, "end_lineno", lineno),
                            cwe_id="CWE-78",
                            redacted_snippet=snippet,
                            remediation="Use subprocess.run([...], shell=False) with strict argument arrays.",
                        )
                    )
                elif call_name.startswith("subprocess.") and self._has_kw_true(node, "shell"):
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.SAST,
                            scanner="builtin-sast",
                            rule_id="SG-SAST-002",
                            title="Subprocess invoked with shell=True",
                            description=(
                                "Passing shell=True invokes a system shell and "
                                "introduces command injection risk."
                            ),
                            severity=Severity.HIGH,
                            file_path=rel,
                            line_start=lineno,
                            line_end=getattr(node, "end_lineno", lineno),
                            cwe_id="CWE-78",
                            redacted_snippet=snippet,
                            remediation="Pass an argument list and set shell=False.",
                        )
                    )
                elif call_name in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load"}:
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.SAST,
                            scanner="builtin-sast",
                            rule_id="SG-SAST-003",
                            title=f"Unsafe binary deserialization via {call_name}()",
                            description=(
                                "Deserializing untrusted pickle/marshal data can lead "
                                "to arbitrary code execution."
                            ),
                            severity=Severity.CRITICAL,
                            file_path=rel,
                            line_start=lineno,
                            line_end=getattr(node, "end_lineno", lineno),
                            cwe_id="CWE-502",
                            redacted_snippet=snippet,
                            remediation="Use JSON or schema-validated formats instead of pickle/marshal.",
                        )
                    )
                elif call_name == "yaml.load" and not self._has_safe_loader(node):
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.SAST,
                            scanner="builtin-sast",
                            rule_id="SG-SAST-003",
                            title="Unsafe yaml.load() without SafeLoader",
                            description="PyYAML yaml.load() without SafeLoader can instantiate arbitrary objects.",
                            severity=Severity.HIGH,
                            file_path=rel,
                            line_start=lineno,
                            line_end=getattr(node, "end_lineno", lineno),
                            cwe_id="CWE-502",
                            redacted_snippet=snippet,
                            remediation="Use yaml.safe_load() instead of yaml.load().",
                        )
                    )
                elif call_name in {"hashlib.md5", "hashlib.sha1"} and not self._has_kw_false(node, "usedforsecurity"):
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.SAST,
                            scanner="builtin-sast",
                            rule_id="SG-SAST-005",
                            title=f"Weak cryptographic hash algorithm {call_name}()",
                            description=(
                                "MD5 and SHA-1 are collision-prone and unsuitable "
                                "for security-sensitive hashing."
                            ),
                            severity=Severity.MEDIUM,
                            file_path=rel,
                            line_start=lineno,
                            line_end=getattr(node, "end_lineno", lineno),
                            cwe_id="CWE-328",
                            redacted_snippet=snippet,
                            remediation="Use SHA-256/SHA-3 for integrity or scrypt/Argon2 for passwords.",
                        )
                    )
                elif self._has_kw_false(node, "verify") and call_name.startswith(("requests.", "httpx.")):
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.SAST,
                            scanner="builtin-sast",
                            rule_id="SG-SAST-006",
                            title="TLS certificate verification disabled (verify=False)",
                            description="Disabling TLS certificate validation exposes HTTP requests to MITM attacks.",
                            severity=Severity.HIGH,
                            file_path=rel,
                            line_start=lineno,
                            line_end=getattr(node, "end_lineno", lineno),
                            cwe_id="CWE-295",
                            redacted_snippet=snippet,
                            remediation="Remove verify=False and supply a valid CA bundle if needed.",
                        )
                    )
                elif call_name.endswith(".execute") and node.args and self._is_dynamic_sql(node.args[0]):
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.SAST,
                            scanner="builtin-sast",
                            rule_id="SG-SAST-004",
                            title="Potential SQL injection via formatted query string",
                            description="SQL query appears constructed with f-strings, %, or + concatenation.",
                            severity=Severity.HIGH,
                            file_path=rel,
                            line_start=lineno,
                            line_end=getattr(node, "end_lineno", lineno),
                            cwe_id="CWE-89",
                            redacted_snippet=snippet,
                            remediation="Use parameterized queries or bound ORM parameters.",
                        )
                    )

            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "DEBUG":
                        if isinstance(node.value, ast.Constant) and node.value.value is True:
                            lineno = getattr(node, "lineno", 1)
                            findings.append(
                                NormalizedFinding(
                                    category=FindingCategory.SAST,
                                    scanner="builtin-sast",
                                    rule_id="SG-SAST-007",
                                    title="Hardcoded DEBUG = True",
                                    description=(
                                        "Debug mode enabled in source may leak stack traces "
                                        "and internal settings."
                                    ),
                                    severity=Severity.MEDIUM,
                                    file_path=rel,
                                    line_start=lineno,
                                    cwe_id="CWE-489",
                                    redacted_snippet=lines[lineno - 1].strip() if 0 < lineno <= len(lines) else None,
                                    remediation="Control debug flags via environment variables defaulting to False.",
                                )
                            )
        return findings

    def _scan_js_ts(self, rel: str, text: str) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        rules: list[tuple[str, re.Pattern[str], str, Severity, str, str]] = [
            (
                "SG-SAST-008",
                re.compile(r"\bdangerouslySetInnerHTML\b|\binnerHTML\s*="),
                "Potential DOM XSS sink (innerHTML / dangerouslySetInnerHTML)",
                Severity.HIGH,
                "CWE-79",
                "Sanitize HTML with DOMPurify or render safe React text nodes.",
            ),
            (
                "SG-SAST-001",
                re.compile(r"\beval\s*\(|\bnew\s+Function\s*\("),
                "Dynamic JavaScript execution (eval / new Function)",
                Severity.HIGH,
                "CWE-95",
                "Avoid eval() and new Function(); parse structured JSON instead.",
            ),
            (
                "SG-SAST-006",
                re.compile(r"rejectUnauthorized\s*:\s*false"),
                "TLS validation disabled (rejectUnauthorized: false)",
                Severity.HIGH,
                "CWE-295",
                "Enable certificate verification (rejectUnauthorized: true).",
            ),
            (
                "SG-SAST-002",
                re.compile(r"\bchild_process\.(?:exec|execSync)\s*\("),
                "Shell execution via child_process.exec",
                Severity.HIGH,
                "CWE-78",
                "Use execFile/spawn with argument arrays and shell: false.",
            ),
        ]
        for idx, line in enumerate(text.splitlines(), start=1):
            for rule_id, pattern, title, severity, cwe, remediation in rules:
                if pattern.search(line):
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.SAST,
                            scanner="builtin-sast",
                            rule_id=rule_id,
                            title=title,
                            description=f"Matched {title} at {rel}:{idx}.",
                            severity=severity,
                            file_path=rel,
                            line_start=idx,
                            cwe_id=cwe,
                            redacted_snippet=redact_text(line.strip()),
                            remediation=remediation,
                        )
                    )
        return findings

    def _scan_shell(self, rel: str, text: str) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        pipe_pattern = re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:sh|bash|zsh)\b")
        for idx, line in enumerate(text.splitlines(), start=1):
            if pipe_pattern.search(line):
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.SAST,
                        scanner="builtin-sast",
                        rule_id="SG-SAST-009",
                        title="Remote script piped directly to shell",
                        description=(
                            "Downloading and piping remote scripts directly to a shell "
                            "prevents checksum verification."
                        ),
                        severity=Severity.HIGH,
                        file_path=rel,
                        line_start=idx,
                        cwe_id="CWE-494",
                        redacted_snippet=redact_text(line.strip()),
                        remediation="Download the artifact, verify its SHA-256 digest/signature, then execute.",
                    )
                )
        return findings

    def _scan_openapi_spec(self, rel: str, text: str) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        try:
            doc = json.loads(text) if rel.endswith(".json") else yaml.safe_load(text)
        except Exception:
            return findings
        if not isinstance(doc, dict):
            return findings

        servers = doc.get("servers") or []
        if isinstance(servers, list):
            for server in servers:
                if isinstance(server, dict):
                    url = str(server.get("url", ""))
                    if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
                        findings.append(
                            NormalizedFinding(
                                category=FindingCategory.API,
                                scanner="builtin-sast",
                                rule_id="SG-API-002",
                                title="Insecure HTTP server URL in API specification",
                                description=f"API server '{url}' uses plaintext HTTP instead of HTTPS.",
                                severity=Severity.MEDIUM,
                                file_path=rel,
                                line_start=1,
                                cwe_id="CWE-319",
                                remediation="Enforce HTTPS for all non-local API server endpoints.",
                            )
                        )

        components = doc.get("components") or {}
        sec_schemes = components.get("securitySchemes") if isinstance(components, dict) else None
        global_sec = doc.get("security")
        if not sec_schemes and not global_sec:
            findings.append(
                NormalizedFinding(
                    category=FindingCategory.API,
                    scanner="builtin-sast",
                    rule_id="SG-API-001",
                    title="API specification defines no securitySchemes or global security",
                    description="OpenAPI document lacks authentication scheme definitions.",
                    severity=Severity.MEDIUM,
                    file_path=rel,
                    line_start=1,
                    cwe_id="CWE-306",
                    remediation=(
                        "Define components.securitySchemes and apply security requirements "
                        "to protected operations."
                    ),
                )
            )

        paths = doc.get("paths") or {}
        if isinstance(paths, dict):
            sensitive_names = {"password", "secret", "token", "api_key", "apikey", "access_token"}
            for path_str, methods in paths.items():
                if not isinstance(methods, dict):
                    continue
                for method, op in methods.items():
                    if not isinstance(op, dict):
                        continue
                    for param in op.get("parameters", []) or []:
                        if (
                            isinstance(param, dict)
                            and param.get("in") == "query"
                            and str(param.get("name", "")).lower() in sensitive_names
                        ):
                            findings.append(
                                NormalizedFinding(
                                    category=FindingCategory.API,
                                    scanner="builtin-sast",
                                    rule_id="SG-API-003",
                                    title="Sensitive credential accepted in URL query parameter",
                                    description=(
                                        f"{str(method).upper()} {path_str} accepts "
                                        f"'{param.get('name')}' via query string."
                                    ),
                                    severity=Severity.HIGH,
                                    file_path=rel,
                                    line_start=1,
                                    cwe_id="CWE-598",
                                    remediation=(
                                        "Pass credentials via Authorization headers or request "
                                        "bodies over HTTPS, never query strings."
                                    ),
                                )
                            )
        return findings

    @staticmethod
    def _call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = BuiltinSASTAdapter._call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

    @staticmethod
    def _has_kw_true(node: ast.Call, kw_name: str) -> bool:
        return any(
            kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        )

    @staticmethod
    def _has_kw_false(node: ast.Call, kw_name: str) -> bool:
        return any(
            kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is False
            for kw in node.keywords
        )

    @staticmethod
    def _has_safe_loader(node: ast.Call) -> bool:
        for kw in node.keywords:
            if kw.arg == "Loader":
                name = BuiltinSASTAdapter._call_name(kw.value)
                if "SafeLoader" in name or "CSafeLoader" in name:
                    return True
        return False

    @staticmethod
    def _is_dynamic_sql(arg: ast.AST) -> bool:
        if isinstance(arg, ast.JoinedStr):
            return True
        if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
            return True
        if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
            return True
        return False


class BuiltinSecretAdapter(ScannerAdapter):
    """Detects hardcoded secrets, private keys, and high-entropy credentials with automatic redaction."""

    ASSIGN_RE = re.compile(
        r"""(?i)\b(password|passwd|secret|secret_key|api_key|apikey|access_token|auth_token|client_secret)\b\s*[:=]\s*["']([^"'\r\n]{8,})["']"""
    )
    PLACEHOLDER_VALUES = {"changeme", "example", "placeholder", "your_api_key", "redacted", "***redacted***"}

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id="builtin-secrets",
            name="ShadeGuard Built-in Secret Detector",
            categories=[FindingCategory.SECRET],
            description="Detects hardcoded tokens, keys, passwords, and private keys with automatic redaction.",
            external_binary=None,
            license="Apache-2.0",
        )

    def is_available(self) -> bool:
        return True

    def scan(
        self,
        target_path: Path,
        config: ScanConfig,
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        findings: list[NormalizedFinding] = []
        for fpath in iter_workspace_files(target_path, config):
            rel = _relpath(fpath, target_path)
            text = _safe_read_text(fpath)
            if not text:
                continue

            for idx, line in enumerate(text.splitlines(), start=1):
                matched = False
                for pattern_name, pattern in SECRET_VALUE_PATTERNS:
                    m = pattern.search(line)
                    if m:
                        matched = True
                        raw_secret = m.group(0)
                        preview = mask_secret(raw_secret)
                        findings.append(
                            NormalizedFinding(
                                category=FindingCategory.SECRET,
                                scanner="builtin-secrets",
                                rule_id=f"SG-SEC-{pattern_name.upper()}",
                                title=f"Exposed secret matching {pattern_name}",
                                description=(
                                    f"Potential credential detected ({preview}). "
                                    "Raw secret automatically redacted."
                                ),
                                severity=Severity.CRITICAL,
                                file_path=rel,
                                line_start=idx,
                                cwe_id="CWE-798",
                                redacted_snippet=redact_text(line.strip()),
                                remediation=(
                                    "Revoke and rotate the exposed credential, then load "
                                    "secrets from a vault or environment variables."
                                ),
                                metadata={"secret_type": pattern_name, "redacted_match": preview},
                            )
                        )
                        break

                if matched:
                    continue

                assign_match = self.ASSIGN_RE.search(line)
                if assign_match:
                    key_name = assign_match.group(1)
                    val = assign_match.group(2)
                    val_lower = val.lower()
                    if any(ph in val_lower for ph in self.PLACEHOLDER_VALUES) or val.startswith("${"):
                        continue
                    entropy = shannon_entropy(val)
                    if entropy >= 2.8 or len(val) >= 10:
                        findings.append(
                            NormalizedFinding(
                                category=FindingCategory.SECRET,
                                scanner="builtin-secrets",
                                rule_id="SG-SEC-HARDCODED-ASSIGNMENT",
                                title=f"Hardcoded credential assignment ({key_name})",
                                description=(
                                    f"Hardcoded secret value assigned to '{key_name}' "
                                    f"(entropy={entropy:.2f})."
                                ),
                                severity=Severity.HIGH,
                                file_path=rel,
                                line_start=idx,
                                cwe_id="CWE-798",
                                redacted_snippet=f"{key_name} = '{REDACTED_TOKEN}'",
                                remediation="Move credential to environment variables or a dedicated secrets manager.",
                                metadata={"secret_type": key_name, "entropy": round(entropy, 2)},
                            )
                        )
        return findings, []


class BuiltinSCAAdapter(ScannerAdapter):
    """Parses package manifests/lockfiles, extracts SBOM components, checks curated CVEs & license rules."""

    # Curated baseline advisory database (version tuple upper-bound exclusive)
    BASELINE_ADVISORIES: dict[str, tuple[tuple[int, ...], str, str, Severity, str]] = {
        "pyyaml": ((5, 4), "5.4.1", "CVE-2020-14343", Severity.CRITICAL, "Arbitrary code execution in full_load"),
        "urllib3": ((1, 26, 19), "1.26.19", "CVE-2024-37891", Severity.MEDIUM, "Proxy-Authorization header leakage"),
        "requests": ((2, 32, 0), "2.32.0", "CVE-2024-35195", Severity.MEDIUM, "Session TLS verify reuse bypass"),
        "fastapi": ((0, 109, 1), "0.109.1", "CVE-2024-24762", Severity.HIGH, "ReDoS in multipart form parsing"),
        "jinja2": ((3, 1, 4), "3.1.4", "CVE-2024-34064", Severity.MEDIUM, "HTML attribute injection in xmlattr"),
        "cryptography": ((42, 0, 4), "42.0.4", "CVE-2024-26130", Severity.HIGH, "NULL pointer dereference in PKCS12"),
        "django": ((4, 2, 11), "4.2.11", "CVE-2024-27351", Severity.HIGH, "Potential ReDoS in Truncator"),
        "pillow": ((10, 3, 0), "10.3.0", "CVE-2024-28219", Severity.HIGH, "Buffer overflow in _imagingcms.c"),
        "lodash": ((4, 17, 21), "4.17.21", "CVE-2021-23337", Severity.HIGH, "Command injection via template"),
        "minimist": ((1, 2, 6), "1.2.6", "CVE-2021-44906", Severity.CRITICAL, "Prototype pollution"),
        "axios": ((1, 6, 0), "1.6.0", "CVE-2023-45857", Severity.MEDIUM, "XSRF-TOKEN exposure on cross-site requests"),
        "next": ((14, 2, 10), "14.2.10", "CVE-2024-46982", Severity.HIGH, "Cache poisoning vulnerability"),
    }

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id="builtin-sca",
            name="ShadeGuard Built-in SCA & License Analyzer",
            categories=[FindingCategory.SCA, FindingCategory.LICENSE],
            description="Parses Python/JS/Go manifests, checks baseline advisories, pinning, and license policy.",
            external_binary=None,
            license="Apache-2.0",
        )

    def is_available(self) -> bool:
        return True

    def scan(
        self,
        target_path: Path,
        config: ScanConfig,
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        findings: list[NormalizedFinding] = []
        components: list[DependencyComponent] = []
        blocked = {lic.upper() for lic in config.blocked_licenses}

        for fpath in iter_workspace_files(target_path, config):
            rel = _relpath(fpath, target_path)
            name = fpath.name.lower()
            text = _safe_read_text(fpath)
            if not text:
                continue

            if name == "requirements.txt" or (name.startswith("requirements") and name.endswith(".txt")):
                comps, fnds = self._parse_requirements(rel, text)
                components.extend(comps)
                findings.extend(fnds)
            elif name == "package.json":
                comps, fnds = self._parse_package_json(rel, text, blocked)
                components.extend(comps)
                findings.extend(fnds)
            elif name == "package-lock.json":
                comps, fnds = self._parse_package_lock(rel, text, blocked)
                components.extend(comps)
                findings.extend(fnds)
            elif name == "go.mod":
                comps, fnds = self._parse_go_mod(rel, text)
                components.extend(comps)
                findings.extend(fnds)

        return findings, components

    def _parse_requirements(
        self, rel: str, text: str
    ) -> tuple[list[DependencyComponent], list[NormalizedFinding]]:
        components: list[DependencyComponent] = []
        findings: list[NormalizedFinding] = []
        req_re = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=|!=|>|<)?\s*([^\s;#]+)?")

        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "-r", "--")):
                continue
            m = req_re.match(stripped)
            if not m:
                continue
            pkg = m.group(1).lower()
            op = m.group(2) or ""
            ver = (m.group(3) or "unspecified").strip()

            components.append(
                DependencyComponent(
                    name=pkg,
                    version=ver,
                    ecosystem="pypi",
                    purl=f"pkg:pypi/{pkg}@{ver}",
                    file_path=rel,
                    is_direct=True,
                )
            )
            if op != "==" or ver == "unspecified":
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.SCA,
                        scanner="builtin-sca",
                        rule_id="SG-SCA-UNPINNED",
                        title=f"Unpinned Python dependency '{pkg}'",
                        description=f"Dependency '{stripped}' in {rel} is not strictly pinned with '=='.",
                        severity=Severity.LOW,
                        file_path=rel,
                        line_start=idx,
                        package_name=pkg,
                        package_version=ver,
                        cwe_id="CWE-1104",
                        remediation="Pin exact package versions (e.g. pkg==1.2.3) or maintain a verified lockfile.",
                    )
                )
            self._check_advisory(pkg, ver, rel, idx, findings)
        return components, findings

    def _parse_package_json(
        self, rel: str, text: str, blocked_licenses: set[str]
    ) -> tuple[list[DependencyComponent], list[NormalizedFinding]]:
        components: list[DependencyComponent] = []
        findings: list[NormalizedFinding] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return components, findings
        if not isinstance(data, dict):
            return components, findings

        root_license = data.get("license")
        if isinstance(root_license, str) and root_license.upper() in blocked_licenses:
            findings.append(
                NormalizedFinding(
                    category=FindingCategory.LICENSE,
                    scanner="builtin-sca",
                    rule_id="SG-LIC-BLOCKED",
                    title=f"Disallowed open-source license '{root_license}'",
                    description=f"Package manifest {rel} declares license '{root_license}', blocked by policy.",
                    severity=Severity.HIGH,
                    file_path=rel,
                    line_start=1,
                    remediation="Replace component or request legal/security policy exception.",
                )
            )

        for section in ("dependencies", "devDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg, raw_ver in deps.items():
                ver_str = str(raw_ver).lstrip("^~>=< ")
                components.append(
                    DependencyComponent(
                        name=pkg,
                        version=ver_str or "unspecified",
                        ecosystem="npm",
                        purl=f"pkg:npm/{pkg}@{ver_str or 'unspecified'}",
                        file_path=rel,
                        is_direct=True,
                    )
                )
                self._check_advisory(pkg.lower(), ver_str, rel, 1, findings)
        return components, findings

    def _parse_package_lock(
        self, rel: str, text: str, blocked_licenses: set[str]
    ) -> tuple[list[DependencyComponent], list[NormalizedFinding]]:
        components: list[DependencyComponent] = []
        findings: list[NormalizedFinding] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return components, findings
        packages = data.get("packages") if isinstance(data, dict) else None
        if not isinstance(packages, dict):
            return components, findings

        for pkg_path, info in packages.items():
            if not pkg_path or not isinstance(info, dict):
                continue
            pkg_name = pkg_path.split("node_modules/")[-1]
            ver = str(info.get("version", "unspecified"))
            lic = info.get("license")
            lic_str = str(lic) if isinstance(lic, str) else None
            components.append(
                DependencyComponent(
                    name=pkg_name,
                    version=ver,
                    ecosystem="npm",
                    license_id=lic_str,
                    purl=f"pkg:npm/{pkg_name}@{ver}",
                    file_path=rel,
                    is_direct=False,
                )
            )
            if lic_str and lic_str.upper() in blocked_licenses:
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.LICENSE,
                        scanner="builtin-sca",
                        rule_id="SG-LIC-BLOCKED",
                        title=f"Blocked dependency license '{lic_str}' on {pkg_name}",
                        description=f"Transitive dependency {pkg_name}@{ver} uses license '{lic_str}'.",
                        severity=Severity.HIGH,
                        file_path=rel,
                        package_name=pkg_name,
                        package_version=ver,
                        remediation="Remove or replace the dependency carrying a disallowed license.",
                    )
                )
            self._check_advisory(pkg_name.lower(), ver, rel, 1, findings)
        return components, findings

    def _parse_go_mod(
        self, rel: str, text: str
    ) -> tuple[list[DependencyComponent], list[NormalizedFinding]]:
        components: list[DependencyComponent] = []
        req_re = re.compile(r"^\s*([^\s]+)\s+(v[^\s]+)")
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith(("module ", "go ", "//", "require (", ")")):
                continue
            stripped = stripped.removeprefix("require ").strip()
            m = req_re.match(stripped)
            if m:
                mod, ver = m.group(1), m.group(2)
                components.append(
                    DependencyComponent(
                        name=mod,
                        version=ver,
                        ecosystem="golang",
                        purl=f"pkg:golang/{mod}@{ver}",
                        file_path=rel,
                        is_direct=True,
                    )
                )
        return components, []

    def _check_advisory(
        self,
        pkg: str,
        version: str,
        rel: str,
        line: int,
        findings: list[NormalizedFinding],
    ) -> None:
        advisory = self.BASELINE_ADVISORIES.get(pkg)
        if not advisory or not version or version == "unspecified":
            return
        max_vuln_tuple, fixed, cve, severity, summary = advisory
        parsed = self._version_tuple(version)
        if parsed and parsed < max_vuln_tuple:
            findings.append(
                NormalizedFinding(
                    category=FindingCategory.SCA,
                    scanner="builtin-sca",
                    rule_id=f"SG-SCA-{cve}",
                    title=f"Vulnerable dependency {pkg}@{version} ({cve})",
                    description=f"{summary}. Affected version {version} is below fixed version {fixed}.",
                    severity=severity,
                    file_path=rel,
                    line_start=line,
                    cve_id=cve,
                    cwe_id="CWE-1104",
                    package_name=pkg,
                    package_version=version,
                    fixed_version=fixed,
                    remediation=f"Upgrade {pkg} to {fixed} or newer.",
                )
            )

    @staticmethod
    def _version_tuple(ver: str) -> tuple[int, ...] | None:
        nums = re.findall(r"\d+", ver.split("-")[0])
        if not nums:
            return None
        return tuple(int(n) for n in nums[:3])


class BuiltinContainerIaCAdapter(ScannerAdapter):
    """Audits Dockerfiles, Kubernetes YAML manifests, and Terraform/HCL cloud configurations."""

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            id="builtin-iac",
            name="ShadeGuard Built-in Container & IaC Auditor",
            categories=[FindingCategory.CONTAINER, FindingCategory.IAC],
            description="Audits Dockerfiles, Kubernetes manifests, and Terraform configurations.",
            external_binary=None,
            license="Apache-2.0",
        )

    def is_available(self) -> bool:
        return True

    def scan(
        self,
        target_path: Path,
        config: ScanConfig,
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        findings: list[NormalizedFinding] = []
        for fpath in iter_workspace_files(target_path, config):
            rel = _relpath(fpath, target_path)
            name = fpath.name
            text = _safe_read_text(fpath)
            if not text:
                continue

            if name == "Dockerfile" or name.startswith("Dockerfile.") or fpath.suffix.lower() == ".dockerfile":
                findings.extend(self._scan_dockerfile(rel, text))
            elif fpath.suffix.lower() in {".yaml", ".yml"}:
                findings.extend(self._scan_k8s_yaml(rel, text))
            elif fpath.suffix.lower() in {".tf", ".hcl"}:
                findings.extend(self._scan_terraform(rel, text))
        return findings, []

    def _scan_dockerfile(self, rel: str, text: str) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        has_user = False
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            upper = stripped.upper()
            if upper.startswith("USER ") and "ROOT" not in upper:
                has_user = True
            if upper.startswith("FROM "):
                image = stripped[5:].strip().split()[0]
                if image.lower() != "scratch" and (":latest" in image or (":" not in image and "@" not in image)):
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.CONTAINER,
                            scanner="builtin-iac",
                            rule_id="SG-DOCKER-002",
                            title=f"Unpinned container base image '{image}'",
                            description="Using ':latest' or untagged base images produces non-reproducible builds.",
                            severity=Severity.MEDIUM,
                            file_path=rel,
                            line_start=idx,
                            cwe_id="CWE-1104",
                            redacted_snippet=stripped,
                            remediation="Pin the base image to an explicit version tag and SHA-256 digest.",
                        )
                    )
            if upper.startswith(("ENV ", "ARG ")) and re.search(r"(?i)\b(password|secret|token|api_key)\b", stripped):
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.CONTAINER,
                        scanner="builtin-iac",
                        rule_id="SG-DOCKER-004",
                        title="Potential secret defined in Dockerfile ENV/ARG",
                        description="Secrets in Dockerfile ENV or ARG persist in image layer history.",
                        severity=Severity.HIGH,
                        file_path=rel,
                        line_start=idx,
                        cwe_id="CWE-798",
                        redacted_snippet=redact_text(stripped),
                        remediation="Use BuildKit secret mounts (--mount=type=secret) or runtime secret injection.",
                    )
                )
            if re.search(r"\b(?:curl|wget)\b.*\|\s*(?:sh|bash)\b", stripped, re.IGNORECASE):
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.CONTAINER,
                        scanner="builtin-iac",
                        rule_id="SG-DOCKER-003",
                        title="Remote script piped to shell in Dockerfile RUN",
                        description="Piping remote scripts directly to shell bypasses integrity verification.",
                        severity=Severity.HIGH,
                        file_path=rel,
                        line_start=idx,
                        cwe_id="CWE-494",
                        redacted_snippet=stripped,
                        remediation="Download the binary, verify its SHA-256 checksum, then execute.",
                    )
                )
            if upper.startswith("ADD HTTP://"):
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.CONTAINER,
                        scanner="builtin-iac",
                        rule_id="SG-DOCKER-005",
                        title="Insecure ADD over plaintext HTTP",
                        description="ADD over http:// is susceptible to tampering in transit.",
                        severity=Severity.MEDIUM,
                        file_path=rel,
                        line_start=idx,
                        cwe_id="CWE-319",
                        redacted_snippet=stripped,
                        remediation="Use COPY or curl over HTTPS with checksum verification.",
                    )
                )

        if not has_user:
            findings.append(
                NormalizedFinding(
                    category=FindingCategory.CONTAINER,
                    scanner="builtin-iac",
                    rule_id="SG-DOCKER-001",
                    title="Container defaults to root USER",
                    description="Dockerfile does not specify a non-root USER directive.",
                    severity=Severity.MEDIUM,
                    file_path=rel,
                    line_start=1,
                    cwe_id="CWE-250",
                    remediation="Create and switch to a non-root user (e.g., USER appuser).",
                )
            )
        return findings

    def _scan_k8s_yaml(self, rel: str, text: str) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        try:
            docs = list(yaml.safe_load_all(text))
        except Exception:
            return findings

        for doc in docs:
            if not isinstance(doc, dict):
                continue
            kind = str(doc.get("kind", ""))
            if kind not in {"Pod", "Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob"}:
                continue
            spec = doc.get("spec") or {}
            pod_spec: dict[str, Any] = (
                spec.get("template", {}).get("spec", {}) if kind != "Pod" else spec
            ) or {}
            if not isinstance(pod_spec, dict):
                continue

            if pod_spec.get("hostNetwork") is True or pod_spec.get("hostPID") is True:
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.IAC,
                        scanner="builtin-iac",
                        rule_id="SG-K8S-004",
                        title=f"Kubernetes {kind} shares host namespace (hostNetwork/hostPID)",
                        description="Sharing hostNetwork or hostPID weakens container isolation.",
                        severity=Severity.HIGH,
                        file_path=rel,
                        line_start=1,
                        cwe_id="CWE-250",
                        remediation="Disable hostNetwork and hostPID unless strictly required by CNI/node agents.",
                    )
                )

            containers = pod_spec.get("containers") or []
            if not isinstance(containers, list):
                continue
            for container in containers:
                if not isinstance(container, dict):
                    continue
                cname = container.get("name", "container")
                sc = container.get("securityContext") or {}
                if not isinstance(sc, dict):
                    sc = {}
                if sc.get("privileged") is True:
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.IAC,
                            scanner="builtin-iac",
                            rule_id="SG-K8S-001",
                            title=f"Privileged Kubernetes container '{cname}'",
                            description=(
                                "Running with securityContext.privileged=true grants "
                                "root-equivalent host access."
                            ),
                            severity=Severity.CRITICAL,
                            file_path=rel,
                            line_start=1,
                            cwe_id="CWE-250",
                            remediation="Set privileged: false and drop all unnecessary Linux capabilities.",
                        )
                    )
                if (
                    sc.get("runAsNonRoot") is not True
                    and pod_spec.get("securityContext", {}).get("runAsNonRoot") is not True
                ):
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.IAC,
                            scanner="builtin-iac",
                            rule_id="SG-K8S-002",
                            title=f"Container '{cname}' does not enforce runAsNonRoot",
                            description="Pod/container securityContext does not enforce runAsNonRoot: true.",
                            severity=Severity.MEDIUM,
                            file_path=rel,
                            line_start=1,
                            cwe_id="CWE-250",
                            remediation="Set securityContext.runAsNonRoot: true.",
                        )
                    )
                if sc.get("allowPrivilegeEscalation") is not False:
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.IAC,
                            scanner="builtin-iac",
                            rule_id="SG-K8S-003",
                            title=f"Container '{cname}' allows privilege escalation",
                            description="allowPrivilegeEscalation is not explicitly set to false.",
                            severity=Severity.MEDIUM,
                            file_path=rel,
                            line_start=1,
                            cwe_id="CWE-250",
                            remediation="Set securityContext.allowPrivilegeEscalation: false.",
                        )
                    )
                limits = (container.get("resources") or {}).get("limits")
                if not limits:
                    findings.append(
                        NormalizedFinding(
                            category=FindingCategory.IAC,
                            scanner="builtin-iac",
                            rule_id="SG-K8S-005",
                            title=f"Container '{cname}' missing CPU/memory resource limits",
                            description="Missing resource limits allows noisy-neighbor or DoS exhaustion.",
                            severity=Severity.LOW,
                            file_path=rel,
                            line_start=1,
                            cwe_id="CWE-770",
                            remediation="Define resources.limits.cpu and resources.limits.memory.",
                        )
                    )
        return findings

    def _scan_terraform(self, rel: str, text: str) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if "0.0.0.0/0" in stripped and ("cidr" in stripped.lower() or "ingress" in text.lower()):
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.IAC,
                        scanner="builtin-iac",
                        rule_id="SG-IAC-001",
                        title="Unrestricted ingress CIDR 0.0.0.0/0 in Terraform",
                        description=(
                            "Security rule exposes network ingress to the entire "
                            "public internet (0.0.0.0/0)."
                        ),
                        severity=Severity.HIGH,
                        file_path=rel,
                        line_start=idx,
                        cwe_id="CWE-284",
                        redacted_snippet=stripped,
                        remediation="Restrict cidr_blocks to explicit trusted IP ranges or VPN gateways.",
                    )
                )
            elif re.search(r'acl\s*=\s*"public-read(?:-write)?"', stripped):
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.IAC,
                        scanner="builtin-iac",
                        rule_id="SG-IAC-002",
                        title="Publicly readable/writable S3 bucket ACL",
                        description="Bucket ACL grants public access, risking unauthorized data exposure.",
                        severity=Severity.CRITICAL,
                        file_path=rel,
                        line_start=idx,
                        cwe_id="CWE-732",
                        redacted_snippet=stripped,
                        remediation="Set acl = 'private' and enable S3 Block Public Access.",
                    )
                )
            elif re.search(r"\b(?:encrypted|storage_encrypted)\s*=\s*false\b", stripped):
                findings.append(
                    NormalizedFinding(
                        category=FindingCategory.IAC,
                        scanner="builtin-iac",
                        rule_id="SG-IAC-003",
                        title="Storage encryption disabled in Terraform resource",
                        description="Cloud storage or database encryption-at-rest is explicitly disabled.",
                        severity=Severity.HIGH,
                        file_path=rel,
                        line_start=idx,
                        cwe_id="CWE-311",
                        redacted_snippet=stripped,
                        remediation="Set encrypted = true / storage_encrypted = true with KMS key management.",
                    )
                )
        return findings
