"""Provider-independent AI Security Assistant with strict redaction and human approval gating."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass

import httpx
from shadeguard_adapters.redaction import redact_text

from apps.api.config import get_settings
from apps.api.models import Finding, Repository, Tenant


class RemoteAINotAuthorizedError(PermissionError):
    """Raised when a remote AI provider is requested without explicit tenant & repository opt-in."""


@dataclass
class AIAnalysisOutput:
    provider: str
    model: str
    root_cause: str
    explanation: str
    suggested_patch: str
    confidence: str


class AIProvider(ABC):
    @abstractmethod
    def analyze(self, sanitized_prompt: str) -> AIAnalysisOutput:
        """Analyze a redacted security finding."""


class LocalRuleGuidanceProvider(AIProvider):
    """Deterministic offline defensive security guidance fallback when no LLM runtime is connected."""

    def __init__(self, finding: Finding) -> None:
        self.finding = finding

    def analyze(self, sanitized_prompt: str) -> AIAnalysisOutput:
        f = self.finding
        patch_hint = f.remediation or "Apply least-privilege and input validation controls."
        if f.cwe_id == "CWE-89":
            patch_hint = (
                "--- a/" + (f.file_path or "query.py") + "\n"
                "+++ b/" + (f.file_path or "query.py") + "\n"
                "@@ Parameterize SQL query @@\n"
                "- cursor.execute(f\"SELECT ... {user_input}\")\n"
                "+ cursor.execute(\"SELECT ... WHERE col = ?\", (user_input,))"
            )
        elif f.cwe_id == "CWE-798":
            patch_hint = (
                "--- a/" + (f.file_path or "config.py") + "\n"
                "+++ b/" + (f.file_path or "config.py") + "\n"
                "@@ Load credential from environment/vault @@\n"
                "- SECRET = \"***REDACTED***\"\n"
                "+ SECRET = os.environ[\"SHADEGUARD_APP_SECRET\"]"
            )
        elif f.cwe_id == "CWE-502":
            patch_hint = (
                "--- a/" + (f.file_path or "loader.py") + "\n"
                "+++ b/" + (f.file_path or "loader.py") + "\n"
                "@@ Replace unsafe deserialization with JSON / SafeLoader @@\n"
                "- obj = pickle.loads(raw_bytes)\n"
                "+ obj = json.loads(raw_bytes.decode('utf-8'))"
            )

        return AIAnalysisOutput(
            provider="local-rule-engine",
            model="shadeguard-deterministic-v1",
            root_cause=f"Rule {f.rule_id} ({f.cwe_id or f.category}) triggered in {f.file_path or 'target'}.",
            explanation=(
                f"{f.title}. {f.description} "
                f"Risk prioritization: {f.severity.upper()} severity in category '{f.category}'. "
                f"Recommended action: {f.remediation or 'Follow secure coding standards.'}"
            ),
            suggested_patch=patch_hint,
            confidence="high",
        )


class OllamaProvider(AIProvider):
    """Local Ollama LLM adapter."""

    def __init__(self, base_url: str, model: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model

    def analyze(self, sanitized_prompt: str) -> AIAnalysisOutput:
        payload = {
            "model": self.model,
            "prompt": sanitized_prompt,
            "stream": False,
            "format": "json",
        }
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(f"{self.base_url}/api/generate", json=payload)
            resp.raise_for_status()
            body = resp.json()
            raw_text = str(body.get("response", "{}"))
            parsed = json.loads(raw_text)
            return AIAnalysisOutput(
                provider="ollama",
                model=self.model,
                root_cause=redact_text(str(parsed.get("root_cause", "See explanation."))),
                explanation=redact_text(str(parsed.get("explanation", ""))),
                suggested_patch=redact_text(str(parsed.get("suggested_patch", ""))),
                confidence=str(parsed.get("confidence", "medium")),
            )


class OpenAICompatibleProvider(AIProvider):
    """Optional remote cloud AI adapter (requires explicit tenant + repo opt-in)."""

    def __init__(self, base_url: str, api_key: str, model: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model

    def analyze(self, sanitized_prompt: str) -> AIAnalysisOutput:
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        payload = {
            "model": self.model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a defensive AppSec assistant. Return JSON with keys: "
                        "root_cause, explanation, suggested_patch, confidence."
                    ),
                },
                {"role": "user", "content": sanitized_prompt},
            ],
            "response_format": {"type": "json_object"},
        }
        with httpx.Client(timeout=25.0) as client:
            resp = client.post(f"{self.base_url}/chat/completions", headers=headers, json=payload)
            resp.raise_for_status()
            content = resp.json()["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            return AIAnalysisOutput(
                provider="cloud-openai-compatible",
                model=self.model,
                root_cause=redact_text(str(parsed.get("root_cause", ""))),
                explanation=redact_text(str(parsed.get("explanation", ""))),
                suggested_patch=redact_text(str(parsed.get("suggested_patch", ""))),
                confidence=str(parsed.get("confidence", "medium")),
            )


def build_sanitized_prompt(finding: Finding) -> str:
    """Redact all credentials and sensitive tokens before constructing any AI prompt."""
    snippet = redact_text(finding.redacted_snippet or "")
    desc = redact_text(finding.description)
    return (
        "Analyze this defensive security finding and suggest a minimal remediation patch.\n"
        f"Rule: {finding.rule_id} | Severity: {finding.severity} | CWE: {finding.cwe_id or 'N/A'}\n"
        f"File: {finding.file_path or 'N/A'}:{finding.line_start or 0}\n"
        f"Title: {redact_text(finding.title)}\n"
        f"Description: {desc}\n"
        f"Redacted Snippet: {snippet}\n"
        "Respond strictly with JSON keys: root_cause, explanation, suggested_patch, confidence."
    )


def analyze_finding_with_guardrails(
    *,
    finding: Finding,
    repo: Repository,
    tenant: Tenant,
    requested_provider: str = "auto",
) -> AIAnalysisOutput:
    """Enforce redaction and remote-transmission consent before running AI remediation analysis."""
    settings = get_settings()
    sanitized_prompt = build_sanitized_prompt(finding)

    if requested_provider == "cloud":
        if not (tenant.allow_remote_ai and repo.allow_remote_ai):
            raise RemoteAINotAuthorizedError(
                "Remote cloud AI transmission is blocked unless explicitly authorized on both tenant and repository."
            )
        if not settings.openai_api_key:
            raise ValueError("Cloud AI provider requested, but SHADEGUARD_OPENAI_API_KEY is not configured.")
        return OpenAICompatibleProvider(
            base_url=settings.openai_base_url,
            api_key=settings.openai_api_key,
            model=settings.openai_model,
        ).analyze(sanitized_prompt)

    if requested_provider in {"ollama", "auto"}:
        try:
            return OllamaProvider(base_url=settings.ollama_base_url, model=settings.ollama_model).analyze(
                sanitized_prompt
            )
        except Exception:
            if requested_provider == "ollama":
                raise

    return LocalRuleGuidanceProvider(finding).analyze(sanitized_prompt)
