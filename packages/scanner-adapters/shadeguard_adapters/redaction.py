"""Automatic secret and credential redaction utilities."""

from __future__ import annotations

import math
import re

REDACTED_TOKEN = "***REDACTED***"

SECRET_VALUE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,255}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,128}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,99}\b")),
    ("openai_like_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,128}\b")),
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
    ),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    (
        "db_url_credentials",
        re.compile(r"\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://([^:/\s]+):([^@/\s]+)@"),
    ),
]


def mask_secret(value: str, visible_prefix: int = 4) -> str:
    """Mask a raw secret while preserving only a tiny non-sensitive prefix if long enough."""
    stripped = value.strip()
    if len(stripped) <= 8:
        return REDACTED_TOKEN
    prefix = stripped[:visible_prefix]
    return f"{prefix}...{REDACTED_TOKEN}"


def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def redact_text(text: str) -> str:
    """Redact known secret patterns and credential assignments from arbitrary text."""
    redacted = text
    for name, pattern in SECRET_VALUE_PATTERNS:
        if name == "db_url_credentials":
            redacted = pattern.sub(rf"\1://\2:{REDACTED_TOKEN}@", redacted)
        elif name == "private_key_block":
            redacted = pattern.sub(
                f"-----BEGIN PRIVATE KEY----- {REDACTED_TOKEN} -----END PRIVATE KEY-----",
                redacted,
            )
        else:
            redacted = pattern.sub(lambda m: mask_secret(m.group(0)), redacted)

    # Also redact explicit assignment patterns like password = "value" or api_key: 'value'
    assign_pattern = re.compile(
        r"""(?i)\b(password|passwd|pwd|secret|secret_key|api_key|apikey|access_token|auth_token|private_key|client_secret)\b(\s*[:=]\s*)(["'])([^"'\r\n]{4,})(\3)"""
    )
    redacted = assign_pattern.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED_TOKEN}{m.group(5)}",
        redacted,
    )
    return redacted
