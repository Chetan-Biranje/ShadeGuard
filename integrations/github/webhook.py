"""GitHub App webhook HMAC-SHA256 signature verification helper."""

from __future__ import annotations

import hashlib
import hmac


def verify_github_signature(payload_body: bytes, secret: str, signature_header: str | None) -> bool:
    """Verify X-Hub-Signature-256 header using constant-time comparison."""
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), payload_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)
