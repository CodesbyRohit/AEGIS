"""Strict secret redaction for evidence snippets before persistence, logging, or API output."""

from __future__ import annotations

import re

from ..logging_config import redact_secrets

_KV_SECRET_RE = re.compile(
    r"""(?i)((?:password|passwd|secret|api[_-]?key|client[_-]?secret|jwt[_-]?secret|auth[_-]?secret|access[_-]?token|token)\s*[:=]\s*['"])([^'"]{6,})(['"])"""
)
_DB_URI_PW_RE = re.compile(
    r"""((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/'"]+:)([^@\s/'"]{4,})(@)"""
)
_PEM_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]+PRIVATE KEY-----|$)"
)


def redact_evidence(text: str, raw_secret: str | None = None, *, max_length: int = 1200) -> str:
    """Replace any known raw secret value and common credential patterns with `[REDACTED]`."""
    sanitized = text
    if raw_secret and len(raw_secret) >= 4:
        sanitized = sanitized.replace(raw_secret, "[REDACTED]")
    sanitized = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", sanitized)
    sanitized = _DB_URI_PW_RE.sub(r"\1[REDACTED]\3", sanitized)
    sanitized = _KV_SECRET_RE.sub(r"\1[REDACTED]\3", sanitized)
    sanitized = redact_secrets(sanitized)
    sanitized = sanitized.strip()
    if not sanitized:
        return "[REDACTED]"
    if len(sanitized) > max_length:
        sanitized = sanitized[: max_length - 12] + "...[TRUNCATED]"
    return sanitized
