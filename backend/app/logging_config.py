"""Structured JSON logging with expanded secret-pattern and path redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone
from typing import Any

_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(gh[pousr]_[A-Za-z0-9_]{16,})"),
    re.compile(r"(github_pat_[A-Za-z0-9_]{16,})"),
    re.compile(r"(sk-[A-Za-z0-9_-]{16,})"),
    re.compile(r"(AIza[0-9A-Za-z\-_]{30,})"),
    re.compile(r"(xox[baprs]-[0-9A-Za-z\-]{10,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----)"),
    re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"(?i)((?:password|passwd|secret|api[_-]?key|access[_-]?token|x-api-key)\s*[:=]\s*)[^\s,;\"']+"),
    re.compile(r"(https?://)[^@\s/]+:[^@\s/]+@"),
)

_ABS_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"[A-Za-z]:\\[^\s\"']+"),
    re.compile(r"(?<!:)//?(?:Users|home|tmp|var|etc|opt|srv|root)/[^\s\"']+"),
)

_STANDARD_RECORD_KEYS = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "message",
        "taskName",
    }
)


def redact_secrets(text: str) -> str:
    """Redact common token, credential, auth header, and private-key patterns."""
    redacted = text
    for pattern in _TOKEN_PATTERNS:
        if pattern.pattern.startswith("(https?://)"):
            redacted = pattern.sub(r"\1[REDACTED]@", redacted)
        elif pattern.groups >= 2:
            redacted = pattern.sub(r"\1[REDACTED]", redacted)
        else:
            redacted = pattern.sub("[REDACTED]", redacted)
    return redacted


def sanitize_external_message(text: str) -> str:
    """Redact secrets and strip host absolute paths from API-facing error messages."""
    cleaned = redact_secrets(text)
    for pattern in _ABS_PATH_PATTERNS:
        cleaned = pattern.sub("[REDACTED_PATH]", cleaned)
    return cleaned


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line structured JSON."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage()),
        }

        for key, value in record.__dict__.items():
            if key not in _STANDARD_RECORD_KEYS and not key.startswith("_"):
                if isinstance(value, str):
                    payload[key] = redact_secrets(value)
                elif isinstance(value, dict):
                    payload[key] = {
                        k: redact_secrets(v) if isinstance(v, str) else v
                        for k, v in value.items()
                    }
                else:
                    payload[key] = value

        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))

        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging(level: str = "INFO", use_json: bool = True) -> None:
    """Configure root logger deterministically without duplicating handlers."""
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    for existing in list(root.handlers):
        root.removeHandler(existing)

    handler = logging.StreamHandler(sys.stdout)
    if use_json:
        handler.setFormatter(JsonLogFormatter())
    else:
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
        )
    root.addHandler(handler)

    logging.getLogger("uvicorn.access").setLevel(logging.INFO)
    logging.getLogger("aiosqlite").setLevel(logging.WARNING)
