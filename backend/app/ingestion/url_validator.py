"""Strict GitHub public HTTPS URL validator."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

from .models import IngestionError, IngestionErrorCode, ValidatedRepoUrl

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_DISALLOWED_LEADING_SCHEMES = (
    "git@",
    "ssh://",
    "git://",
    "file://",
    "ftp://",
    "http://",
    "javascript:",
    "data:",
)


def validate_github_repo_url(raw_url: str) -> ValidatedRepoUrl:
    """Validate and normalize a public GitHub HTTPS repository URL.

    Rejects:
    - non-HTTPS protocols (`http://`, `ssh://`, `git://`, `file://`, `git@github.com:...`)
    - embedded credentials (`user:pass@github.com`)
    - non-`github.com` hosts, subdomains, trailing-dot hosts, IP literals, non-443 ports
    - query strings, fragments, whitespace, control chars, backslashes, percent encoding
    - doubled slashes (`//`), traversal (`..`), extra path segments, or double `.git.git`
    """
    if not isinstance(raw_url, str):
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            "Repository URL must be a string.",
            http_status=422,
        )

    if _CONTROL_RE.search(raw_url):
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            "Repository URL must not contain control characters or newlines.",
            http_status=422,
        )

    cleaned = raw_url.strip(" ")
    if not cleaned:
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            "Repository URL must not be empty.",
            http_status=422,
        )

    if len(cleaned) > 300:
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            "Repository URL exceeds maximum allowed length (300 characters).",
            http_status=422,
        )

    if any(ch.isspace() for ch in cleaned):
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            "Repository URL must not contain whitespace or control characters.",
            http_status=422,
        )

    if "\\" in cleaned:
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            "Repository URL must not contain backslashes.",
            http_status=422,
        )

    lowered = cleaned.lower()
    if lowered.startswith(_DISALLOWED_LEADING_SCHEMES):
        raise IngestionError(
            IngestionErrorCode.UNSUPPORTED_PROTOCOL,
            "Only public HTTPS GitHub URLs (https://github.com/<owner>/<repo>) are supported.",
            http_status=422,
        )

    if "://" not in cleaned:
        raise IngestionError(
            IngestionErrorCode.UNSUPPORTED_PROTOCOL,
            "Repository URL must explicitly begin with https://github.com/.",
            http_status=422,
        )

    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise IngestionError(
            IngestionErrorCode.UNSUPPORTED_PROTOCOL,
            f"Unsupported protocol '{parsed.scheme}'. Only https:// is allowed.",
            http_status=422,
        )

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise IngestionError(
            IngestionErrorCode.CREDENTIALS_NOT_ALLOWED,
            "Repository URLs containing embedded credentials are not allowed.",
            http_status=422,
        )

    hostname = (parsed.hostname or "").lower()
    if hostname != "github.com":
        raise IngestionError(
            IngestionErrorCode.UNSUPPORTED_HOST,
            "Only public repositories hosted on github.com are supported.",
            http_status=422,
        )

    # Reject explicit trailing dot in authority (e.g. https://github.com./owner/repo)
    raw_host = parsed.netloc.split(":", 1)[0].lower()
    if raw_host != "github.com":
        raise IngestionError(
            IngestionErrorCode.UNSUPPORTED_HOST,
            "Repository host must match exact domain 'github.com'.",
            http_status=422,
        )

    if parsed.port is not None and parsed.port != 443:
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            "Non-standard ports are not allowed for GitHub repository URLs.",
            http_status=422,
        )

    if parsed.query or parsed.fragment or "?" in cleaned or "#" in cleaned:
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            "Repository URL must not include query strings or fragments.",
            http_status=422,
        )

    if "%" in parsed.path:
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            "Percent-encoded characters are not allowed in repository paths.",
            http_status=422,
        )

    if "//" in parsed.path:
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            "Repository URL path must not contain consecutive slashes.",
            http_status=422,
        )

    decoded_path = unquote(parsed.path)
    if "\\" in decoded_path or ".." in decoded_path.split("/"):
        raise IngestionError(
            IngestionErrorCode.UNSAFE_PATH,
            "Repository URL path contains unsafe traversal segments.",
            http_status=422,
        )

    stripped_path = parsed.path[:-1] if parsed.path.endswith("/") else parsed.path
    segments = stripped_path.lstrip("/").split("/") if stripped_path.lstrip("/") else []
    if len(segments) != 2 or not all(segments):
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            "Repository URL must contain exactly two path segments: /<owner>/<repo>.",
            http_status=422,
        )

    owner, raw_repo = segments
    repo = raw_repo[:-4] if raw_repo.endswith(".git") else raw_repo

    if not _OWNER_RE.match(owner) or owner.startswith("-") or owner.endswith("-"):
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            f"Invalid GitHub owner segment '{owner}'.",
            http_status=422,
        )

    if (
        not repo
        or repo in {".", ".."}
        or ".." in repo
        or repo.endswith(".")
        or repo.lower().endswith(".git")
        or not _REPO_RE.match(repo)
    ):
        raise IngestionError(
            IngestionErrorCode.INVALID_URL,
            f"Invalid GitHub repository name '{raw_repo}'.",
            http_status=422,
        )

    normalized_url = f"https://github.com/{owner}/{repo}"
    clone_url = f"{normalized_url}.git"

    return ValidatedRepoUrl(
        original_url=cleaned,
        normalized_url=normalized_url,
        clone_url=clone_url,
        owner=owner,
        repo=repo,
    )
