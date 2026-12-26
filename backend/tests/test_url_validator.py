"""Unit tests for strict GitHub public HTTPS URL validation."""

from __future__ import annotations

import pytest

from app.ingestion.models import IngestionError, IngestionErrorCode
from app.ingestion.url_validator import validate_github_repo_url


@pytest.mark.parametrize(
    ("raw_url", "expected_owner", "expected_repo", "expected_normalized"),
    [
        (
            "https://github.com/CodesbyRohit/AEGIS",
            "CodesbyRohit",
            "AEGIS",
            "https://github.com/CodesbyRohit/AEGIS",
        ),
        (
            "https://github.com/CodesbyRohit/AEGIS.git",
            "CodesbyRohit",
            "AEGIS",
            "https://github.com/CodesbyRohit/AEGIS",
        ),
        (
            "https://github.com/acme-org/my.repo_v2/",
            "acme-org",
            "my.repo_v2",
            "https://github.com/acme-org/my.repo_v2",
        ),
        (
            "  https://GITHUB.COM/vercel/next.js  ",
            "vercel",
            "next.js",
            "https://github.com/vercel/next.js",
        ),
    ],
)
def test_valid_github_urls(
    raw_url: str,
    expected_owner: str,
    expected_repo: str,
    expected_normalized: str,
) -> None:
    validated = validate_github_repo_url(raw_url)
    assert validated.owner == expected_owner
    assert validated.repo == expected_repo
    assert validated.normalized_url == expected_normalized
    assert validated.clone_url == f"{expected_normalized}.git"
    assert validated.host == "github.com"


@pytest.mark.parametrize(
    ("raw_url", "expected_code"),
    [
        ("", IngestionErrorCode.INVALID_URL),
        ("   ", IngestionErrorCode.INVALID_URL),
        ("http://github.com/owner/repo", IngestionErrorCode.UNSUPPORTED_PROTOCOL),
        ("ssh://git@github.com/owner/repo.git", IngestionErrorCode.UNSUPPORTED_PROTOCOL),
        ("git://github.com/owner/repo.git", IngestionErrorCode.UNSUPPORTED_PROTOCOL),
        ("file:///etc/passwd", IngestionErrorCode.UNSUPPORTED_PROTOCOL),
        ("file://C:/repos/demo", IngestionErrorCode.UNSUPPORTED_PROTOCOL),
        ("git@github.com:owner/repo.git", IngestionErrorCode.UNSUPPORTED_PROTOCOL),
        ("ftp://github.com/owner/repo", IngestionErrorCode.UNSUPPORTED_PROTOCOL),
        ("javascript:alert(1)", IngestionErrorCode.UNSUPPORTED_PROTOCOL),
        ("github.com/owner/repo", IngestionErrorCode.UNSUPPORTED_PROTOCOL),
        ("https://user:pass@github.com/owner/repo", IngestionErrorCode.CREDENTIALS_NOT_ALLOWED),
        ("https://token@github.com/owner/repo", IngestionErrorCode.CREDENTIALS_NOT_ALLOWED),
        ("https://gitlab.com/owner/repo", IngestionErrorCode.UNSUPPORTED_HOST),
        ("https://evil-github.com/owner/repo", IngestionErrorCode.UNSUPPORTED_HOST),
        ("https://github.com.evil.com/owner/repo", IngestionErrorCode.UNSUPPORTED_HOST),
        ("https://www.github.com/owner/repo", IngestionErrorCode.UNSUPPORTED_HOST),
        ("https://127.0.0.1/owner/repo", IngestionErrorCode.UNSUPPORTED_HOST),
        ("https://github.com:8443/owner/repo", IngestionErrorCode.INVALID_URL),
        ("https://github.com/owner/repo?tab=readme", IngestionErrorCode.INVALID_URL),
        ("https://github.com/owner/repo#top", IngestionErrorCode.INVALID_URL),
        ("https://github.com/owner", IngestionErrorCode.INVALID_URL),
        ("https://github.com/owner/repo/tree/main", IngestionErrorCode.INVALID_URL),
        ("https://github.com/owner/repo%2f..%2fsecret", IngestionErrorCode.INVALID_URL),
        ("https://github.com/../repo", IngestionErrorCode.UNSAFE_PATH),
        ("https://github.com/owner/..", IngestionErrorCode.UNSAFE_PATH),
        ("https://github.com/owner\\repo", IngestionErrorCode.INVALID_URL),
        ("https://github.com/owner/repo\n", IngestionErrorCode.INVALID_URL),
        ("https://github.com/owner/repo name", IngestionErrorCode.INVALID_URL),
        ("https://github.com/-badowner/repo", IngestionErrorCode.INVALID_URL),
        ("https://github.com/owner/repo.", IngestionErrorCode.INVALID_URL),
        ("https://github.com/owner/a..b", IngestionErrorCode.INVALID_URL),
    ],
)
def test_invalid_github_urls_rejected(
    raw_url: str,
    expected_code: IngestionErrorCode,
) -> None:
    with pytest.raises(IngestionError) as exc_info:
        validate_github_repo_url(raw_url)
    assert exc_info.value.code == expected_code
