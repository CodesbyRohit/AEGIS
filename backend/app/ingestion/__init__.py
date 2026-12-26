"""Safe public GitHub repository ingestion module."""

from .git_cloner import GitCloner
from .language_detector import detect_languages
from .models import (
    IngestionError,
    IngestionErrorCode,
    IngestionResult,
    LanguageStat,
    ValidatedRepoUrl,
)
from .safety import validate_relative_repo_path, verify_checked_out_workspace
from .url_validator import validate_github_repo_url

__all__ = [
    "GitCloner",
    "IngestionError",
    "IngestionErrorCode",
    "IngestionResult",
    "LanguageStat",
    "ValidatedRepoUrl",
    "detect_languages",
    "validate_github_repo_url",
    "validate_relative_repo_path",
    "verify_checked_out_workspace",
]
