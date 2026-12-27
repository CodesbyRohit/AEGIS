"""Safe public GitHub repository ingestion module."""

from .git_cloner import GitCloner, build_hardened_git_config_args, build_scrubbed_git_env
from .language_detector import detect_languages
from .models import (
    IngestionError,
    IngestionErrorCode,
    IngestionResult,
    LanguageStat,
    ValidatedRepoUrl,
)
from .safety import (
    detect_case_collisions,
    validate_relative_repo_path,
    verify_checked_out_workspace,
)
from .url_validator import validate_github_repo_url

__all__ = [
    "GitCloner",
    "IngestionError",
    "IngestionErrorCode",
    "IngestionResult",
    "LanguageStat",
    "ValidatedRepoUrl",
    "build_hardened_git_config_args",
    "build_scrubbed_git_env",
    "detect_case_collisions",
    "detect_languages",
    "validate_github_repo_url",
    "validate_relative_repo_path",
    "verify_checked_out_workspace",
]
