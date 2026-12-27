"""Pydantic models and typed errors for repository ingestion."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class IngestionErrorCode(str, Enum):
    INVALID_URL = "INVALID_URL"
    UNSUPPORTED_PROTOCOL = "UNSUPPORTED_PROTOCOL"
    UNSUPPORTED_HOST = "UNSUPPORTED_HOST"
    CREDENTIALS_NOT_ALLOWED = "CREDENTIALS_NOT_ALLOWED"
    REDIRECT_REJECTED = "REDIRECT_REJECTED"
    REPO_INACCESSIBLE = "REPO_INACCESSIBLE"
    REPO_NOT_FOUND = "REPO_NOT_FOUND"
    EMPTY_REPOSITORY = "EMPTY_REPOSITORY"
    CLONE_TIMEOUT = "CLONE_TIMEOUT"
    COMMAND_TIMEOUT = "COMMAND_TIMEOUT"
    REPO_TOO_LARGE = "REPO_TOO_LARGE"
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    TOO_MANY_FILES = "TOO_MANY_FILES"
    OUTPUT_TOO_LARGE = "OUTPUT_TOO_LARGE"
    UNSAFE_PATH = "UNSAFE_PATH"
    PATH_COLLISION = "PATH_COLLISION"
    UNSAFE_SYMLINK = "UNSAFE_SYMLINK"
    SCAN_CANCELLED = "SCAN_CANCELLED"
    INVALID_COMMIT_SHA = "INVALID_COMMIT_SHA"
    GIT_UNAVAILABLE = "GIT_UNAVAILABLE"
    GIT_ERROR = "GIT_ERROR"


class IngestionError(Exception):
    """Structured error raised during URL validation or repository ingestion."""

    def __init__(
        self,
        code: IngestionErrorCode,
        message: str,
        *,
        http_status: int = 400,
        details: dict[str, object] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.details = details or {}


class ValidatedRepoUrl(BaseModel):
    """Normalized, strictly validated public GitHub repository URL."""

    model_config = ConfigDict(frozen=True)

    original_url: str
    normalized_url: str
    clone_url: str
    owner: str
    repo: str
    host: str = "github.com"


class LanguageStat(BaseModel):
    """Detected programming/markup language summary across ingested files."""

    model_config = ConfigDict(frozen=True)

    language: str
    file_count: int = Field(ge=1)
    byte_size: int = Field(ge=0)
    percentage: float = Field(ge=0.0, le=100.0)


class IngestionResult(BaseModel):
    """Metadata captured from a safely ingested repository."""

    model_config = ConfigDict(frozen=True)

    repo_url: str
    owner: str
    repo: str
    commit_sha: str
    default_branch: str
    file_count: int = Field(ge=0)
    total_bytes: int = Field(ge=0)
    git_dir_bytes: int = Field(ge=0)
    languages: list[LanguageStat] = Field(default_factory=list)
    skipped_submodules: list[str] = Field(default_factory=list)
    duration_ms: int = Field(ge=0)
    cleanup_succeeded: bool = True
    workspace_removed: bool = True
