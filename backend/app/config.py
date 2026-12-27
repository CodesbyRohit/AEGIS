"""Centralized configuration and environment variable validation for AEGIS."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .analyzers.models import IsolationMode


class Settings(BaseSettings):
    """Validated runtime settings loaded from environment variables / `.env`."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Environment & logging
    env: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_json: bool = True

    # API metadata, CORS & rate limiting
    app_name: str = "AEGIS Backend API"
    app_version: str = "0.3.0-m3a"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"]
    )
    trust_proxy_headers: bool = False
    rate_limit_requests: int = Field(default=10, ge=1, le=1000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)

    # SQLite persistence
    database_path: str = "./data/aegis.db"

    # Safe repository ingestion & workspace limits
    temp_dir_base: str | None = None
    git_binary: str = "git"
    clone_timeout_seconds: int = Field(default=45, ge=5, le=300)
    command_timeout_seconds: int = Field(default=15, ge=2, le=120)
    clone_poll_interval_seconds: float = Field(default=0.2, ge=0.05, le=2.0)
    max_git_output_bytes: int = Field(
        default=8 * 1024 * 1024, ge=65_536, le=64 * 1024 * 1024
    )
    max_repo_size_mb: int = Field(default=50, ge=1, le=500)
    max_git_dir_size_multiplier: int = Field(default=2, ge=1, le=4)
    max_single_file_mb: int = Field(default=5, ge=1, le=100)
    max_file_count: int = Field(default=2500, ge=10, le=50_000)
    max_concurrent_scans: int = Field(default=2, ge=1, le=16)
    max_pending_scans: int = Field(default=10, ge=0, le=200)
    reject_symlinks: bool = True
    reject_case_collisions: bool = True

    # M3-A Security Agent & analyzer isolation settings
    security_isolation_mode: IsolationMode = IsolationMode.RESTRICTED_FIXTURES_ONLY
    allow_unisolated_local_fixtures: bool = False
    analyzer_timeout_seconds: int = Field(default=60, ge=5, le=300)
    analyzer_max_output_bytes: int = Field(
        default=8 * 1024 * 1024, ge=65_536, le=64 * 1024 * 1024
    )
    pinned_bandit_version: str = "1.9.4"
    pinned_gitleaks_version: str = "8.30.1"
    pinned_semgrep_version: str = "1.190.0"
    bandit_executable: str | None = None
    gitleaks_executable: str | None = None
    semgrep_executable: str | None = None

    @field_validator("cors_origins")
    @classmethod
    def validate_cors_origins(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for origin in value:
            item = origin.strip().rstrip("/")
            if not item:
                continue
            if item == "*":
                raise ValueError(
                    "Wildcard '*' CORS origin is disallowed; list explicit allowed origins."
                )
            if not (item.startswith("http://") or item.startswith("https://")):
                raise ValueError(
                    f"CORS origin '{item}' must start with http:// or https://."
                )
            cleaned.append(item)
        if not cleaned:
            raise ValueError("At least one valid CORS origin is required.")
        return cleaned

    @field_validator("git_binary")
    @classmethod
    def validate_git_binary(cls, value: str) -> str:
        stripped = value.strip()
        forbidden = (";", "&", "|", "`", "$", "\n", "\r", "\x00", ">", "<")
        if not stripped or any(ch in stripped for ch in forbidden):
            raise ValueError("Invalid git_binary value.")
        return stripped

    @field_validator("database_path")
    @classmethod
    def validate_database_path(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("database_path must not be empty.")
        return stripped

    @property
    def max_repo_size_bytes(self) -> int:
        return self.max_repo_size_mb * 1024 * 1024

    @property
    def max_git_dir_bytes(self) -> int:
        return self.max_repo_size_bytes * self.max_git_dir_size_multiplier

    @property
    def max_single_file_bytes(self) -> int:
        return self.max_single_file_mb * 1024 * 1024

    @property
    def max_total_scan_capacity(self) -> int:
        return self.max_concurrent_scans + self.max_pending_scans

    @property
    def resolved_database_path(self) -> Path:
        if self.database_path == ":memory:":
            return Path(":memory:")
        return Path(self.database_path).expanduser().resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached validated Settings instance."""
    return Settings()
