"""Models for reusable, read-only external analyzer execution."""

from __future__ import annotations

from enum import Enum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class IsolationMode(str, Enum):
    """Explicit runtime isolation posture for analyzer subprocesses."""

    RESTRICTED_FIXTURES_ONLY = "restricted_fixtures_only"
    ISOLATED_CONTAINER_OR_CI = "isolated_container_or_ci"


class AnalyzerExecutionStatus(str, Enum):
    COMPLETED = "completed"
    PARTIALLY_COMPLETED = "partially_completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"


class AnalyzerAvailability(BaseModel):
    model_config = ConfigDict(frozen=True)

    tool: str
    available: bool
    executable_path: str | None = None
    version: str | None = None
    expected_version: str | None = None
    version_matches: bool = False
    reason: str | None = None


class AnalyzerInvocation(BaseModel):
    """Validated arg-array execution specification (never uses a shell)."""

    model_config = ConfigDict(arbitrary_types_allowed=True, frozen=True)

    tool: str
    executable: str
    args: list[str]
    target_dir: Path
    timeout_seconds: int = Field(ge=1, le=300)
    max_output_bytes: int = Field(ge=16_384, le=64 * 1024 * 1024)
    accepted_exit_codes: tuple[int, ...] = (0,)
    output_file_name: str | None = None
    extra_env: dict[str, str] = Field(default_factory=dict)


class AnalyzerOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    tool: str
    status: AnalyzerExecutionStatus
    returncode: int | None = None
    stdout: bytes = b""
    stderr: bytes = b""
    output_file_bytes: bytes | None = None
    duration_ms: int = Field(default=0, ge=0)
    error_code: str | None = None
    error_message: str | None = None


class AnalyzerExecutionRecord(BaseModel):
    """Public, path-sanitized execution metadata returned per analyzer."""

    model_config = ConfigDict(frozen=True)

    tool: str
    version: str | None = None
    status: AnalyzerExecutionStatus
    duration_ms: int = Field(default=0, ge=0)
    raw_findings_count: int = Field(default=0, ge=0)
    accepted_findings_count: int = Field(default=0, ge=0)
    rejected_findings_count: int = Field(default=0, ge=0)
    error_code: str | None = None
    error_message: str | None = None
