"""Models for scan lifecycle state and structured audit event streams."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..findings.models import AgentName
from ..ingestion.models import LanguageStat


class ScanMode(str, Enum):
    REAL = "real"


class ScanStatus(str, Enum):
    QUEUED = "queued"
    INGESTING = "ingesting"
    INGESTED = "ingested"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    PARTIALLY_COMPLETED = "partially_completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


NON_TERMINAL_SCAN_STATUSES: tuple[ScanStatus, ...] = (
    ScanStatus.QUEUED,
    ScanStatus.INGESTING,
    ScanStatus.ANALYZING,
)


class ScanRecord(BaseModel):
    """Persisted scan metadata (never mixes demo findings into real scans)."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    mode: ScanMode = ScanMode.REAL
    repo_url: str
    owner: str
    repo: str
    status: ScanStatus
    commit_sha: str | None = None
    default_branch: str | None = None
    file_count: int | None = None
    total_bytes: int | None = None
    git_dir_bytes: int | None = None
    languages: list[LanguageStat] = Field(default_factory=list)
    skipped_submodules: list[str] = Field(default_factory=list)
    cleanup_succeeded: bool | None = None
    ingestion_duration_ms: int | None = None
    error_code: str | None = None
    error_message: str | None = None
    created_at: datetime
    updated_at: datetime
    ingested_at: datetime | None = None
    completed_at: datetime | None = None


class ScanEvent(BaseModel):
    """Ordered audit event emitted during scan ingestion and future agent execution."""

    model_config = ConfigDict(frozen=True)

    seq: int = Field(ge=1)
    scan_id: str
    event_type: str
    level: Literal["info", "warning", "error"] = "info"
    agent: AgentName | None = None
    message: str
    payload: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
