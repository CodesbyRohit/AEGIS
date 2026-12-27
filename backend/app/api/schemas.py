"""OpenAPI-documented Pydantic request/response schemas for AEGIS API v1."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from ..agents.models import AgentRunRecord
from ..findings.models import Finding
from ..ingestion.models import LanguageStat
from ..orchestration.models import ScanEvent, ScanMode, ScanStatus
from ..reporting.models import ReportAvailabilityStatus
from ..scoring.models import TrustScoreResult


class ErrorResponse(BaseModel):
    error_code: str
    message: str


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    milestone: str = "M3-A"
    environment: str
    security_isolation_mode: str
    database_ok: bool
    git_available: bool
    active_scans: int = Field(ge=0)
    max_concurrent_scans: int = Field(ge=1)
    max_pending_scans: int = Field(ge=0)
    registered_agents: list[str]
    implemented_agents: list[str]


class CreateScanRequest(BaseModel):
    """Strict request contract for creating a real public GitHub repository scan."""

    model_config = ConfigDict(extra="forbid")

    repo_url: str = Field(
        ...,
        min_length=1,
        max_length=300,
        description="Public GitHub HTTPS repository URL (e.g. https://github.com/owner/repo).",
        examples=["https://github.com/CodesbyRohit/AEGIS"],
    )


class ScanResponse(BaseModel):
    scan_id: str
    mode: ScanMode
    status: ScanStatus
    repo_url: str
    owner: str
    repo: str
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
    agents: list[AgentRunRecord] = Field(default_factory=list)
    trust_score: TrustScoreResult
    report_status: ReportAvailabilityStatus
    created_at: datetime
    updated_at: datetime
    ingested_at: datetime | None = None
    completed_at: datetime | None = None


class CancelScanResponse(BaseModel):
    scan_id: str
    cancelled: bool
    status: ScanStatus


class FindingsListResponse(BaseModel):
    scan_id: str
    scan_status: ScanStatus
    total: int = Field(ge=0)
    analysis_executed: bool
    note: str
    findings: list[Finding] = Field(default_factory=list)


class ScanEventsResponse(BaseModel):
    scan_id: str
    total: int = Field(ge=0)
    events: list[ScanEvent] = Field(default_factory=list)
