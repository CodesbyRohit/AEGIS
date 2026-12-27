"""Two-layer on-demand report contract schemas."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

from ..findings.models import Finding
from ..scoring.models import TrustScoreResult


class ReportAvailabilityStatus(str, Enum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    PENDING_ANALYSIS = "pending_analysis"


class ExecutiveLayerContract(BaseModel):
    """Plain-English executive summary contract (populated in M3+ only)."""

    model_config = ConfigDict(frozen=True)

    trust_score: TrustScoreResult
    critical_count: int | None = None
    high_count: int | None = None
    medium_count: int | None = None
    low_count: int | None = None
    passed_checks_count: int | None = None
    business_risks: list[str] = Field(default_factory=list)


class DeveloperLayerContract(BaseModel):
    """Technical engineering report contract (populated in M3+ only)."""

    model_config = ConfigDict(frozen=True)

    findings: list[Finding] = Field(default_factory=list)
    checks_executed: int = Field(default=0, ge=0)
    checks_passed: int = Field(default=0, ge=0)
    read_only_notice: str = (
        "AEGIS reviews repositories and recommends remediation only; it never modifies source code."
    )


class ReportContract(BaseModel):
    """Top-level report contract returned for future on-demand report generation."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    status: ReportAvailabilityStatus
    reason: str
    repo_url: str
    commit_sha: str | None = None
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    executive_layer: ExecutiveLayerContract | None = None
    developer_layer: DeveloperLayerContract | None = None
    schema_version: str = "m2-report-contract-v1"
