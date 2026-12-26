"""Scoring models enforcing explicit `unavailable` state prior to M3."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class ScoreStatus(str, Enum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"


class TrustScoreResult(BaseModel):
    """Explicit scoring result distinguishing real scores from uncomputed states."""

    model_config = ConfigDict(frozen=True)

    status: ScoreStatus
    score: float | None = Field(default=None, ge=0.0, le=100.0)
    verdict: str | None = None
    reason: str
    scoring_version: str = "m2-contract-v1"
    agents_counted: int = Field(default=0, ge=0)
