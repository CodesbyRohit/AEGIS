"""Pydantic models for normalized, evidence-backed findings.

Honesty invariants:
- `evidence`, `detection_tool`, and `rule_id` must be non-empty strings.
- `cwe_id`, `owasp_category`, and `mitre_attack` are strictly optional and never fabricated.
- `recommended_remediation.auto_applied` is always `False` (AEGIS never edits target repos).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_MITRE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_OWASP_RE = re.compile(r"^A(?:0[1-9]|10):\d{4}\s*[-–]\s*.+$")
_CWE_RE = re.compile(r"^CWE-\d{1,5}$")


class AgentName(str, Enum):
    SECURITY = "security"
    FUNCTIONAL_QA = "functional_qa"
    CODE_QUALITY = "code_quality"
    DEPENDENCY = "dependency"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingNature(str, Enum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    INFORMATIONAL = "informational"


class VerificationStatus(str, Enum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    FALSE_POSITIVE = "false_positive"
    FIXED = "fixed"
    ACCEPTED_RISK = "accepted_risk"


class ToolProvenance(BaseModel):
    """Original detector identity preserved across deterministic deduplication."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool: str = Field(min_length=1, max_length=128)
    version: str = Field(min_length=1, max_length=64)
    rule_id: str = Field(min_length=1, max_length=200)


class LineRange(BaseModel):
    """1-indexed inclusive line span inside `file_path`."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    start: int = Field(ge=1)
    end: int = Field(ge=1)

    @model_validator(mode="after")
    def validate_bounds(self) -> LineRange:
        if self.end < self.start:
            raise ValueError("line_range.end must be greater than or equal to line_range.start.")
        return self


class MitreAttackMapping(BaseModel):
    """Optional verified MITRE ATT&CK Enterprise technique mapping."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    technique_id: str
    technique_name: str = Field(min_length=2, max_length=200)
    tactic: str | None = Field(default=None, max_length=120)

    @field_validator("technique_id")
    @classmethod
    def validate_technique_id(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not _MITRE_ID_RE.match(cleaned):
            raise ValueError(
                f"Invalid MITRE ATT&CK technique ID '{value}'. Expected Txxxx or Txxxx.xxx."
            )
        return cleaned


class RecommendedRemediation(BaseModel):
    """Read-only remediation guidance; AEGIS never auto-applies changes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    summary: str = Field(min_length=1, max_length=2000)
    code_snippet: str | None = Field(default=None, max_length=10_000)
    references: list[str] = Field(default_factory=list)
    auto_applied: Literal[False] = False


class Finding(BaseModel):
    """Normalized finding produced by a real analysis tool via an AEGIS agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: str = Field(min_length=1, max_length=128)
    scan_id: str = Field(min_length=1, max_length=128)
    agent: AgentName
    title: str = Field(min_length=3, max_length=240)
    description: str = Field(min_length=5, max_length=4000)
    severity: Severity
    confidence: Confidence
    finding_nature: FindingNature = FindingNature.POTENTIAL
    file_path: str = Field(min_length=1, max_length=1024)
    line_range: LineRange
    evidence: str = Field(min_length=1, max_length=16_000)
    evidence_verified: bool = False
    detection_tool: str = Field(min_length=1, max_length=128)
    detection_tool_version: str = Field(default="unknown", min_length=1, max_length=64)
    rule_id: str = Field(min_length=1, max_length=200)
    fingerprint: str | None = Field(default=None, max_length=64)
    provenance: list[ToolProvenance] = Field(default_factory=list)
    cwe_id: str | None = Field(default=None, max_length=20)
    owasp_category: str | None = Field(default=None, max_length=200)
    mitre_attack: MitreAttackMapping | None = None
    classification_references: list[str] = Field(default_factory=list)
    business_impact: str = Field(min_length=5, max_length=2000)
    recommended_remediation: RecommendedRemediation
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("evidence", "detection_tool", "rule_id", "title", "description", "business_impact")
    @classmethod
    def reject_blank_strings(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be blank or whitespace-only.")
        return stripped

    @field_validator("file_path")
    @classmethod
    def validate_relative_file_path(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or cleaned.startswith("/") or "\\" in cleaned or ".." in cleaned.split("/"):
            raise ValueError("file_path must be a safe, relative POSIX path.")
        return cleaned

    @field_validator("cwe_id")
    @classmethod
    def validate_cwe_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().upper()
        if not cleaned:
            return None
        if not _CWE_RE.match(cleaned):
            raise ValueError(f"Invalid CWE identifier '{value}'. Expected format 'CWE-89'.")
        return cleaned

    @field_validator("owasp_category")
    @classmethod
    def validate_owasp_category(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if not _OWASP_RE.match(cleaned):
            raise ValueError(
                f"Invalid OWASP category '{value}'. Expected format 'A03:2021 – Injection' or None."
            )
        return cleaned
