"""Models and explicit execution states for all AEGIS agents."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from ..analyzers.models import AnalyzerExecutionRecord
from ..findings.models import AgentName, Finding
from ..ingestion.models import LanguageStat


class AgentExecutionState(str, Enum):
    """Explicit lifecycle states required for every AEGIS agent."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIALLY_COMPLETED = "partially_completed"
    FAILED = "failed"
    SKIPPED = "skipped"


TERMINAL_AGENT_STATES: frozenset[AgentExecutionState] = frozenset(
    {
        AgentExecutionState.COMPLETED,
        AgentExecutionState.PARTIALLY_COMPLETED,
        AgentExecutionState.FAILED,
        AgentExecutionState.SKIPPED,
    }
)


class AgentContext(BaseModel):
    """Read-only context handed to an agent when analysis runs."""

    model_config = ConfigDict(arbitrary_types_allowed=True, frozen=True)

    scan_id: str
    repo_url: str
    commit_sha: str
    workspace_path: Path | None = None
    languages: list[LanguageStat] = Field(default_factory=list)
    file_count: int = 0
    timeout_seconds: int = 60
    cancel_event: threading.Event | None = None


class AgentResult(BaseModel):
    """Explicit output returned by any BaseAgent implementation."""

    model_config = ConfigDict(frozen=True)

    agent: AgentName
    state: AgentExecutionState
    summary: str
    findings: list[Finding] = Field(default_factory=list)
    checks_executed: int = Field(default=0, ge=0)
    checks_passed: int = Field(default=0, ge=0)
    supported_languages: list[str] = Field(default_factory=list)
    unsupported_languages: list[str] = Field(default_factory=list)
    analyzer_executions: list[AnalyzerExecutionRecord] = Field(default_factory=list)
    error_code: str | None = None
    error_message: str | None = None
    warnings: list[str] = Field(default_factory=list)
    duration_ms: int = Field(default=0, ge=0)


class AgentRunRecord(BaseModel):
    """Persisted execution snapshot for one agent inside a scan."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    agent: AgentName
    display_name: str
    implemented: bool
    state: AgentExecutionState
    summary: str
    findings_count: int = Field(default=0, ge=0)
    checks_executed: int = Field(default=0, ge=0)
    checks_passed: int = Field(default=0, ge=0)
    supported_languages: list[str] = Field(default_factory=list)
    unsupported_languages: list[str] = Field(default_factory=list)
    analyzer_executions: list[AnalyzerExecutionRecord] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    error_code: str | None = None
    error_message: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
