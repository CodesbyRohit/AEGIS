"""Explicit allowed state transitions for scans and agents."""

from __future__ import annotations

from ..agents.models import AgentExecutionState
from .models import ScanStatus

ALLOWED_SCAN_TRANSITIONS: dict[ScanStatus, frozenset[ScanStatus]] = {
    ScanStatus.QUEUED: frozenset(
        {ScanStatus.INGESTING, ScanStatus.FAILED, ScanStatus.CANCELLED}
    ),
    ScanStatus.INGESTING: frozenset(
        {ScanStatus.INGESTED, ScanStatus.FAILED, ScanStatus.CANCELLED}
    ),
    ScanStatus.INGESTED: frozenset(
        {
            ScanStatus.ANALYZING,
            ScanStatus.COMPLETED,
            ScanStatus.PARTIALLY_COMPLETED,
            ScanStatus.FAILED,
            ScanStatus.CANCELLED,
        }
    ),
    ScanStatus.ANALYZING: frozenset(
        {
            ScanStatus.COMPLETED,
            ScanStatus.PARTIALLY_COMPLETED,
            ScanStatus.FAILED,
            ScanStatus.CANCELLED,
        }
    ),
    ScanStatus.COMPLETED: frozenset(),
    ScanStatus.PARTIALLY_COMPLETED: frozenset(),
    ScanStatus.FAILED: frozenset(),
    ScanStatus.CANCELLED: frozenset(),
}

ALLOWED_AGENT_TRANSITIONS: dict[AgentExecutionState, frozenset[AgentExecutionState]] = {
    AgentExecutionState.PENDING: frozenset(
        {
            AgentExecutionState.RUNNING,
            AgentExecutionState.SKIPPED,
            AgentExecutionState.FAILED,
        }
    ),
    AgentExecutionState.RUNNING: frozenset(
        {
            AgentExecutionState.COMPLETED,
            AgentExecutionState.PARTIALLY_COMPLETED,
            AgentExecutionState.FAILED,
        }
    ),
    AgentExecutionState.COMPLETED: frozenset(),
    AgentExecutionState.PARTIALLY_COMPLETED: frozenset(),
    AgentExecutionState.FAILED: frozenset(),
    AgentExecutionState.SKIPPED: frozenset(),
}


class InvalidStateTransitionError(ValueError):
    """Raised when an illegal scan or agent lifecycle transition is attempted."""


def assert_scan_transition(current: ScanStatus, target: ScanStatus) -> None:
    allowed = ALLOWED_SCAN_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        raise InvalidStateTransitionError(
            f"Illegal scan state transition: '{current.value}' -> '{target.value}'."
        )


def assert_agent_transition(
    current: AgentExecutionState,
    target: AgentExecutionState,
) -> None:
    allowed = ALLOWED_AGENT_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        raise InvalidStateTransitionError(
            f"Illegal agent state transition: '{current.value}' -> '{target.value}'."
        )
