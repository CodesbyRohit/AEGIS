"""Tests for scan and agent execution state transition guards."""

from __future__ import annotations

import pytest

from app.agents.models import AgentExecutionState
from app.orchestration.models import ScanStatus
from app.orchestration.state_machine import (
    InvalidStateTransitionError,
    assert_agent_transition,
    assert_scan_transition,
)


def test_valid_scan_transitions() -> None:
    assert_scan_transition(ScanStatus.QUEUED, ScanStatus.INGESTING)
    assert_scan_transition(ScanStatus.INGESTING, ScanStatus.INGESTED)
    assert_scan_transition(ScanStatus.INGESTED, ScanStatus.ANALYZING)
    assert_scan_transition(ScanStatus.ANALYZING, ScanStatus.COMPLETED)
    assert_scan_transition(ScanStatus.ANALYZING, ScanStatus.PARTIALLY_COMPLETED)
    assert_scan_transition(ScanStatus.INGESTING, ScanStatus.FAILED)
    assert_scan_transition(ScanStatus.QUEUED, ScanStatus.CANCELLED)
    assert_scan_transition(ScanStatus.INGESTING, ScanStatus.CANCELLED)
    assert_scan_transition(ScanStatus.ANALYZING, ScanStatus.CANCELLED)


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (ScanStatus.QUEUED, ScanStatus.COMPLETED),
        (ScanStatus.QUEUED, ScanStatus.INGESTED),
        (ScanStatus.INGESTING, ScanStatus.COMPLETED),
        (ScanStatus.COMPLETED, ScanStatus.ANALYZING),
        (ScanStatus.FAILED, ScanStatus.INGESTING),
        (ScanStatus.PARTIALLY_COMPLETED, ScanStatus.FAILED),
        (ScanStatus.CANCELLED, ScanStatus.INGESTING),
        (ScanStatus.COMPLETED, ScanStatus.CANCELLED),
    ],
)
def test_illegal_scan_transitions_raise(current: ScanStatus, target: ScanStatus) -> None:
    with pytest.raises(InvalidStateTransitionError):
        assert_scan_transition(current, target)


def test_valid_and_illegal_agent_transitions() -> None:
    assert_agent_transition(AgentExecutionState.PENDING, AgentExecutionState.RUNNING)
    assert_agent_transition(AgentExecutionState.PENDING, AgentExecutionState.SKIPPED)
    assert_agent_transition(AgentExecutionState.RUNNING, AgentExecutionState.COMPLETED)
    assert_agent_transition(AgentExecutionState.RUNNING, AgentExecutionState.PARTIALLY_COMPLETED)
    assert_agent_transition(AgentExecutionState.RUNNING, AgentExecutionState.FAILED)

    with pytest.raises(InvalidStateTransitionError):
        assert_agent_transition(AgentExecutionState.PENDING, AgentExecutionState.COMPLETED)
    with pytest.raises(InvalidStateTransitionError):
        assert_agent_transition(AgentExecutionState.SKIPPED, AgentExecutionState.RUNNING)
    with pytest.raises(InvalidStateTransitionError):
        assert_agent_transition(AgentExecutionState.COMPLETED, AgentExecutionState.FAILED)
