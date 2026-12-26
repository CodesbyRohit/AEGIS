"""Reporting service returning explicit unavailability before M3 analyzers exist."""

from __future__ import annotations

from ..agents.models import AgentExecutionState, AgentRunRecord
from ..findings.models import Finding
from .models import ReportAvailabilityStatus, ReportContract


class ReportingService:
    """Honest on-demand report contract service."""

    def build_contract(
        self,
        *,
        scan_id: str,
        repo_url: str,
        commit_sha: str | None,
        agent_runs: list[AgentRunRecord],
        findings: list[Finding],
    ) -> ReportContract:
        any_executed = any(
            run.state
            in (AgentExecutionState.COMPLETED, AgentExecutionState.PARTIALLY_COMPLETED)
            and run.checks_executed > 0
            for run in agent_runs
        )

        if not any_executed:
            return ReportContract(
                scan_id=scan_id,
                status=ReportAvailabilityStatus.UNAVAILABLE,
                reason=(
                    "Real assurance reports are not available yet in Milestone M2. "
                    "Repository ingestion is complete (or in progress), while the four "
                    "analysis agents are scheduled for Milestone M3."
                ),
                repo_url=repo_url,
                commit_sha=commit_sha,
                executive_layer=None,
                developer_layer=None,
            )

        return ReportContract(
            scan_id=scan_id,
            status=ReportAvailabilityStatus.PENDING_ANALYSIS,
            reason=(
                "Report assembly pipeline is scheduled for Milestone M3 alongside "
                "real agent analyzers and calibrated scoring."
            ),
            repo_url=repo_url,
            commit_sha=commit_sha,
            executive_layer=None,
            developer_layer=None,
        )
