"""Scoring engine contract."""

from __future__ import annotations

from ..agents.models import AgentExecutionState, AgentRunRecord
from ..findings.models import Finding
from .models import ScoreStatus, TrustScoreResult


class ScoringEngine:
    """Computes real trust scores ONLY once analysis agents have actually executed."""

    VERSION = "m2-contract-v1"

    def evaluate(
        self,
        agent_runs: list[AgentRunRecord],
        findings: list[Finding],
    ) -> TrustScoreResult:
        executed = [
            run
            for run in agent_runs
            if run.state
            in (AgentExecutionState.COMPLETED, AgentExecutionState.PARTIALLY_COMPLETED)
            and run.checks_executed > 0
        ]

        if not executed:
            return TrustScoreResult(
                status=ScoreStatus.UNAVAILABLE,
                score=None,
                verdict=None,
                reason=(
                    "Trust score is unavailable because no analysis agents have executed "
                    "checks on this repository yet (Milestone M2 covers ingestion only)."
                ),
                scoring_version=self.VERSION,
                agents_counted=0,
            )

        # Real scoring formula will be calibrated in Milestone M3 alongside real analyzers.
        # Until then, refuse to emit an unvalidated score even if mocked rows exist.
        return TrustScoreResult(
            status=ScoreStatus.UNAVAILABLE,
            score=None,
            verdict=None,
            reason=(
                "Scoring weights and verdict thresholds are intentionally deferred to "
                "Milestone M3 to avoid emitting uncalibrated scores."
            ),
            scoring_version=self.VERSION,
            agents_counted=len(executed),
        )
