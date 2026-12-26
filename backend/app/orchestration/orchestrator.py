"""Async scan orchestrator managing ingestion, agent contracts, and persistence."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone

from ..agents.models import AgentExecutionState, AgentRunRecord
from ..agents.registry import AgentRegistry
from ..config import Settings
from ..db.repositories import (
    AgentRunRepository,
    EventRepository,
    FindingRepository,
    ScanRepository,
)
from ..ingestion.git_cloner import GitCloner
from ..ingestion.models import IngestionError
from ..ingestion.url_validator import validate_github_repo_url
from .models import ScanRecord, ScanStatus
from .state_machine import assert_agent_transition, assert_scan_transition

logger = logging.getLogger("aegis.orchestration")


class ScanOrchestrator:
    """Coordinates real repository ingestion and honest agent state tracking."""

    def __init__(
        self,
        *,
        settings: Settings,
        scans: ScanRepository,
        agent_runs: AgentRunRepository,
        findings: FindingRepository,
        events: EventRepository,
        cloner: GitCloner,
        agent_registry: AgentRegistry,
    ) -> None:
        self._settings = settings
        self._scans = scans
        self._agent_runs = agent_runs
        self._findings = findings
        self._events = events
        self._cloner = cloner
        self._agent_registry = agent_registry
        self._semaphore = asyncio.Semaphore(settings.max_concurrent_scans)
        self._tasks: dict[str, asyncio.Task[None]] = {}

    async def enqueue_scan(self, raw_repo_url: str) -> ScanRecord:
        """Strictly validate GitHub URL, persist queued scan + 4 pending agents, and start ingestion."""
        validated = validate_github_repo_url(raw_repo_url)
        scan_id = f"scan_{uuid.uuid4().hex[:16]}"

        record = await self._scans.create(
            scan_id=scan_id,
            repo_url=validated.normalized_url,
            owner=validated.owner,
            repo=validated.repo,
            status=ScanStatus.QUEUED,
        )

        # Register all 4 canonical agents explicitly in `pending` state
        for agent in self._agent_registry.list_all():
            await self._agent_runs.upsert(
                AgentRunRecord(
                    scan_id=scan_id,
                    agent=agent.name,
                    display_name=agent.display_name,
                    implemented=agent.implemented,
                    state=AgentExecutionState.PENDING,
                    summary="Awaiting repository ingestion.",
                )
            )

        await self._events.append(
            scan_id=scan_id,
            event_type="scan.queued",
            message=f"Queued safe ingestion for {validated.owner}/{validated.repo}.",
            payload={"repo_url": validated.normalized_url, "mode": "real"},
        )

        task = asyncio.create_task(self._execute_scan(scan_id, validated.normalized_url))
        self._tasks[scan_id] = task
        task.add_done_callback(lambda _t, sid=scan_id: self._tasks.pop(sid, None))

        return record

    async def _transition_scan(
        self,
        scan_id: str,
        current: ScanStatus,
        target: ScanStatus,
        *,
        error_code: str | None = None,
        error_message: str | None = None,
        mark_completed: bool = False,
    ) -> ScanStatus:
        assert_scan_transition(current, target)
        await self._scans.update_status(
            scan_id,
            target,
            error_code=error_code,
            error_message=error_message,
            mark_completed=mark_completed,
        )
        return target

    async def _skip_all_agents(self, scan_id: str, reason: str) -> None:
        now = datetime.now(timezone.utc)
        for agent in self._agent_registry.list_all():
            assert_agent_transition(AgentExecutionState.PENDING, AgentExecutionState.SKIPPED)
            await self._agent_runs.upsert(
                AgentRunRecord(
                    scan_id=scan_id,
                    agent=agent.name,
                    display_name=agent.display_name,
                    implemented=agent.implemented,
                    state=AgentExecutionState.SKIPPED,
                    summary=reason,
                    findings_count=0,
                    checks_executed=0,
                    checks_passed=0,
                    completed_at=now,
                )
            )
            await self._events.append(
                scan_id=scan_id,
                event_type="agent.skipped",
                agent=agent.name,
                message=f"{agent.display_name} skipped: {reason}",
                payload={"implemented": agent.implemented},
            )

    async def _execute_scan(self, scan_id: str, repo_url: str) -> None:
        status = ScanStatus.QUEUED
        async with self._semaphore:
            try:
                status = await self._transition_scan(scan_id, status, ScanStatus.INGESTING)
                await self._events.append(
                    scan_id=scan_id,
                    event_type="ingestion.started",
                    message="Starting shallow, hook-disabled Git clone with strict safety limits.",
                    payload={"repo_url": repo_url},
                )

                result = await self._cloner.ingest_public_repo(repo_url)

                # Validate state transition before recording ingestion metadata
                assert_scan_transition(status, ScanStatus.INGESTED)
                await self._scans.record_ingestion(scan_id, result)
                status = ScanStatus.INGESTED

                await self._events.append(
                    scan_id=scan_id,
                    event_type="ingestion.completed",
                    message=(
                        f"Safely ingested commit {result.commit_sha[:12]} "
                        f"({result.file_count} files, {len(result.languages)} languages detected). "
                        f"Temporary workspace cleaned up."
                    ),
                    payload={
                        "commit_sha": result.commit_sha,
                        "default_branch": result.default_branch,
                        "file_count": result.file_count,
                        "total_bytes": result.total_bytes,
                        "cleanup_succeeded": result.cleanup_succeeded,
                        "skipped_submodules": result.skipped_submodules,
                        "languages": [l.model_dump() for l in result.languages],
                    },
                )

                # In Milestone M2, analysis agents are contract-only — never fake execution!
                await self._skip_all_agents(
                    scan_id,
                    "Analysis agents are not implemented in Milestone M2 (planned for Milestone M3). No checks executed.",
                )

                await self._events.append(
                    scan_id=scan_id,
                    event_type="scan.m2_ingestion_ready",
                    message=(
                        "Ingestion finished. Findings, trust score, and report remain unavailable "
                        "until Milestone M3 analysis agents are implemented."
                    ),
                    payload={"trust_score_status": "unavailable", "report_status": "unavailable"},
                )

            except IngestionError as exc:
                logger.warning(
                    "scan_ingestion_failed",
                    extra={"scan_id": scan_id, "error_code": exc.code.value, "error": exc.message},
                )
                if status in (ScanStatus.QUEUED, ScanStatus.INGESTING):
                    await self._transition_scan(
                        scan_id,
                        status,
                        ScanStatus.FAILED,
                        error_code=exc.code.value,
                        error_message=exc.message,
                        mark_completed=True,
                    )
                await self._skip_all_agents(
                    scan_id,
                    f"Skipped because repository ingestion failed ({exc.code.value}).",
                )
                await self._events.append(
                    scan_id=scan_id,
                    event_type="ingestion.failed",
                    level="error",
                    message=exc.message,
                    payload={"error_code": exc.code.value},
                )

            except Exception as exc:  # pragma: no cover - defensive boundary
                logger.exception("scan_unexpected_failure", extra={"scan_id": scan_id})
                if status in (ScanStatus.QUEUED, ScanStatus.INGESTING):
                    await self._transition_scan(
                        scan_id,
                        status,
                        ScanStatus.FAILED,
                        error_code="INTERNAL_ERROR",
                        error_message="Unexpected internal error during repository ingestion.",
                        mark_completed=True,
                    )
                await self._skip_all_agents(
                    scan_id,
                    "Skipped due to unexpected internal error during ingestion.",
                )
                await self._events.append(
                    scan_id=scan_id,
                    event_type="scan.failed",
                    level="error",
                    message=f"Unexpected error: {type(exc).__name__}.",
                )

    async def wait_for_scan(self, scan_id: str, timeout: float = 30.0) -> None:
        """Await an in-flight background scan (used by graceful shutdown and tests)."""
        task = self._tasks.get(scan_id)
        if task is not None:
            await asyncio.wait_for(asyncio.shield(task), timeout=timeout)

    async def shutdown(self) -> None:
        """Cancel and await pending background tasks on application shutdown."""
        pending = list(self._tasks.values())
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
