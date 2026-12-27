"""Hardened async scan orchestrator with queue bounds, cancellation, recovery, and workspace lifecycle."""

from __future__ import annotations

import asyncio
import logging
import threading
import uuid
from datetime import datetime, timezone

from ..agents.models import (
    TERMINAL_AGENT_STATES,
    AgentContext,
    AgentExecutionState,
    AgentRunRecord,
)
from ..agents.registry import AgentRegistry
from ..config import Settings
from ..db.repositories import (
    AgentRunRepository,
    EventRepository,
    FindingRepository,
    ScanRepository,
)
from ..findings.models import AgentName
from ..ingestion.git_cloner import GitCloner
from ..ingestion.models import IngestionError
from ..ingestion.url_validator import validate_github_repo_url
from ..logging_config import sanitize_external_message
from ..workspace.manager import ScanWorkspace, WorkspaceManager
from .models import NON_TERMINAL_SCAN_STATUSES, ScanRecord, ScanStatus
from .state_machine import assert_agent_transition, assert_scan_transition

logger = logging.getLogger("aegis.orchestration")


class QueueCapacityExceededError(Exception):
    """Raised when concurrent + pending scans reach configured capacity."""

    def __init__(self, message: str, *, active: int, limit: int) -> None:
        super().__init__(message)
        self.code = "QUEUE_CAPACITY_EXCEEDED"
        self.message = message
        self.active = active
        self.limit = limit


class ScanOrchestrator:
    """Coordinates isolated workspaces, safe ingestion, cancellation, and honest agent states."""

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
        workspace_manager: WorkspaceManager,
    ) -> None:
        self._settings = settings
        self._scans = scans
        self._agent_runs = agent_runs
        self._findings = findings
        self._events = events
        self._cloner = cloner
        self._agent_registry = agent_registry
        self._workspaces = workspace_manager
        self._semaphore = asyncio.Semaphore(settings.max_concurrent_scans)
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._capacity_lock = asyncio.Lock()

    @property
    def active_task_count(self) -> int:
        return len(self._tasks)

    async def recover_orphaned_scans(self) -> tuple[int, int]:
        """Recover interrupted non-terminal scans and sweep stale workspaces on startup."""
        orphans = await self._scans.list_by_statuses(NON_TERMINAL_SCAN_STATUSES)
        recovered = 0
        for scan in orphans:
            try:
                assert_scan_transition(scan.status, ScanStatus.FAILED)
                await self._scans.update_status(
                    scan.scan_id,
                    ScanStatus.FAILED,
                    error_code="ORPHANED_ON_RESTART",
                    error_message="Scan was interrupted by a server restart before completing.",
                    mark_completed=True,
                )
                await self._skip_non_terminal_agents(
                    scan.scan_id,
                    "Skipped because scan was interrupted by a server restart.",
                )
                await self._events.append(
                    scan_id=scan.scan_id,
                    event_type="scan.recovered_orphaned",
                    level="warning",
                    message="Marked interrupted scan as failed during startup recovery.",
                    payload={"previous_status": scan.status.value},
                )
                recovered += 1
            except Exception:
                logger.exception(
                    "orphan_scan_recovery_failed",
                    extra={"scan_id": scan.scan_id},
                )

        removed_workspaces = self._workspaces.sweep_orphaned_workspaces()
        if recovered or removed_workspaces:
            logger.warning(
                "startup_recovery_completed",
                extra={
                    "orphaned_scans_recovered": recovered,
                    "orphaned_workspaces_removed": removed_workspaces,
                },
            )
        return recovered, removed_workspaces

    async def enqueue_scan(self, raw_repo_url: str) -> ScanRecord:
        """Strictly validate URL, enforce capacity bounds, persist queued scan, and launch worker."""
        validated = validate_github_repo_url(raw_repo_url)

        async with self._capacity_lock:
            capacity = self._settings.max_total_scan_capacity
            if len(self._tasks) >= capacity:
                raise QueueCapacityExceededError(
                    f"Scan queue capacity exhausted ({len(self._tasks)}/{capacity}). Please retry later.",
                    active=len(self._tasks),
                    limit=capacity,
                )

            scan_id = f"scan_{uuid.uuid4().hex[:16]}"
            record = await self._scans.create(
                scan_id=scan_id,
                repo_url=validated.normalized_url,
                owner=validated.owner,
                repo=validated.repo,
                status=ScanStatus.QUEUED,
            )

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

            cancel_event = threading.Event()
            self._cancel_events[scan_id] = cancel_event

            task = asyncio.create_task(
                self._execute_scan(scan_id, validated.normalized_url, cancel_event)
            )
            self._tasks[scan_id] = task

            def _cleanup_refs(_t: asyncio.Task[None], sid: str = scan_id) -> None:
                self._tasks.pop(sid, None)
                self._cancel_events.pop(sid, None)

            task.add_done_callback(_cleanup_refs)
            return record

    async def cancel_scan(self, scan_id: str) -> tuple[bool, ScanRecord | None]:
        """Request cancellation for a queued or running scan."""
        scan = await self._scans.get(scan_id)
        if scan is None:
            return False, None

        cancel_event = self._cancel_events.get(scan_id)
        task = self._tasks.get(scan_id)
        if cancel_event is not None:
            cancel_event.set()
        if task is not None and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=10.0)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                pass
            updated = await self._scans.get(scan_id)
            return True, updated

        if scan.status in NON_TERMINAL_SCAN_STATUSES:
            assert_scan_transition(scan.status, ScanStatus.CANCELLED)
            await self._scans.update_status(
                scan_id,
                ScanStatus.CANCELLED,
                error_code="SCAN_CANCELLED",
                error_message="Scan was cancelled by client request.",
                mark_completed=True,
            )
            await self._skip_non_terminal_agents(scan_id, "Skipped because scan was cancelled.")
            await self._events.append(
                scan_id=scan_id,
                event_type="scan.cancelled",
                level="warning",
                message="Scan cancelled by client request.",
            )
            return True, await self._scans.get(scan_id)

        return False, scan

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

    async def _skip_non_terminal_agents(self, scan_id: str, reason: str) -> None:
        now = datetime.now(timezone.utc)
        existing_runs = await self._agent_runs.list_for_scan(scan_id)
        for run in existing_runs:
            if run.state in TERMINAL_AGENT_STATES:
                continue
            target = (
                AgentExecutionState.SKIPPED
                if run.state == AgentExecutionState.PENDING
                else AgentExecutionState.FAILED
            )
            assert_agent_transition(run.state, target)
            await self._agent_runs.upsert(
                AgentRunRecord(
                    scan_id=scan_id,
                    agent=run.agent,
                    display_name=run.display_name,
                    implemented=run.implemented,
                    state=target,
                    summary=reason,
                    findings_count=run.findings_count,
                    checks_executed=run.checks_executed,
                    checks_passed=run.checks_passed,
                    error_code="CANCELLED_OR_FAILED" if target == AgentExecutionState.FAILED else None,
                    error_message=reason if target == AgentExecutionState.FAILED else None,
                    completed_at=now,
                )
            )
            await self._events.append(
                scan_id=scan_id,
                event_type=f"agent.{target.value}",
                agent=run.agent,
                message=f"{run.display_name} {target.value}: {reason}",
                payload={"implemented": run.implemented},
            )

    async def _execute_scan(
        self,
        scan_id: str,
        repo_url: str,
        cancel_event: threading.Event,
    ) -> None:
        status = ScanStatus.QUEUED
        workspace: ScanWorkspace | None = None
        cleanup_ok: bool | None = None

        try:
            async with self._semaphore:
                if cancel_event.is_set():
                    raise asyncio.CancelledError

                status = await self._transition_scan(scan_id, status, ScanStatus.INGESTING)
                workspace = self._workspaces.create(scan_id)
                await self._events.append(
                    scan_id=scan_id,
                    event_type="ingestion.started",
                    message="Allocated isolated workspace and started hardened shallow Git clone.",
                    payload={"repo_url": repo_url},
                )

                result = await self._cloner.ingest_into_workspace(
                    repo_url,
                    workspace,
                    cancel_event=cancel_event,
                )

                if cancel_event.is_set():
                    raise asyncio.CancelledError

                # Persist ingestion metadata & commit SHA BEFORE releasing workspace
                assert_scan_transition(status, ScanStatus.INGESTED)
                await self._scans.record_ingestion(scan_id, result)
                status = ScanStatus.INGESTED

                await self._events.append(
                    scan_id=scan_id,
                    event_type="ingestion.completed",
                    message=(
                        f"Safely ingested commit {result.commit_sha[:12]} "
                        f"({result.file_count} files, {len(result.languages)} languages detected)."
                    ),
                    payload={
                        "commit_sha": result.commit_sha,
                        "default_branch": result.default_branch,
                        "file_count": result.file_count,
                        "total_bytes": result.total_bytes,
                        "skipped_submodules": result.skipped_submodules,
                        "languages": [lang.model_dump() for lang in result.languages],
                    },
                )

                # Milestone M3-A: execute Security Agent if implemented and isolation permits
                security_agent = self._agent_registry.get(AgentName.SECURITY)
                block_reason = (
                    security_agent.isolation_block_reason()
                    if hasattr(security_agent, "isolation_block_reason")
                    else None
                )
                if security_agent.implemented and block_reason is None:
                    status = await self._transition_scan(scan_id, status, ScanStatus.ANALYZING)
                    started_at = datetime.now(timezone.utc)
                    assert_agent_transition(AgentExecutionState.PENDING, AgentExecutionState.RUNNING)
                    await self._agent_runs.upsert(
                        AgentRunRecord(
                            scan_id=scan_id,
                            agent=security_agent.name,
                            display_name=security_agent.display_name,
                            implemented=True,
                            state=AgentExecutionState.RUNNING,
                            summary="Running read-only security analyzers against ingested workspace.",
                            started_at=started_at,
                        )
                    )
                    await self._events.append(
                        scan_id=scan_id,
                        event_type="agent.started",
                        agent=security_agent.name,
                        message="Security Agent started read-only static analysis.",
                    )

                    async with workspace.read_only_lease() as repo_dir:
                        ctx = AgentContext(
                            scan_id=scan_id,
                            repo_url=repo_url,
                            commit_sha=result.commit_sha,
                            workspace_path=repo_dir,
                            languages=result.languages,
                            file_count=result.file_count,
                            timeout_seconds=self._settings.analyzer_timeout_seconds,
                            cancel_event=cancel_event,
                        )
                        sec_result = await security_agent.run(ctx)

                    # Persist verified findings BEFORE workspace cleanup
                    if sec_result.findings:
                        await self._findings.insert_many(sec_result.findings)
                        await self._events.append(
                            scan_id=scan_id,
                            event_type="agent.findings_persisted",
                            agent=security_agent.name,
                            message=(
                                f"Persisted {len(sec_result.findings)} verified, redacted "
                                "security finding(s) prior to workspace cleanup."
                            ),
                            payload={"count": len(sec_result.findings)},
                        )

                    for exec_rec in sec_result.analyzer_executions:
                        await self._events.append(
                            scan_id=scan_id,
                            event_type="analyzer.finished",
                            level="warning" if exec_rec.status.value in ("failed", "timed_out", "unavailable") else "info",
                            agent=security_agent.name,
                            message=(
                                f"Analyzer '{exec_rec.tool}' finished with status '{exec_rec.status.value}' "
                                f"({exec_rec.accepted_findings_count} accepted, {exec_rec.rejected_findings_count} rejected)."
                            ),
                            payload=exec_rec.model_dump(),
                        )

                    assert_agent_transition(AgentExecutionState.RUNNING, sec_result.state)
                    await self._agent_runs.upsert(
                        AgentRunRecord(
                            scan_id=scan_id,
                            agent=security_agent.name,
                            display_name=security_agent.display_name,
                            implemented=True,
                            state=sec_result.state,
                            summary=sec_result.summary,
                            findings_count=len(sec_result.findings),
                            checks_executed=sec_result.checks_executed,
                            checks_passed=sec_result.checks_passed,
                            supported_languages=sec_result.supported_languages,
                            unsupported_languages=sec_result.unsupported_languages,
                            analyzer_executions=sec_result.analyzer_executions,
                            warnings=sec_result.warnings,
                            error_code=sec_result.error_code,
                            error_message=sec_result.error_message,
                            started_at=started_at,
                            completed_at=datetime.now(timezone.utc),
                        )
                    )
                    await self._events.append(
                        scan_id=scan_id,
                        event_type=f"agent.{sec_result.state.value}",
                        level="warning" if sec_result.state in (AgentExecutionState.PARTIALLY_COMPLETED, AgentExecutionState.FAILED, AgentExecutionState.SKIPPED) else "info",
                        agent=security_agent.name,
                        message=sec_result.summary,
                        payload={
                            "findings_count": len(sec_result.findings),
                            "supported_languages": sec_result.supported_languages,
                            "unsupported_languages": sec_result.unsupported_languages,
                        },
                    )

                    # Other 3 agents remain honestly unimplemented in M3-A
                    await self._skip_non_terminal_agents(
                        scan_id,
                        "Not implemented in Milestone M3-A (planned for subsequent milestones). No checks executed.",
                    )

                    if cancel_event.is_set():
                        raise asyncio.CancelledError

                    # Always PARTIALLY_COMPLETED (never COMPLETED) because 3 of 4 agents are unimplemented
                    final_status = (
                        ScanStatus.FAILED
                        if sec_result.state == AgentExecutionState.FAILED
                        else ScanStatus.PARTIALLY_COMPLETED
                    )
                    status = await self._transition_scan(
                        scan_id,
                        status,
                        final_status,
                        error_code=sec_result.error_code,
                        error_message=sec_result.error_message,
                        mark_completed=True,
                    )
                    await self._events.append(
                        scan_id=scan_id,
                        event_type="scan.m3a_finished",
                        message=(
                            "M3-A scan finished (Security Agent executed; 3 other agents remain unimplemented). "
                            "Trust score and production readiness verdict remain unavailable."
                        ),
                        payload={
                            "final_status": final_status.value,
                            "trust_score_status": "unavailable",
                            "report_status": "unavailable",
                        },
                    )
                elif security_agent.implemented and block_reason is not None:
                    await self._skip_non_terminal_agents(
                        scan_id,
                        f"Skipped safely: {block_reason}",
                    )
                    await self._events.append(
                        scan_id=scan_id,
                        event_type="scan.m3a_isolation_skipped",
                        level="warning",
                        message=(
                            "Ingestion completed, but Security Agent was skipped because host lacks "
                            "container/OS sandbox isolation. Other 3 agents remain unimplemented."
                        ),
                        payload={
                            "trust_score_status": "unavailable",
                            "report_status": "unavailable",
                            "reason": block_reason,
                        },
                    )
                else:
                    await self._skip_non_terminal_agents(
                        scan_id,
                        "Analysis agents are not implemented in this registry configuration. No checks executed.",
                    )
                    await self._events.append(
                        scan_id=scan_id,
                        event_type="scan.m2_ingestion_ready",
                        message=(
                            "Ingestion finished. Findings, trust score, and report remain unavailable "
                            "until analysis agents are enabled."
                        ),
                        payload={"trust_score_status": "unavailable", "report_status": "unavailable"},
                    )

        except asyncio.CancelledError:
            cancel_event.set()
            logger.warning("scan_cancelled", extra={"scan_id": scan_id})
            if status in NON_TERMINAL_SCAN_STATUSES:
                await self._transition_scan(
                    scan_id,
                    status,
                    ScanStatus.CANCELLED,
                    error_code="SCAN_CANCELLED",
                    error_message="Scan was cancelled before completion.",
                    mark_completed=True,
                )
            await self._skip_non_terminal_agents(
                scan_id,
                "Skipped because scan was cancelled.",
            )
            await self._events.append(
                scan_id=scan_id,
                event_type="scan.cancelled",
                level="warning",
                message="Scan cancelled; isolated workspace cleanup scheduled.",
            )
            raise

        except IngestionError as exc:
            safe_msg = sanitize_external_message(exc.message)
            logger.warning(
                "scan_ingestion_failed",
                extra={"scan_id": scan_id, "error_code": exc.code.value, "error": safe_msg},
            )
            target_status = (
                ScanStatus.CANCELLED
                if exc.code.value == "SCAN_CANCELLED"
                else ScanStatus.FAILED
            )
            if status in NON_TERMINAL_SCAN_STATUSES:
                await self._transition_scan(
                    scan_id,
                    status,
                    target_status,
                    error_code=exc.code.value,
                    error_message=safe_msg,
                    mark_completed=True,
                )
            await self._skip_non_terminal_agents(
                scan_id,
                f"Skipped because repository ingestion ended ({exc.code.value}).",
            )
            await self._events.append(
                scan_id=scan_id,
                event_type="scan.cancelled" if target_status == ScanStatus.CANCELLED else "ingestion.failed",
                level="warning" if target_status == ScanStatus.CANCELLED else "error",
                message=safe_msg,
                payload={"error_code": exc.code.value},
            )

        except Exception:
            logger.exception("scan_unexpected_failure", extra={"scan_id": scan_id})
            if status in NON_TERMINAL_SCAN_STATUSES:
                await self._transition_scan(
                    scan_id,
                    status,
                    ScanStatus.FAILED,
                    error_code="INTERNAL_ERROR",
                    error_message="Unexpected internal error during repository ingestion.",
                    mark_completed=True,
                )
            await self._skip_non_terminal_agents(
                scan_id,
                "Skipped due to unexpected internal error during ingestion.",
            )
            await self._events.append(
                scan_id=scan_id,
                event_type="scan.failed",
                level="error",
                message="Scan failed due to an unexpected internal error.",
            )

        finally:
            if workspace is not None:
                try:
                    cleanup_ok = await workspace.cleanup()
                except Exception:
                    cleanup_ok = False
                    logger.exception("workspace_cleanup_exception", extra={"scan_id": scan_id})
                try:
                    await self._scans.set_cleanup_succeeded(scan_id, bool(cleanup_ok))
                except Exception:
                    logger.warning("cleanup_flag_persist_failed", extra={"scan_id": scan_id})

    async def wait_for_scan(self, scan_id: str, timeout: float = 30.0) -> None:
        """Await an in-flight background scan (used by shutdown and tests)."""
        task = self._tasks.get(scan_id)
        if task is not None:
            await asyncio.wait_for(asyncio.shield(task), timeout=timeout)

    async def shutdown(self) -> None:
        """Signal cancellation, terminate child trees, and clean up all active tasks."""
        for event in list(self._cancel_events.values()):
            event.set()
        pending = list(self._tasks.values())
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self._workspaces.sweep_orphaned_workspaces()
