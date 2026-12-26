"""FastAPI routes for Milestone M2 (health, scans, findings, events, report contract)."""

from __future__ import annotations

import shutil

from fastapi import APIRouter, HTTPException, Query, Request, status

from ..agents.models import AgentExecutionState
from ..findings.models import AgentName, Severity
from ..ingestion.models import IngestionError
from ..reporting.models import ReportContract
from .schemas import (
    CreateScanRequest,
    ErrorResponse,
    FindingsListResponse,
    HealthResponse,
    ScanEventsResponse,
    ScanResponse,
)

router = APIRouter(prefix="/api", tags=["AEGIS M2 API"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service health and capability check",
)
async def health(request: Request) -> HealthResponse:
    state = request.app.state
    db_ok = await state.db.ping()
    git_ok = shutil.which(state.settings.git_binary) is not None
    agents = state.agent_registry.list_all()

    return HealthResponse(
        status="ok" if db_ok else "degraded",
        service=state.settings.app_name,
        version=state.settings.app_version,
        milestone="M2",
        environment=state.settings.env,
        database_ok=db_ok,
        git_available=git_ok,
        registered_agents=[a.name.value for a in agents],
        implemented_agents=[a.name.value for a in agents if a.implemented],
    )


async def _build_scan_response(request: Request, scan_id: str) -> ScanResponse:
    state = request.app.state
    scan = await state.scans.get(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "SCAN_NOT_FOUND", "message": f"Scan '{scan_id}' not found."},
        )

    agent_runs = await state.agent_runs.list_for_scan(scan_id)
    findings = await state.findings.list_for_scan(scan_id)
    score = state.scoring.evaluate(agent_runs, findings)
    report_contract = state.reporting.build_contract(
        scan_id=scan.scan_id,
        repo_url=scan.repo_url,
        commit_sha=scan.commit_sha,
        agent_runs=agent_runs,
        findings=findings,
    )

    return ScanResponse(
        scan_id=scan.scan_id,
        mode=scan.mode,
        status=scan.status,
        repo_url=scan.repo_url,
        owner=scan.owner,
        repo=scan.repo,
        commit_sha=scan.commit_sha,
        default_branch=scan.default_branch,
        file_count=scan.file_count,
        total_bytes=scan.total_bytes,
        git_dir_bytes=scan.git_dir_bytes,
        languages=scan.languages,
        skipped_submodules=scan.skipped_submodules,
        cleanup_succeeded=scan.cleanup_succeeded,
        ingestion_duration_ms=scan.ingestion_duration_ms,
        error_code=scan.error_code,
        error_message=scan.error_message,
        agents=agent_runs,
        trust_score=score,
        report_status=report_contract.status,
        created_at=scan.created_at,
        updated_at=scan.updated_at,
        ingested_at=scan.ingested_at,
        completed_at=scan.completed_at,
    )


@router.post(
    "/scans",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        422: {"model": ErrorResponse, "description": "Invalid or unsupported GitHub repository URL"},
    },
    summary="Queue safe ingestion of a public GitHub repository",
)
async def create_scan(payload: CreateScanRequest, request: Request) -> ScanResponse:
    try:
        scan = await request.app.state.orchestrator.enqueue_scan(payload.repo_url)
    except IngestionError as exc:
        raise HTTPException(
            status_code=exc.http_status,
            detail={"error_code": exc.code.value, "message": exc.message},
        ) from exc

    return await _build_scan_response(request, scan.scan_id)


@router.get(
    "/scans/{scan_id}",
    response_model=ScanResponse,
    responses={404: {"model": ErrorResponse}},
    summary="Get scan status, ingestion metadata, and agent execution states",
)
async def get_scan(scan_id: str, request: Request) -> ScanResponse:
    return await _build_scan_response(request, scan_id)


@router.get(
    "/scans/{scan_id}/findings",
    response_model=FindingsListResponse,
    responses={404: {"model": ErrorResponse}},
    summary="List normalized evidence-backed findings for a scan",
)
async def get_scan_findings(
    scan_id: str,
    request: Request,
    severity: Severity | None = Query(default=None),
    agent: AgentName | None = Query(default=None),
) -> FindingsListResponse:
    state = request.app.state
    scan = await state.scans.get(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "SCAN_NOT_FOUND", "message": f"Scan '{scan_id}' not found."},
        )

    agent_runs = await state.agent_runs.list_for_scan(scan_id)
    analysis_executed = any(
        run.state in (AgentExecutionState.COMPLETED, AgentExecutionState.PARTIALLY_COMPLETED)
        and run.checks_executed > 0
        for run in agent_runs
    )
    findings = await state.findings.list_for_scan(scan_id, severity=severity, agent=agent)

    note = (
        "Findings returned from executed analysis agents."
        if analysis_executed
        else "No analysis agents have executed yet (Milestone M2 implements ingestion only). Mock findings are never returned for real scans."
    )

    return FindingsListResponse(
        scan_id=scan_id,
        scan_status=scan.status,
        total=len(findings),
        analysis_executed=analysis_executed,
        note=note,
        findings=findings,
    )


@router.get(
    "/scans/{scan_id}/events",
    response_model=ScanEventsResponse,
    responses={404: {"model": ErrorResponse}},
    summary="List ordered audit events for a scan",
)
async def get_scan_events(
    scan_id: str,
    request: Request,
    after_seq: int = Query(default=0, ge=0),
) -> ScanEventsResponse:
    state = request.app.state
    scan = await state.scans.get(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "SCAN_NOT_FOUND", "message": f"Scan '{scan_id}' not found."},
        )

    events = await state.events.list_for_scan(scan_id, after_seq=after_seq)
    return ScanEventsResponse(scan_id=scan_id, total=len(events), events=events)


@router.get(
    "/scans/{scan_id}/report",
    response_model=ReportContract,
    responses={404: {"model": ErrorResponse}},
    summary="On-demand report contract (explicitly unavailable prior to M3 analysis)",
)
async def get_scan_report_contract(scan_id: str, request: Request) -> ReportContract:
    state = request.app.state
    scan = await state.scans.get(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "SCAN_NOT_FOUND", "message": f"Scan '{scan_id}' not found."},
        )

    agent_runs = await state.agent_runs.list_for_scan(scan_id)
    findings = await state.findings.list_for_scan(scan_id)
    return state.reporting.build_contract(
        scan_id=scan.scan_id,
        repo_url=scan.repo_url,
        commit_sha=scan.commit_sha,
        agent_runs=agent_runs,
        findings=findings,
    )
