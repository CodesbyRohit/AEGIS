"""FastAPI application entry point for AEGIS Backend (Milestone M2.1)."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .agents.registry import build_m3a_registry
from .api.rate_limit import SlidingWindowRateLimiter
from .api.routes import router as api_router
from .config import Settings, get_settings
from .db.database import Database
from .db.repositories import (
    AgentRunRepository,
    EventRepository,
    FindingRepository,
    ScanRepository,
)
from .ingestion.git_cloner import GitCloner
from .logging_config import configure_logging, sanitize_external_message
from .orchestration.orchestrator import ScanOrchestrator
from .reporting.service import ReportingService
from .scoring.service import ScoringEngine
from .security.agent import SecurityAgent
from .workspace.manager import WorkspaceManager

logger = logging.getLogger("aegis.main")


def create_app(
    settings_override: Settings | None = None,
    cloner_override: GitCloner | None = None,
    security_agent_override: SecurityAgent | None = None,
) -> FastAPI:
    """Create and configure a FastAPI application instance."""
    settings = settings_override or get_settings()
    configure_logging(level=settings.log_level, use_json=settings.log_json)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = Database(settings.database_path)
        await db.connect()

        scans = ScanRepository(db)
        agent_runs = AgentRunRepository(db)
        findings = FindingRepository(db)
        events = EventRepository(db)
        security_agent = security_agent_override or SecurityAgent(settings)
        agent_registry = build_m3a_registry(security_agent)
        workspace_manager = WorkspaceManager(settings.temp_dir_base)
        cloner = cloner_override or GitCloner(settings)
        scoring = ScoringEngine()
        reporting = ReportingService()
        rate_limiter = SlidingWindowRateLimiter(
            max_requests=settings.rate_limit_requests,
            window_seconds=settings.rate_limit_window_seconds,
        )
        orchestrator = ScanOrchestrator(
            settings=settings,
            scans=scans,
            agent_runs=agent_runs,
            findings=findings,
            events=events,
            cloner=cloner,
            agent_registry=agent_registry,
            workspace_manager=workspace_manager,
        )

        # Recover orphaned scans & sweep stale temp workspaces left by prior crashes
        recovered_scans, removed_ws = await orchestrator.recover_orphaned_scans()

        app.state.settings = settings
        app.state.db = db
        app.state.scans = scans
        app.state.agent_runs = agent_runs
        app.state.findings = findings
        app.state.events = events
        app.state.agent_registry = agent_registry
        app.state.workspace_manager = workspace_manager
        app.state.cloner = cloner
        app.state.scoring = scoring
        app.state.reporting = reporting
        app.state.rate_limiter = rate_limiter
        app.state.orchestrator = orchestrator

        logger.info(
            "aegis_backend_started",
            extra={
                "env": settings.env,
                "version": settings.app_version,
                "milestone": "M3-A",
                "security_isolation_mode": settings.security_isolation_mode.value,
                "orphaned_scans_recovered": recovered_scans,
                "orphaned_workspaces_removed": removed_ws,
            },
        )
        try:
            yield
        finally:
            await orchestrator.shutdown()
            await db.close()
            logger.info("aegis_backend_stopped")

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "AEGIS Milestone M2.1 — Hardened Backend Foundation.\n\n"
            "Provides hardened public GitHub repository ingestion, isolated read-only "
            "workspace lifecycle management, SQLite persistence, rate limits, bounded "
            "scan queue capacity, startup orphan recovery, shared contracts for the 4 "
            "analysis agents, normalized finding schemas, and explicit unavailability "
            "contracts prior to Milestone M3."
        ),
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        if isinstance(exc.detail, dict):
            content = {
                "error_code": str(exc.detail.get("error_code", "HTTP_ERROR")),
                "message": sanitize_external_message(str(exc.detail.get("message", "Request error."))),
            }
        else:
            content = {
                "error_code": "HTTP_ERROR",
                "message": sanitize_external_message(str(exc.detail)),
            }
        return JSONResponse(status_code=exc.status_code, content=content, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        first = exc.errors()[0] if exc.errors() else {}
        loc = ".".join(str(p) for p in first.get("loc", []) if p != "body")
        msg = first.get("msg", "Invalid request payload.")
        formatted = f"{loc}: {msg}" if loc else msg
        return JSONResponse(
            status_code=422,
            content={
                "error_code": "VALIDATION_ERROR",
                "message": sanitize_external_message(formatted),
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
        logger.exception("unhandled_api_exception")
        return JSONResponse(
            status_code=500,
            content={
                "error_code": "INTERNAL_ERROR",
                "message": "An unexpected internal error occurred.",
            },
        )

    app.include_router(api_router)
    return app


app = create_app()
