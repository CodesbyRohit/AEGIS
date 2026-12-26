"""FastAPI application entry point for AEGIS Backend (Milestone M2)."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .agents.registry import build_default_m2_registry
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
from .logging_config import configure_logging
from .orchestration.orchestrator import ScanOrchestrator
from .reporting.service import ReportingService
from .scoring.service import ScoringEngine

logger = logging.getLogger("aegis.main")


def create_app(
    settings_override: Settings | None = None,
    cloner_override: GitCloner | None = None,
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
        agent_registry = build_default_m2_registry()
        cloner = cloner_override or GitCloner(settings)
        scoring = ScoringEngine()
        reporting = ReportingService()
        orchestrator = ScanOrchestrator(
            settings=settings,
            scans=scans,
            agent_runs=agent_runs,
            findings=findings,
            events=events,
            cloner=cloner,
            agent_registry=agent_registry,
        )

        app.state.settings = settings
        app.state.db = db
        app.state.scans = scans
        app.state.agent_runs = agent_runs
        app.state.findings = findings
        app.state.events = events
        app.state.agent_registry = agent_registry
        app.state.cloner = cloner
        app.state.scoring = scoring
        app.state.reporting = reporting
        app.state.orchestrator = orchestrator

        logger.info(
            "aegis_backend_started",
            extra={
                "env": settings.env,
                "version": settings.app_version,
                "database_path": settings.database_path,
                "milestone": "M2",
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
            "AEGIS Milestone M2 — Real Backend Foundation.\n\n"
            "Provides safe public GitHub repository ingestion, SQLite persistence, "
            "shared contracts for the 4 analysis agents, normalized evidence-driven "
            "finding schemas, and explicit unavailability contracts for scoring and "
            "reporting prior to Milestone M3 analyzer implementation."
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
            return JSONResponse(status_code=exc.status_code, content=exc.detail)
        return JSONResponse(
            status_code=exc.status_code,
            content={"error_code": "HTTP_ERROR", "message": str(exc.detail)},
        )

    app.include_router(api_router)
    return app


app = create_app()
