"""Async SQLite database lifecycle, schema init, and additive M3-A column migrations."""

from __future__ import annotations

import asyncio
from pathlib import Path

import aiosqlite

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL DEFAULT 'real' CHECK (mode IN ('real')),
    repo_url TEXT NOT NULL,
    owner TEXT NOT NULL,
    repo TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'queued', 'ingesting', 'ingested', 'analyzing',
            'completed', 'partially_completed', 'failed', 'cancelled'
        )
    ),
    commit_sha TEXT,
    default_branch TEXT,
    file_count INTEGER,
    total_bytes INTEGER,
    git_dir_bytes INTEGER,
    languages_json TEXT NOT NULL DEFAULT '[]',
    skipped_submodules_json TEXT NOT NULL DEFAULT '[]',
    cleanup_succeeded INTEGER,
    ingestion_duration_ms INTEGER,
    error_code TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    ingested_at TEXT,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS agent_runs (
    scan_id TEXT NOT NULL,
    agent TEXT NOT NULL CHECK (
        agent IN ('security', 'functional_qa', 'code_quality', 'dependency')
    ),
    display_name TEXT NOT NULL,
    implemented INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK (
        state IN ('pending', 'running', 'completed', 'partially_completed', 'failed', 'skipped')
    ),
    summary TEXT NOT NULL,
    findings_count INTEGER NOT NULL DEFAULT 0,
    checks_executed INTEGER NOT NULL DEFAULT 0,
    checks_passed INTEGER NOT NULL DEFAULT 0,
    supported_languages_json TEXT NOT NULL DEFAULT '[]',
    unsupported_languages_json TEXT NOT NULL DEFAULT '[]',
    analyzer_executions_json TEXT NOT NULL DEFAULT '[]',
    warnings_json TEXT NOT NULL DEFAULT '[]',
    error_code TEXT,
    error_message TEXT,
    started_at TEXT,
    completed_at TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (scan_id, agent),
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    agent TEXT NOT NULL CHECK (
        agent IN ('security', 'functional_qa', 'code_quality', 'dependency')
    ),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (
        severity IN ('critical', 'high', 'medium', 'low', 'info')
    ),
    confidence TEXT NOT NULL CHECK (
        confidence IN ('high', 'medium', 'low')
    ),
    finding_nature TEXT NOT NULL DEFAULT 'potential',
    file_path TEXT NOT NULL,
    line_start INTEGER NOT NULL CHECK (line_start >= 1),
    line_end INTEGER NOT NULL CHECK (line_end >= line_start),
    evidence TEXT NOT NULL,
    evidence_verified INTEGER NOT NULL DEFAULT 0,
    detection_tool TEXT NOT NULL,
    detection_tool_version TEXT NOT NULL DEFAULT 'unknown',
    rule_id TEXT NOT NULL,
    fingerprint TEXT,
    provenance_json TEXT NOT NULL DEFAULT '[]',
    cwe_id TEXT,
    owasp_category TEXT,
    mitre_attack_json TEXT,
    classification_references_json TEXT NOT NULL DEFAULT '[]',
    business_impact TEXT NOT NULL,
    recommended_remediation_json TEXT NOT NULL,
    verification_status TEXT NOT NULL CHECK (
        verification_status IN ('unverified', 'verified', 'false_positive', 'fixed', 'accepted_risk')
    ),
    detected_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(scan_id, severity);

CREATE TABLE IF NOT EXISTS scan_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    level TEXT NOT NULL CHECK (level IN ('info', 'warning', 'error')),
    agent TEXT,
    message TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_events_scan_seq ON scan_events(scan_id, seq);
"""

_ADDITIVE_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("agent_runs", "supported_languages_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("agent_runs", "unsupported_languages_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("agent_runs", "analyzer_executions_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("agent_runs", "warnings_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("findings", "finding_nature", "TEXT NOT NULL DEFAULT 'potential'"),
    ("findings", "evidence_verified", "INTEGER NOT NULL DEFAULT 0"),
    ("findings", "detection_tool_version", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("findings", "fingerprint", "TEXT"),
    ("findings", "provenance_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("findings", "cwe_id", "TEXT"),
    ("findings", "classification_references_json", "TEXT NOT NULL DEFAULT '[]'"),
)


async def _apply_additive_migrations(conn: aiosqlite.Connection) -> None:
    """Safely add M3-A columns and indexes when opening an existing M2 SQLite database."""
    for table, column, ddl in _ADDITIVE_COLUMNS:
        async with conn.execute(f"PRAGMA table_info({table})") as cursor:
            cols = {row[1] for row in await cursor.fetchall()}
        if column not in cols:
            await conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(scan_id, fingerprint)"
    )


class Database:
    """Thin async SQLite wrapper with serialized write lock and explicit PRAGMAs."""

    def __init__(self, database_path: str) -> None:
        self._database_path = database_path
        self._conn: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()

    @property
    def connection(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database has not been initialized. Call connect() first.")
        return self._conn

    @property
    def write_lock(self) -> asyncio.Lock:
        return self._write_lock

    async def connect(self) -> None:
        if self._conn is not None:
            return
        if self._database_path != ":memory:":
            Path(self._database_path).expanduser().resolve().parent.mkdir(
                parents=True, exist_ok=True
            )
        conn = await aiosqlite.connect(self._database_path)
        try:
            conn.row_factory = aiosqlite.Row
            await conn.execute("PRAGMA foreign_keys = ON;")
            await conn.execute("PRAGMA busy_timeout = 5000;")
            if self._database_path != ":memory:":
                await conn.execute("PRAGMA journal_mode = WAL;")
            await conn.executescript(SCHEMA_SQL)
            await _apply_additive_migrations(conn)
            await conn.execute("PRAGMA foreign_keys = ON;")
            await conn.commit()
        except Exception:
            await conn.close()
            raise
        self._conn = conn

    async def ping(self) -> bool:
        try:
            async with self.connection.execute("SELECT 1") as cursor:
                row = await cursor.fetchone()
            return row is not None and row[0] == 1
        except Exception:
            return False

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None
