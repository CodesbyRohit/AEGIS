"""Repository classes isolating SQLite persistence from orchestration and API routes."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from ..agents.models import AgentExecutionState, AgentRunRecord
from ..analyzers.models import AnalyzerExecutionRecord
from ..findings.models import (
    AgentName,
    Confidence,
    Finding,
    FindingNature,
    LineRange,
    MitreAttackMapping,
    RecommendedRemediation,
    Severity,
    ToolProvenance,
    VerificationStatus,
)
from ..ingestion.models import IngestionResult, LanguageStat
from ..orchestration.models import ScanEvent, ScanMode, ScanRecord, ScanStatus
from .database import Database


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value)


class ScanRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(
        self,
        *,
        scan_id: str,
        repo_url: str,
        owner: str,
        repo: str,
        status: ScanStatus = ScanStatus.QUEUED,
    ) -> ScanRecord:
        now = _utc_now_iso()
        async with self._db.write_lock:
            await self._db.connection.execute(
                """
                INSERT INTO scans (
                    scan_id, mode, repo_url, owner, repo, status,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (scan_id, ScanMode.REAL.value, repo_url, owner, repo, status.value, now, now),
            )
            await self._db.connection.commit()
            async with self._db.connection.execute(
                "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
            ) as cursor:
                row = await cursor.fetchone()
        assert row is not None
        return self._row_to_record(row)

    async def list_by_statuses(self, statuses: tuple[ScanStatus, ...]) -> list[ScanRecord]:
        if not statuses:
            return []
        placeholders = ",".join("?" for _ in statuses)
        async with self._db.connection.execute(
            f"SELECT * FROM scans WHERE status IN ({placeholders}) ORDER BY created_at ASC",
            tuple(s.value for s in statuses),
        ) as cursor:
            rows = await cursor.fetchall()
        return [self._row_to_record(row) for row in rows]

    async def set_cleanup_succeeded(self, scan_id: str, cleanup_succeeded: bool) -> None:
        now = _utc_now_iso()
        async with self._db.write_lock:
            await self._db.connection.execute(
                """
                UPDATE scans
                SET cleanup_succeeded = ?, updated_at = ?
                WHERE scan_id = ?
                """,
                (1 if cleanup_succeeded else 0, now, scan_id),
            )
            await self._db.connection.commit()

    async def get(self, scan_id: str) -> ScanRecord | None:
        async with self._db.connection.execute(
            "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        return self._row_to_record(row)

    async def update_status(
        self,
        scan_id: str,
        status: ScanStatus,
        *,
        error_code: str | None = None,
        error_message: str | None = None,
        mark_completed: bool = False,
    ) -> None:
        now = _utc_now_iso()
        completed_at = now if mark_completed else None
        async with self._db.write_lock:
            await self._db.connection.execute(
                """
                UPDATE scans
                SET status = ?,
                    error_code = ?,
                    error_message = ?,
                    updated_at = ?,
                    completed_at = COALESCE(?, completed_at)
                WHERE scan_id = ?
                """,
                (status.value, error_code, error_message, now, completed_at, scan_id),
            )
            await self._db.connection.commit()

    async def record_ingestion(self, scan_id: str, result: IngestionResult) -> None:
        now = _utc_now_iso()
        languages_json = json.dumps([lang.model_dump() for lang in result.languages])
        submodules_json = json.dumps(result.skipped_submodules)
        async with self._db.write_lock:
            await self._db.connection.execute(
                """
                UPDATE scans
                SET status = ?,
                    commit_sha = ?,
                    default_branch = ?,
                    file_count = ?,
                    total_bytes = ?,
                    git_dir_bytes = ?,
                    languages_json = ?,
                    skipped_submodules_json = ?,
                    cleanup_succeeded = ?,
                    ingestion_duration_ms = ?,
                    error_code = NULL,
                    error_message = NULL,
                    updated_at = ?,
                    ingested_at = ?
                WHERE scan_id = ?
                """,
                (
                    ScanStatus.INGESTED.value,
                    result.commit_sha,
                    result.default_branch,
                    result.file_count,
                    result.total_bytes,
                    result.git_dir_bytes,
                    languages_json,
                    submodules_json,
                    1 if result.cleanup_succeeded else 0,
                    result.duration_ms,
                    now,
                    now,
                    scan_id,
                ),
            )
            await self._db.connection.commit()

    def _row_to_record(self, row: Any) -> ScanRecord:
        languages = [
            LanguageStat.model_validate(item)
            for item in json.loads(row["languages_json"] or "[]")
        ]
        submodules = json.loads(row["skipped_submodules_json"] or "[]")
        cleanup_val = row["cleanup_succeeded"]
        return ScanRecord(
            scan_id=row["scan_id"],
            mode=ScanMode(row["mode"]),
            repo_url=row["repo_url"],
            owner=row["owner"],
            repo=row["repo"],
            status=ScanStatus(row["status"]),
            commit_sha=row["commit_sha"],
            default_branch=row["default_branch"],
            file_count=row["file_count"],
            total_bytes=row["total_bytes"],
            git_dir_bytes=row["git_dir_bytes"],
            languages=languages,
            skipped_submodules=submodules,
            cleanup_succeeded=None if cleanup_val is None else bool(cleanup_val),
            ingestion_duration_ms=row["ingestion_duration_ms"],
            error_code=row["error_code"],
            error_message=row["error_message"],
            created_at=_parse_iso(row["created_at"]) or datetime.now(timezone.utc),
            updated_at=_parse_iso(row["updated_at"]) or datetime.now(timezone.utc),
            ingested_at=_parse_iso(row["ingested_at"]),
            completed_at=_parse_iso(row["completed_at"]),
        )


class AgentRunRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def upsert(self, record: AgentRunRecord) -> None:
        now = _utc_now_iso()
        async with self._db.write_lock:
            await self._db.connection.execute(
                """
                INSERT INTO agent_runs (
                    scan_id, agent, display_name, implemented, state, summary,
                    findings_count, checks_executed, checks_passed,
                    supported_languages_json, unsupported_languages_json,
                    analyzer_executions_json, warnings_json,
                    error_code, error_message, started_at, completed_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id, agent) DO UPDATE SET
                    implemented = excluded.implemented,
                    state = excluded.state,
                    summary = excluded.summary,
                    findings_count = excluded.findings_count,
                    checks_executed = excluded.checks_executed,
                    checks_passed = excluded.checks_passed,
                    supported_languages_json = excluded.supported_languages_json,
                    unsupported_languages_json = excluded.unsupported_languages_json,
                    analyzer_executions_json = excluded.analyzer_executions_json,
                    warnings_json = excluded.warnings_json,
                    error_code = excluded.error_code,
                    error_message = excluded.error_message,
                    started_at = COALESCE(excluded.started_at, agent_runs.started_at),
                    completed_at = COALESCE(excluded.completed_at, agent_runs.completed_at),
                    updated_at = excluded.updated_at
                """,
                (
                    record.scan_id,
                    record.agent.value,
                    record.display_name,
                    1 if record.implemented else 0,
                    record.state.value,
                    record.summary,
                    record.findings_count,
                    record.checks_executed,
                    record.checks_passed,
                    json.dumps(record.supported_languages),
                    json.dumps(record.unsupported_languages),
                    json.dumps([a.model_dump() for a in record.analyzer_executions]),
                    json.dumps(record.warnings),
                    record.error_code,
                    record.error_message,
                    record.started_at.isoformat() if record.started_at else None,
                    record.completed_at.isoformat() if record.completed_at else None,
                    now,
                ),
            )
            await self._db.connection.commit()

    async def list_for_scan(self, scan_id: str) -> list[AgentRunRecord]:
        async with self._db.connection.execute(
            "SELECT * FROM agent_runs WHERE scan_id = ? ORDER BY rowid ASC",
            (scan_id,),
        ) as cursor:
            rows = await cursor.fetchall()
        return [
            AgentRunRecord(
                scan_id=row["scan_id"],
                agent=AgentName(row["agent"]),
                display_name=row["display_name"],
                implemented=bool(row["implemented"]),
                state=AgentExecutionState(row["state"]),
                summary=row["summary"],
                findings_count=row["findings_count"],
                checks_executed=row["checks_executed"],
                checks_passed=row["checks_passed"],
                supported_languages=json.loads(row["supported_languages_json"] or "[]"),
                unsupported_languages=json.loads(row["unsupported_languages_json"] or "[]"),
                analyzer_executions=[
                    AnalyzerExecutionRecord.model_validate(item)
                    for item in json.loads(row["analyzer_executions_json"] or "[]")
                ],
                warnings=json.loads(row["warnings_json"] or "[]"),
                error_code=row["error_code"],
                error_message=row["error_message"],
                started_at=_parse_iso(row["started_at"]),
                completed_at=_parse_iso(row["completed_at"]),
                updated_at=_parse_iso(row["updated_at"]) or datetime.now(timezone.utc),
            )
            for row in rows
        ]


class FindingRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def insert_many(self, findings: list[Finding]) -> None:
        if not findings:
            return
        async with self._db.write_lock:
            await self._db.connection.executemany(
                """
                INSERT INTO findings (
                    finding_id, scan_id, agent, title, description,
                    severity, confidence, finding_nature, file_path, line_start, line_end,
                    evidence, evidence_verified, detection_tool, detection_tool_version,
                    rule_id, fingerprint, provenance_json, cwe_id, owasp_category,
                    mitre_attack_json, classification_references_json, business_impact,
                    recommended_remediation_json, verification_status, detected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        f.finding_id,
                        f.scan_id,
                        f.agent.value,
                        f.title,
                        f.description,
                        f.severity.value,
                        f.confidence.value,
                        f.finding_nature.value,
                        f.file_path,
                        f.line_range.start,
                        f.line_range.end,
                        f.evidence,
                        1 if f.evidence_verified else 0,
                        f.detection_tool,
                        f.detection_tool_version,
                        f.rule_id,
                        f.fingerprint,
                        json.dumps([p.model_dump() for p in f.provenance]),
                        f.cwe_id,
                        f.owasp_category,
                        f.mitre_attack.model_dump_json() if f.mitre_attack else None,
                        json.dumps(f.classification_references),
                        f.business_impact,
                        f.recommended_remediation.model_dump_json(),
                        f.verification_status.value,
                        f.detected_at.isoformat(),
                    )
                    for f in findings
                ],
            )
            await self._db.connection.commit()

    async def list_for_scan(
        self,
        scan_id: str,
        *,
        severity: Severity | None = None,
        agent: AgentName | None = None,
    ) -> list[Finding]:
        clauses = ["scan_id = ?"]
        params: list[Any] = [scan_id]
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity.value)
        if agent is not None:
            clauses.append("agent = ?")
            params.append(agent.value)

        sql = f"SELECT * FROM findings WHERE {' AND '.join(clauses)} ORDER BY detected_at ASC"
        async with self._db.connection.execute(sql, tuple(params)) as cursor:
            rows = await cursor.fetchall()

        return [
            Finding(
                finding_id=row["finding_id"],
                scan_id=row["scan_id"],
                agent=AgentName(row["agent"]),
                title=row["title"],
                description=row["description"],
                severity=Severity(row["severity"]),
                confidence=Confidence(row["confidence"]),
                finding_nature=FindingNature(row["finding_nature"]),
                file_path=row["file_path"],
                line_range=LineRange(start=row["line_start"], end=row["line_end"]),
                evidence=row["evidence"],
                evidence_verified=bool(row["evidence_verified"]),
                detection_tool=row["detection_tool"],
                detection_tool_version=row["detection_tool_version"],
                rule_id=row["rule_id"],
                fingerprint=row["fingerprint"],
                provenance=[
                    ToolProvenance.model_validate(item)
                    for item in json.loads(row["provenance_json"] or "[]")
                ],
                cwe_id=row["cwe_id"],
                owasp_category=row["owasp_category"],
                mitre_attack=(
                    MitreAttackMapping.model_validate_json(row["mitre_attack_json"])
                    if row["mitre_attack_json"]
                    else None
                ),
                classification_references=json.loads(
                    row["classification_references_json"] or "[]"
                ),
                business_impact=row["business_impact"],
                recommended_remediation=RecommendedRemediation.model_validate_json(
                    row["recommended_remediation_json"]
                ),
                verification_status=VerificationStatus(row["verification_status"]),
                detected_at=_parse_iso(row["detected_at"]) or datetime.now(timezone.utc),
            )
            for row in rows
        ]


class EventRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def append(
        self,
        *,
        scan_id: str,
        event_type: str,
        message: str,
        level: str = "info",
        agent: AgentName | None = None,
        payload: dict[str, Any] | None = None,
    ) -> ScanEvent:
        now = _utc_now_iso()
        payload_json = json.dumps(payload or {}, default=str)
        async with self._db.write_lock:
            cursor = await self._db.connection.execute(
                """
                INSERT INTO scan_events (
                    scan_id, event_type, level, agent, message, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    event_type,
                    level,
                    agent.value if agent else None,
                    message,
                    payload_json,
                    now,
                ),
            )
            seq = cursor.lastrowid or 0
            await self._db.connection.commit()

        return ScanEvent(
            seq=seq,
            scan_id=scan_id,
            event_type=event_type,
            level=level,  # type: ignore[arg-type]
            agent=agent,
            message=message,
            payload=payload or {},
            created_at=datetime.fromisoformat(now),
        )

    async def list_for_scan(self, scan_id: str, *, after_seq: int = 0) -> list[ScanEvent]:
        async with self._db.connection.execute(
            """
            SELECT * FROM scan_events
            WHERE scan_id = ? AND seq > ?
            ORDER BY seq ASC
            """,
            (scan_id, after_seq),
        ) as cursor:
            rows = await cursor.fetchall()

        return [
            ScanEvent(
                seq=row["seq"],
                scan_id=row["scan_id"],
                event_type=row["event_type"],
                level=row["level"],
                agent=AgentName(row["agent"]) if row["agent"] else None,
                message=row["message"],
                payload=json.loads(row["payload_json"] or "{}"),
                created_at=_parse_iso(row["created_at"]) or datetime.now(timezone.utc),
            )
            for row in rows
        ]
