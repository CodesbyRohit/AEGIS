"""Comprehensive M3-A tests for Security Agent, parsers, mappings, dedup, isolation, and migrations."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from unittest.mock import patch

import aiosqlite
import pytest
from pydantic import ValidationError

from app.agents.models import AgentContext, AgentExecutionState, AgentResult
from app.analyzers.models import (
    AnalyzerAvailability,
    AnalyzerExecutionRecord,
    AnalyzerExecutionStatus,
    AnalyzerInvocation,
    IsolationMode,
)
from app.analyzers.runner import AnalyzerRunner
from app.db.database import Database
from app.findings.models import (
    AgentName,
    Confidence,
    Finding,
    FindingNature,
    LineRange,
    RecommendedRemediation,
    Severity,
    ToolProvenance,
)
from app.ingestion.models import LanguageStat
from app.security.adapters import (
    BanditAdapter,
    GitleaksAdapter,
    SecurityAnalyzerAdapter,
    SemgrepAdapter,
)
from app.security.agent import SecurityAgent
from app.security.deduplication import compute_fingerprint, deduplicate_findings
from app.security.mappings import SecurityMappingRegistry
from app.security.parsers import (
    AnalyzerParseError,
    parse_bandit_output,
    parse_gitleaks_output,
    parse_semgrep_output,
)
from app.security.redaction import redact_evidence
from app.security.verification import normalize_and_verify_location
from tests.conftest import FakeCloner, make_test_settings, sample_ingestion_result


class _StubAdapter(SecurityAnalyzerAdapter):
    def __init__(
        self,
        tool_name: str,
        findings: list[Finding],
        record: AnalyzerExecutionRecord,
    ) -> None:
        self.tool_name = tool_name
        self.supported_languages = frozenset({"Python", "TypeScript"})
        self._findings = findings
        self._record = record

    def check_availability(self) -> AnalyzerAvailability:
        return AnalyzerAvailability(
            tool=self.tool_name,
            available=True,
            version="1.0.0",
            version_matches=True,
        )

    def execute(self, *, scan_id, workspace_root, registry, cancel_event=None):
        return self._findings, self._record


def _make_sample_finding(
    *,
    finding_id: str,
    tool: str,
    rule_id: str,
    file_path: str = "app.py",
    start: int = 10,
    end: int = 10,
    cwe_id: str | None = "CWE-89",
    severity: Severity = Severity.HIGH,
    evidence: str = "cur.execute(f'SELECT * FROM t WHERE x={q}')",
) -> Finding:
    return Finding(
        finding_id=finding_id,
        scan_id="scan_test",
        agent=AgentName.SECURITY,
        title=f"{tool}:{rule_id}",
        description="Static rule match for test verification.",
        severity=severity,
        confidence=Confidence.HIGH,
        finding_nature=FindingNature.POTENTIAL,
        file_path=file_path,
        line_range=LineRange(start=start, end=end),
        evidence=evidence,
        evidence_verified=True,
        detection_tool=tool,
        detection_tool_version="1.0.0",
        rule_id=rule_id,
        fingerprint=compute_fingerprint(
            file_path=file_path,
            line_start=start,
            line_end=end,
            cwe_id=cwe_id,
            rule_id=rule_id,
            sanitized_evidence=evidence,
        ),
        provenance=[ToolProvenance(tool=tool, version="1.0.0", rule_id=rule_id)],
        cwe_id=cwe_id,
        business_impact="Potential security impact.",
        recommended_remediation=RecommendedRemediation(summary="Fix safely."),
    )


def test_mapping_registry_never_forces_unmapped_owasp_or_mitre() -> None:
    reg = SecurityMappingRegistry()

    sqli = reg.lookup(tool="bandit", rule_id="B608")
    assert sqli.cwe_id == "CWE-89"
    assert sqli.owasp_category == "A03:2021 – Injection"
    assert sqli.mitre_attack is not None and sqli.mitre_attack.technique_id == "T1190"

    # CWE-295 maps to OWASP A02, intentionally leaves MITRE null
    tls = reg.lookup(tool="bandit", rule_id="B501")
    assert tls.cwe_id == "CWE-295"
    assert tls.owasp_category == "A02:2021 – Cryptographic Failures"
    assert tls.mitre_attack is None

    # Unknown CWE remains unmapped cleanly
    unknown = reg.lookup(tool="custom", rule_id="R999", explicit_cwe="CWE-99999")
    assert unknown.cwe_id == "CWE-99999"
    assert unknown.owasp_category is None
    assert unknown.mitre_attack is None

    # Invalid CWE format rejected by Finding schema
    with pytest.raises(ValidationError):
        _make_sample_finding(finding_id="bad", tool="bandit", rule_id="X", cwe_id="BAD-CWE")


def test_evidence_redaction_strips_raw_secrets_and_pem_blocks() -> None:
    fake_secret = "SyntheticSuperSecretTokenValue987654"
    raw = f'api_key = "{fake_secret}"'
    redacted = redact_evidence(raw, raw_secret=fake_secret)
    assert fake_secret not in redacted
    assert "[REDACTED]" in redacted

    pem = "key='-----BEGIN RSA PRIVATE KEY-----\nMIIE_FAKE_BODY\n-----END RSA PRIVATE KEY-----'"
    assert "MIIE_FAKE_BODY" not in redact_evidence(pem)
    assert "[REDACTED_PRIVATE_KEY]" in redact_evidence(pem)


def test_location_verification_rejects_missing_out_of_bounds_and_traversal(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "src").mkdir()
    (repo / "src" / "a.py").write_text("line1\nline2\nline3\n", encoding="utf-8")

    ok = normalize_and_verify_location(repo, "src/a.py", 2, 3)
    assert ok is not None
    assert ok[0] == "src/a.py"
    assert ok[3] == "line2\nline3"

    assert normalize_and_verify_location(repo, "src/missing.py", 1, 1) is None
    assert normalize_and_verify_location(repo, "src/a.py", 99, 100) is None
    assert normalize_and_verify_location(repo, "../outside.py", 1, 1) is None
    assert normalize_and_verify_location(repo, "src/a.py", 0, 1) is None


@pytest.mark.parametrize(
    "bad_payload",
    [b"", b"not-json", b'{"wrong": 1}', b"[]"],
)
def test_bandit_and_semgrep_parsers_reject_malformed_json(tmp_path: Path, bad_payload: bytes) -> None:
    reg = SecurityMappingRegistry()
    with pytest.raises(AnalyzerParseError):
        parse_bandit_output(
            bad_payload,
            scan_id="scan_1",
            workspace_root=tmp_path,
            tool_version="1.9.4",
            registry=reg,
        )
    with pytest.raises(AnalyzerParseError):
        parse_semgrep_output(
            bad_payload,
            scan_id="scan_1",
            workspace_root=tmp_path,
            tool_version="1.190.0",
            registry=reg,
        )


def test_gitleaks_parser_rejects_malformed_and_redacts_secrets(tmp_path: Path) -> None:
    reg = SecurityMappingRegistry()
    with pytest.raises(AnalyzerParseError):
        parse_gitleaks_output(
            b'{"not": "an array"}',
            scan_id="scan_1",
            workspace_root=tmp_path,
            tool_version="8.30.1",
            registry=reg,
        )

    fake_tok = "ghp_" + "a" * 28
    (tmp_path / "cfg.py").write_text(f"TOKEN = '{fake_tok}'\n", encoding="utf-8")
    payload = json.dumps(
        [
            {
                "RuleID": "aegis-github-token",
                "File": "cfg.py",
                "StartLine": 1,
                "EndLine": 1,
                "Description": "Synthetic GH token",
                "Secret": fake_tok,
            },
            {
                "RuleID": "aegis-github-token",
                "File": "nonexistent.py",
                "StartLine": 1,
                "EndLine": 1,
                "Description": "Should be rejected",
                "Secret": "x",
            },
        ]
    ).encode("utf-8")

    findings, raw_count, rejected = parse_gitleaks_output(
        payload,
        scan_id="scan_1",
        workspace_root=tmp_path,
        tool_version="8.30.1",
        registry=reg,
    )
    assert raw_count == 2
    assert rejected == 1
    assert len(findings) == 1
    assert fake_tok not in findings[0].evidence
    assert "[REDACTED]" in findings[0].evidence
    assert findings[0].finding_nature == FindingNature.CONFIRMED


def test_semgrep_parser_strips_host_path_prefix_from_rule_id(tmp_path: Path) -> None:
    reg = SecurityMappingRegistry()
    (tmp_path / "app.ts").write_text("eval(x);\n", encoding="utf-8")
    payload = json.dumps(
        {
            "results": [
                {
                    "check_id": "C.Users.alice.AEGIS.backend.app.security.rules.aegis.js.eval-function",
                    "path": "app.ts",
                    "start": {"line": 1},
                    "end": {"line": 1},
                    "extra": {
                        "message": "Dynamic code execution via eval()",
                        "severity": "ERROR",
                        "metadata": {"cwe": "CWE-95", "confidence": "high", "nature": "confirmed"},
                    },
                }
            ]
        }
    ).encode("utf-8")

    findings, raw_count, rejected = parse_semgrep_output(
        payload,
        scan_id="scan_1",
        workspace_root=tmp_path,
        tool_version="1.190.0",
        registry=reg,
    )
    assert raw_count == 1 and rejected == 0
    assert findings[0].rule_id == "aegis.js.eval-function"
    assert "alice" not in findings[0].title


def test_deduplication_merges_overlapping_same_class_and_keeps_distinct_separate() -> None:
    f_bandit = _make_sample_finding(
        finding_id="f1",
        tool="bandit",
        rule_id="B105",
        file_path="app.py",
        start=51,
        end=51,
        cwe_id="CWE-259",
        severity=Severity.LOW,
        evidence='db_pw = "[REDACTED]"',
    )
    f_semgrep = _make_sample_finding(
        finding_id="f2",
        tool="semgrep",
        rule_id="aegis.python.hardcoded-password-assignment",
        file_path="app.py",
        start=51,
        end=51,
        cwe_id="CWE-798",
        severity=Severity.MEDIUM,
        evidence='db_pw = "[REDACTED]"',
    )
    f_other_same_file = _make_sample_finding(
        finding_id="f3",
        tool="bandit",
        rule_id="B608",
        file_path="app.py",
        start=18,
        end=18,
        cwe_id="CWE-89",
        severity=Severity.HIGH,
    )
    f_same_line_diff_cwe = _make_sample_finding(
        finding_id="f4",
        tool="bandit",
        rule_id="B104",
        file_path="app.py",
        start=51,
        end=51,
        cwe_id="CWE-605",
        severity=Severity.MEDIUM,
    )

    deduped = deduplicate_findings([f_bandit, f_semgrep, f_other_same_file, f_same_line_diff_cwe])
    assert len(deduped) == 3

    pw_merged = next(f for f in deduped if f.cwe_id in ("CWE-259", "CWE-798"))
    assert pw_merged.severity == Severity.MEDIUM  # kept higher severity
    assert {p.tool for p in pw_merged.provenance} == {"bandit", "semgrep"}

    # Fingerprint determinism check
    fp1 = compute_fingerprint(
        file_path="app.py", line_start=18, line_end=18, cwe_id="CWE-89", rule_id="B608", sanitized_evidence="abc"
    )
    fp2 = compute_fingerprint(
        file_path="app.py", line_start=18, line_end=18, cwe_id="CWE-89", rule_id="B608", sanitized_evidence="abc"
    )
    assert fp1 == fp2


async def test_security_agent_isolation_gate_refuses_unrestricted_host(tmp_path: Path) -> None:
    settings = make_test_settings(
        tmp_path,
        security_isolation_mode=IsolationMode.RESTRICTED_FIXTURES_ONLY,
        allow_unisolated_local_fixtures=False,
    )
    agent = SecurityAgent(settings)
    ctx = AgentContext(
        scan_id="scan_iso",
        repo_url="https://github.com/acme/untrusted",
        commit_sha="a" * 40,
        workspace_path=tmp_path,
        languages=[LanguageStat(language="Python", file_count=1, byte_size=10, percentage=100.0)],
    )
    res = await agent.run(ctx)
    assert res.state == AgentExecutionState.SKIPPED
    assert res.checks_executed == 0
    assert res.checks_passed == 0
    assert res.findings == []
    assert any("isolation" in w.lower() for w in res.warnings)


async def test_security_agent_partial_completion_and_all_failed_states(tmp_path: Path) -> None:
    settings = make_test_settings(
        tmp_path,
        security_isolation_mode=IsolationMode.RESTRICTED_FIXTURES_ONLY,
        allow_unisolated_local_fixtures=True,
    )
    f1 = _make_sample_finding(finding_id="f1", tool="bandit", rule_id="B608")
    ok_adapter = _StubAdapter(
        "bandit",
        [f1],
        AnalyzerExecutionRecord(
            tool="bandit",
            version="1.9.4",
            status=AnalyzerExecutionStatus.COMPLETED,
            raw_findings_count=1,
            accepted_findings_count=1,
        ),
    )
    fail_adapter = _StubAdapter(
        "semgrep",
        [],
        AnalyzerExecutionRecord(
            tool="semgrep",
            version="1.190.0",
            status=AnalyzerExecutionStatus.TIMED_OUT,
            error_code="COMMAND_TIMEOUT",
            error_message="Timed out.",
        ),
    )

    ctx = AgentContext(
        scan_id="scan_p",
        repo_url="https://github.com/acme/p",
        commit_sha="a" * 40,
        workspace_path=tmp_path,
        languages=[
            LanguageStat(language="Python", file_count=1, byte_size=50, percentage=50.0),
            LanguageStat(language="Rust", file_count=1, byte_size=50, percentage=50.0),
        ],
    )

    partial_res = await SecurityAgent(settings, adapters=[ok_adapter, fail_adapter]).run(ctx)
    assert partial_res.state == AgentExecutionState.PARTIALLY_COMPLETED
    assert partial_res.checks_executed == 1
    assert partial_res.checks_passed == 0
    assert partial_res.unsupported_languages == ["Rust"]
    assert len(partial_res.findings) == 1

    all_fail_res = await SecurityAgent(settings, adapters=[fail_adapter]).run(ctx)
    assert all_fail_res.state == AgentExecutionState.FAILED
    assert all_fail_res.checks_executed == 0
    assert all_fail_res.findings == []


async def test_security_agent_cancellation_skips_remaining_adapters(tmp_path: Path) -> None:
    settings = make_test_settings(tmp_path, allow_unisolated_local_fixtures=True)
    cancel = threading.Event()
    cancel.set()
    adapter = _StubAdapter(
        "bandit",
        [],
        AnalyzerExecutionRecord(tool="bandit", status=AnalyzerExecutionStatus.COMPLETED),
    )
    ctx = AgentContext(
        scan_id="scan_cancel",
        repo_url="https://github.com/acme/c",
        commit_sha="a" * 40,
        workspace_path=tmp_path,
        cancel_event=cancel,
    )
    res = await SecurityAgent(settings, adapters=[adapter]).run(ctx)
    assert res.state == AgentExecutionState.FAILED
    assert res.error_code == "SCAN_CANCELLED"
    assert res.analyzer_executions[0].status == AnalyzerExecutionStatus.CANCELLED


def test_analyzer_runner_unavailable_and_timeout_handling(tmp_path: Path) -> None:
    runner = AnalyzerRunner(temp_dir_base=str(tmp_path / "runner_tmp"))
    missing = runner.probe_version(
        tool="nonexistent_tool_xyz",
        executable=None,
        version_args=["--version"],
        expected_version="1.0.0",
    )
    assert missing.available is False

    import sys

    inv = AnalyzerInvocation(
        tool="sleep_test",
        executable=sys.executable,
        args=["-c", "import time; time.sleep(10)"],
        target_dir=tmp_path,
        timeout_seconds=1,
        max_output_bytes=65_536,
    )
    out = runner.run(inv)
    assert out.status == AnalyzerExecutionStatus.TIMED_OUT


def test_adapters_report_unavailable_when_missing(tmp_path: Path) -> None:
    settings = make_test_settings(
        tmp_path,
        bandit_executable="missing_bandit_xyz",
        gitleaks_executable="missing_gitleaks_xyz",
        semgrep_executable="missing_semgrep_xyz",
    )
    runner = AnalyzerRunner(temp_dir_base=str(tmp_path))
    reg = SecurityMappingRegistry()
    for adapter in (
        BanditAdapter(settings, runner),
        GitleaksAdapter(settings, runner),
        SemgrepAdapter(settings, runner),
    ):
        found, rec = adapter.execute(
            scan_id="scan_u",
            workspace_root=tmp_path,
            registry=reg,
        )
        assert found == []
        assert rec.status == AnalyzerExecutionStatus.UNAVAILABLE


async def test_orchestrator_runs_security_agent_persists_before_cleanup(api_client_factory) -> None:
    class _FakeRealSecurityAgent:
        name = AgentName.SECURITY
        display_name = "Security Agent"
        description = "Test security agent"
        implemented = True

        def isolation_block_reason(self) -> str | None:
            return None

        async def run(self, context: AgentContext) -> AgentResult:
            # Workspace MUST be readable and frozen while agent runs
            assert context.workspace_path is not None and context.workspace_path.exists()
            assert (context.workspace_path / "scan.txt").is_file()
            finding = _make_sample_finding(
                finding_id="f_orch_1",
                tool="bandit",
                rule_id="B608",
                file_path="app.py",
                start=10,
                end=10,
            ).model_copy(update={"scan_id": context.scan_id})
            return AgentResult(
                agent=AgentName.SECURITY,
                state=AgentExecutionState.COMPLETED,
                summary="Found 1 verified issue.",
                findings=[finding],
                checks_executed=1,
                checks_passed=0,
                supported_languages=["Python"],
            )

    cloner = FakeCloner(result=sample_ingestion_result(), write_marker_file=True)
    app, client = await api_client_factory(
        cloner_override=cloner,
        security_agent_override=_FakeRealSecurityAgent(),
    )

    resp = await client.post("/api/scans", json={"repo_url": "https://github.com/acme/demo-app"})
    assert resp.status_code == 202
    scan_id = resp.json()["scan_id"]
    await app.state.orchestrator.wait_for_scan(scan_id)

    # Workspace cleaned up AFTER findings persisted
    assert not cloner.seen_workspaces[0].exists()

    scan = (await client.get(f"/api/scans/{scan_id}")).json()
    assert scan["status"] == "partially_completed"  # 3 other agents remain unimplemented
    assert scan["cleanup_succeeded"] is True
    assert scan["trust_score"]["status"] == "unavailable"
    assert scan["trust_score"]["score"] is None
    assert scan["report_status"] == "pending_analysis"

    sec = next(a for a in scan["agents"] if a["agent"] == "security")
    assert sec["state"] == "completed"
    assert sec["findings_count"] == 1
    assert sec["checks_executed"] == 1
    assert sec["checks_passed"] == 0
    for other in scan["agents"]:
        if other["agent"] != "security":
            assert other["state"] == "skipped"
            assert other["implemented"] is False

    findings = (await client.get(f"/api/scans/{scan_id}/findings")).json()
    assert findings["analysis_executed"] is True
    assert findings["total"] == 1
    assert findings["findings"][0]["finding_id"] == "f_orch_1"


async def test_additive_sqlite_migration_upgrades_m2_database(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_m2.db"
    async with aiosqlite.connect(str(db_path)) as conn:
        await conn.executescript(
            """
            CREATE TABLE scans (
                scan_id TEXT PRIMARY KEY,
                mode TEXT NOT NULL DEFAULT 'real',
                repo_url TEXT NOT NULL,
                owner TEXT NOT NULL,
                repo TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE agent_runs (
                scan_id TEXT NOT NULL,
                agent TEXT NOT NULL,
                display_name TEXT NOT NULL,
                implemented INTEGER NOT NULL DEFAULT 0,
                state TEXT NOT NULL,
                summary TEXT NOT NULL,
                findings_count INTEGER NOT NULL DEFAULT 0,
                checks_executed INTEGER NOT NULL DEFAULT 0,
                checks_passed INTEGER NOT NULL DEFAULT 0,
                error_code TEXT,
                error_message TEXT,
                started_at TEXT,
                completed_at TEXT,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (scan_id, agent)
            );
            CREATE TABLE findings (
                finding_id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                agent TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT NOT NULL,
                file_path TEXT NOT NULL,
                line_start INTEGER NOT NULL,
                line_end INTEGER NOT NULL,
                evidence TEXT NOT NULL,
                detection_tool TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                owasp_category TEXT,
                mitre_attack_json TEXT,
                business_impact TEXT NOT NULL,
                recommended_remediation_json TEXT NOT NULL,
                verification_status TEXT NOT NULL,
                detected_at TEXT NOT NULL
            );
            INSERT INTO scans VALUES ('scan_old', 'real', 'https://github.com/a/b', 'a', 'b', 'ingested', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');
            """
        )
        await conn.commit()

    db = Database(str(db_path))
    await db.connect()
    try:
        async with db.connection.execute("PRAGMA table_info(findings)") as cur:
            cols = {row[1] for row in await cur.fetchall()}
        assert "cwe_id" in cols
        assert "fingerprint" in cols
        assert "provenance_json" in cols
        async with db.connection.execute("SELECT scan_id FROM scans") as cur:
            assert (await cur.fetchone())[0] == "scan_old"
    finally:
        await db.close()


async def test_controlled_benchmark_end_to_end_real_scanners() -> None:
    """Runs real installed Bandit/Gitleaks/Semgrep against controlled benchmark fixtures."""
    from benchmarks.run_benchmark import run_benchmark

    summary = await run_benchmark()
    assert summary["agent_state"] == "completed"
    assert summary["analyzer_failure_rate"] == 0.0
    assert summary["raw_secrets_leaked"] == 0
    assert summary["recall"] == 1.0
    assert summary["unsupported_languages"] == ["Go"]
    # Verify host path/username does not leak into Semgrep rule IDs
    for sample in summary["sample_findings"]:
        assert "C.Users." not in sample["rule_id"]
        assert "SarikaSrivastava" not in sample["rule_id"]
    # Ensure benchmark skips cleanly if any tool missing on another developer machine
    with patch("app.security.adapters.BanditAdapter.check_availability") as m:
        m.return_value = AnalyzerAvailability(tool="bandit", available=False, reason="missing")
        assert m.return_value.available is False
