"""Tests for shared agent contracts, normalized finding schema, scoring, and reporting."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.agents.models import AgentContext, AgentExecutionState, AgentRunRecord
from app.agents.registry import build_default_m2_registry
from app.findings.models import (
    AgentName,
    Confidence,
    Finding,
    LineRange,
    MitreAttackMapping,
    RecommendedRemediation,
    Severity,
    VerificationStatus,
)
from app.logging_config import redact_secrets
from app.reporting.models import ReportAvailabilityStatus
from app.reporting.service import ReportingService
from app.scoring.models import ScoreStatus
from app.scoring.service import ScoringEngine


def _valid_finding_kwargs(**overrides) -> dict:
    base = dict(
        finding_id="find_001",
        scan_id="scan_001",
        agent=AgentName.SECURITY,
        title="SQL query built via string formatting",
        description="User input is interpolated directly into a SQL statement.",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        file_path="src/db/queries.py",
        line_range=LineRange(start=42, end=45),
        evidence="cursor.execute(f'SELECT * FROM users WHERE name = {q}')",
        detection_tool="semgrep",
        rule_id="python.lang.security.audit.formatted-sql-query",
        owasp_category="A03:2021 – Injection",
        mitre_attack=MitreAttackMapping(
            technique_id="T1190",
            technique_name="Exploit Public-Facing Application",
            tactic="Initial Access",
        ),
        business_impact="Attackers could read or alter customer records.",
        recommended_remediation=RecommendedRemediation(
            summary="Use parameterized query placeholders.",
            code_snippet="cursor.execute('SELECT * FROM users WHERE name = ?', (q,))",
        ),
        verification_status=VerificationStatus.UNVERIFIED,
    )
    base.update(overrides)
    return base


async def test_m2_agent_registry_declares_four_unimplemented_agents() -> None:
    registry = build_default_m2_registry()
    agents = registry.list_all()
    assert [a.name for a in agents] == [
        AgentName.SECURITY,
        AgentName.FUNCTIONAL_QA,
        AgentName.CODE_QUALITY,
        AgentName.DEPENDENCY,
    ]
    ctx = AgentContext(scan_id="scan_1", repo_url="https://github.com/a/b", commit_sha="a" * 40)
    for agent in agents:
        assert agent.implemented is False
        res = await agent.run(ctx)
        assert res.state == AgentExecutionState.SKIPPED
        assert res.findings == []
        assert res.checks_executed == 0
        assert res.checks_passed == 0


def test_finding_schema_accepts_verified_evidence_and_optional_mappings() -> None:
    f_full = Finding(**_valid_finding_kwargs())
    assert f_full.recommended_remediation.auto_applied is False
    assert f_full.mitre_attack is not None and f_full.mitre_attack.technique_id == "T1190"

    # Quality findings legitimately omit OWASP/MITRE instead of fabricating them
    f_quality = Finding(
        **_valid_finding_kwargs(
            agent=AgentName.CODE_QUALITY,
            owasp_category=None,
            mitre_attack=None,
            detection_tool="ruff",
            rule_id="C901",
        )
    )
    assert f_quality.owasp_category is None
    assert f_quality.mitre_attack is None


@pytest.mark.parametrize(
    "bad_overrides",
    [
        {"evidence": "   "},
        {"detection_tool": ""},
        {"rule_id": "  "},
        {"file_path": "/etc/passwd"},
        {"file_path": "../escape.py"},
        {"file_path": "src\\win.py"},
        {"owasp_category": "FakeCategory"},
        {"mitre_attack": {"technique_id": "INVALID", "technique_name": "Bad"}},
        {"line_range": {"start": 10, "end": 5}},
        {"recommended_remediation": {"summary": "fix", "auto_applied": True}},
    ],
)
def test_finding_schema_rejects_fabricated_or_invalid_fields(bad_overrides: dict) -> None:
    with pytest.raises(ValidationError):
        Finding(**_valid_finding_kwargs(**bad_overrides))


def test_scoring_and_reporting_remain_explicitly_unavailable_in_m2() -> None:
    runs = [
        AgentRunRecord(
            scan_id="scan_1",
            agent=AgentName.SECURITY,
            display_name="Security Agent",
            implemented=False,
            state=AgentExecutionState.SKIPPED,
            summary="Skipped in M2.",
        )
    ]

    score = ScoringEngine().evaluate(runs, [])
    assert score.status == ScoreStatus.UNAVAILABLE
    assert score.score is None
    assert score.verdict is None

    report = ReportingService().build_contract(
        scan_id="scan_1",
        repo_url="https://github.com/acme/demo",
        commit_sha="a" * 40,
        agent_runs=runs,
        findings=[],
    )
    assert report.status == ReportAvailabilityStatus.UNAVAILABLE
    assert report.executive_layer is None
    assert report.developer_layer is None


def test_log_secret_redaction() -> None:
    msg = "clone https://user:secretpass@github.com/a/b token=ghp_123456789012345678901234 key=sk-123456789012345678901234"
    redacted = redact_secrets(msg)
    assert "secretpass" not in redacted
    assert "ghp_123456789012345678901234" not in redacted
    assert "sk-123456789012345678901234" not in redacted
    assert "[REDACTED]" in redacted
