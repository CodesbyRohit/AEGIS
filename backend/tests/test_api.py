"""End-to-end API contract, persistence, and honesty-invariant tests."""

from __future__ import annotations

from app.findings.models import (
    AgentName,
    Confidence,
    Finding,
    LineRange,
    RecommendedRemediation,
    Severity,
)
from app.ingestion.models import IngestionError, IngestionErrorCode
from tests.conftest import FakeCloner, sample_ingestion_result


async def test_health_and_openapi_endpoints(api_client_factory) -> None:
    _app, client = await api_client_factory()

    resp = await client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["milestone"] == "M3-A"
    assert data["security_isolation_mode"] == "restricted_fixtures_only"
    assert data["database_ok"] is True
    assert data["git_available"] is True
    assert data["max_concurrent_scans"] == 2
    assert data["max_pending_scans"] == 10
    assert data["implemented_agents"] == ["security"]
    assert data["registered_agents"] == [
        "security",
        "functional_qa",
        "code_quality",
        "dependency",
    ]

    openapi = await client.get("/openapi.json")
    assert openapi.status_code == 200
    paths = openapi.json()["paths"]
    for expected in (
        "/api/health",
        "/api/scans",
        "/api/scans/{scan_id}",
        "/api/scans/{scan_id}/cancel",
        "/api/scans/{scan_id}/findings",
        "/api/scans/{scan_id}/events",
        "/api/scans/{scan_id}/report",
    ):
        assert expected in paths


async def test_create_scan_ingests_and_never_fabricates_findings_or_scores(
    api_client_factory,
) -> None:
    cloner = FakeCloner(result=sample_ingestion_result("https://github.com/acme/demo-app"))
    app, client = await api_client_factory(cloner_override=cloner)

    create_resp = await client.post(
        "/api/scans",
        json={"repo_url": "https://github.com/acme/demo-app.git"},
    )
    assert create_resp.status_code == 202
    created = create_resp.json()
    scan_id = created["scan_id"]
    assert created["status"] == "queued"
    assert created["mode"] == "real"
    assert created["repo_url"] == "https://github.com/acme/demo-app"
    assert len(created["agents"]) == 4

    await app.state.orchestrator.wait_for_scan(scan_id)

    # Scan status & ingestion metadata
    scan_resp = await client.get(f"/api/scans/{scan_id}")
    assert scan_resp.status_code == 200
    scan = scan_resp.json()
    assert scan["status"] == "ingested"
    assert scan["commit_sha"] == "a" * 40
    assert scan["default_branch"] == "main"
    assert scan["file_count"] == 3
    assert scan["cleanup_succeeded"] is True
    assert scan["trust_score"]["status"] == "unavailable"
    assert scan["trust_score"]["score"] is None
    assert scan["report_status"] == "unavailable"
    assert all(a["state"] == "skipped" for a in scan["agents"])
    assert all(a["checks_executed"] == 0 and a["checks_passed"] == 0 for a in scan["agents"])
    sec_agent = next(a for a in scan["agents"] if a["agent"] == "security")
    other_agents = [a for a in scan["agents"] if a["agent"] != "security"]
    assert sec_agent["implemented"] is True
    assert all(a["implemented"] is False for a in other_agents)

    # Findings must be empty — zero mock findings on real scans
    findings_resp = await client.get(f"/api/scans/{scan_id}/findings")
    assert findings_resp.status_code == 200
    fdata = findings_resp.json()
    assert fdata["total"] == 0
    assert fdata["findings"] == []
    assert fdata["analysis_executed"] is False

    # Events ordered and increment-pollable via after_seq
    events_resp = await client.get(f"/api/scans/{scan_id}/events")
    assert events_resp.status_code == 200
    edata = events_resp.json()
    event_types = [e["event_type"] for e in edata["events"]]
    assert "scan.queued" in event_types
    assert "ingestion.started" in event_types
    assert "ingestion.completed" in event_types
    assert event_types.count("agent.skipped") == 4
    first_seq = edata["events"][0]["seq"]
    tail_resp = await client.get(f"/api/scans/{scan_id}/events?after_seq={first_seq}")
    assert tail_resp.json()["total"] == edata["total"] - 1

    # Report contract explicitly reports unavailable before M3 analysis
    report_resp = await client.get(f"/api/scans/{scan_id}/report")
    assert report_resp.status_code == 200
    rdata = report_resp.json()
    assert rdata["status"] == "unavailable"
    assert rdata["executive_layer"] is None
    assert rdata["developer_layer"] is None
    assert rdata["commit_sha"] == "a" * 40


async def test_failed_ingestion_transitions_to_failed_cleanly(api_client_factory) -> None:
    cloner = FakeCloner(
        error=IngestionError(
            IngestionErrorCode.REPO_NOT_FOUND,
            "The GitHub repository could not be found or is private.",
            http_status=404,
        )
    )
    app, client = await api_client_factory(cloner_override=cloner)

    resp = await client.post(
        "/api/scans",
        json={"repo_url": "https://github.com/acme/private-or-missing"},
    )
    assert resp.status_code == 202
    scan_id = resp.json()["scan_id"]

    await app.state.orchestrator.wait_for_scan(scan_id)

    scan = (await client.get(f"/api/scans/{scan_id}")).json()
    assert scan["status"] == "failed"
    assert scan["error_code"] == "REPO_NOT_FOUND"
    assert all(a["state"] == "skipped" for a in scan["agents"])

    events = (await client.get(f"/api/scans/{scan_id}/events")).json()["events"]
    assert any(e["event_type"] == "ingestion.failed" for e in events)


async def test_api_validation_rejects_invalid_urls_and_extra_fields(api_client_factory) -> None:
    _app, client = await api_client_factory()

    # Unsupported protocol
    r1 = await client.post("/api/scans", json={"repo_url": "file:///etc/passwd"})
    assert r1.status_code == 422
    assert r1.json()["error_code"] == "UNSUPPORTED_PROTOCOL"

    # Extra unsupported field (e.g. arbitrary deployed URL scanning not in M2)
    r2 = await client.post(
        "/api/scans",
        json={
            "repo_url": "https://github.com/acme/demo",
            "app_url": "https://example.com",
        },
    )
    assert r2.status_code == 422

    # Missing scan returns 404 across all sub-routes
    for suffix in ("", "/findings", "/events", "/report"):
        missing = await client.get(f"/api/scans/scan_missing{suffix}")
        assert missing.status_code == 404


async def test_findings_repository_roundtrip_and_filters(api_client_factory) -> None:
    cloner = FakeCloner(result=sample_ingestion_result())
    app, client = await api_client_factory(cloner_override=cloner)

    scan_id = (
        await client.post("/api/scans", json={"repo_url": "https://github.com/acme/demo-app"})
    ).json()["scan_id"]
    await app.state.orchestrator.wait_for_scan(scan_id)

    sample = Finding(
        finding_id="f_test_1",
        scan_id=scan_id,
        agent=AgentName.DEPENDENCY,
        title="Outdated package detected",
        description="Lockfile pins an older library version with a known advisory.",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        file_path="package.json",
        line_range=LineRange(start=12, end=12),
        evidence='"lodash": "4.17.15"',
        detection_tool="osv-scanner",
        rule_id="GHSA-p6mc-m468-83gw",
        owasp_category=None,
        mitre_attack=None,
        business_impact="Known library defects could affect reliability or security.",
        recommended_remediation=RecommendedRemediation(summary="Upgrade lodash to >=4.17.21."),
    )
    await app.state.findings.insert_many([sample])

    filtered = await client.get(f"/api/scans/{scan_id}/findings?severity=medium&agent=dependency")
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    assert filtered.json()["findings"][0]["finding_id"] == "f_test_1"

    empty_filter = await client.get(f"/api/scans/{scan_id}/findings?severity=critical")
    assert empty_filter.json()["total"] == 0
