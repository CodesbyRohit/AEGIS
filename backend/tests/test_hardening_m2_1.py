"""Adversarial M2.1 tests: workspace lifecycle, subprocess limits, rate limits, recovery, concurrency."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import time
from pathlib import Path

import pytest

from app.agents.models import AgentExecutionState, AgentRunRecord
from app.findings.models import AgentName
from app.ingestion.git_cloner import build_hardened_git_config_args
from app.ingestion.models import IngestionError, IngestionErrorCode
from app.ingestion.process_runner import run_bounded_subprocess
from app.ingestion.safety import detect_case_collisions
from app.ingestion.url_validator import validate_github_repo_url
from app.logging_config import redact_secrets, sanitize_external_message
from app.orchestration.models import ScanStatus
from app.workspace.manager import WorkspaceManager
from tests.conftest import FakeCloner, sample_ingestion_result


@pytest.mark.parametrize(
    ("raw_url", "expected_code"),
    [
        ("https://github.com.//owner/repo", IngestionErrorCode.UNSUPPORTED_HOST),
        ("https://github.com/owner/repo.git.git", IngestionErrorCode.INVALID_URL),
        ("https://github.com//owner/repo", IngestionErrorCode.INVALID_URL),
        ("https://github.com/owner//repo", IngestionErrorCode.INVALID_URL),
    ],
)
def test_additional_malformed_urls_rejected(raw_url: str, expected_code: IngestionErrorCode) -> None:
    with pytest.raises(IngestionError) as exc_info:
        validate_github_repo_url(raw_url)
    assert exc_info.value.code == expected_code


def test_hardened_git_config_args_disable_redirects_proxies_and_filters(tmp_path: Path) -> None:
    args = build_hardened_git_config_args(tmp_path / "empty_hooks", allowed_protocol_flag="https")
    joined = " ".join(args)
    assert "http.followRedirects=false" in joined
    assert "http.sslVerify=true" in joined
    assert "http.proxy=" in joined
    assert "https.proxy=" in joined
    assert "filter.lfs.required=false" in joined
    assert "filter.lfs.smudge=" in joined
    assert "filter.lfs.clean=" in joined
    assert "filter.lfs.process=" in joined
    assert "diff.external=" in joined
    assert "core.protectNTFS=true" in joined
    assert "core.protectHFS=true" in joined
    assert "core.symlinks=false" in joined
    assert "core.fsmonitor=false" in joined
    assert "submodule.recurse=false" in joined
    assert "protocol.allow=never" in joined
    assert "protocol.https.allow=always" in joined


def test_case_and_unicode_nfc_collisions_detected() -> None:
    assert detect_case_collisions(["README.md", "readme.md"]) == [("README.md", "readme.md")]
    assert detect_case_collisions(["caf\u00e9.py", "cafe\u0301.py"]) == [("caf\u00e9.py", "cafe\u0301.py")]
    assert detect_case_collisions(["src/a.py", "src/b.py"]) == []


def test_subprocess_timeout_terminates_process_tree(tmp_path: Path) -> None:
    started = time.monotonic()
    with pytest.raises(IngestionError) as exc_info:
        run_bounded_subprocess(
            [sys.executable, "-c", "import time; time.sleep(15)"],
            cwd=tmp_path,
            env={},
            timeout_seconds=1,
            timeout_code=IngestionErrorCode.CLONE_TIMEOUT,
            max_output_bytes=65_536,
            poll_interval_seconds=0.05,
        )
    elapsed = time.monotonic() - started
    assert exc_info.value.code == IngestionErrorCode.CLONE_TIMEOUT
    assert elapsed < 6.0


def test_subprocess_output_memory_cap_kills_process(tmp_path: Path) -> None:
    with pytest.raises(IngestionError) as exc_info:
        run_bounded_subprocess(
            [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'A' * 500_000)"],
            cwd=tmp_path,
            env={},
            timeout_seconds=10,
            timeout_code=IngestionErrorCode.COMMAND_TIMEOUT,
            max_output_bytes=16_384,
            poll_interval_seconds=0.02,
        )
    assert exc_info.value.code == IngestionErrorCode.OUTPUT_TOO_LARGE


def test_subprocess_disk_watchdog_aborts_during_growth(tmp_path: Path) -> None:
    watch_dir = tmp_path / "growing"
    watch_dir.mkdir()
    script = (
        "import pathlib, time; "
        f"p = pathlib.Path(r'{watch_dir}') / 'blob.bin'; "
        "p.write_bytes(b'X' * 200_000); "
        "time.sleep(10)"
    )
    with pytest.raises(IngestionError) as exc_info:
        run_bounded_subprocess(
            [sys.executable, "-c", script],
            cwd=tmp_path,
            env={},
            timeout_seconds=10,
            timeout_code=IngestionErrorCode.CLONE_TIMEOUT,
            max_output_bytes=65_536,
            monitor_dir=watch_dir,
            max_dir_bytes=50_000,
            poll_interval_seconds=0.05,
        )
    assert exc_info.value.code == IngestionErrorCode.REPO_TOO_LARGE


def test_subprocess_cancel_event_aborts_promptly(tmp_path: Path) -> None:
    cancel = threading.Event()
    timer = threading.Timer(0.15, cancel.set)
    timer.start()
    try:
        with pytest.raises(IngestionError) as exc_info:
            run_bounded_subprocess(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                cwd=tmp_path,
                env={},
                timeout_seconds=10,
                timeout_code=IngestionErrorCode.CLONE_TIMEOUT,
                max_output_bytes=65_536,
                cancel_event=cancel,
                poll_interval_seconds=0.03,
            )
    finally:
        timer.cancel()
    assert exc_info.value.code == IngestionErrorCode.SCAN_CANCELLED


async def test_workspace_manager_isolation_leases_and_orphan_sweep(tmp_path: Path) -> None:
    mgr = WorkspaceManager(str(tmp_path / "ws"))

    with pytest.raises(ValueError):
        mgr.create("../escape")

    ws1 = mgr.create("scan_aaaa1111")
    ws2 = mgr.create("scan_bbbb2222")
    assert ws1.root != ws2.root
    assert ws1.root.parent == ws2.root.parent

    ws1.repo_dir.mkdir()
    sample_file = ws1.repo_dir / "app.py"
    sample_file.write_text("print('hi')\n", encoding="utf-8")

    # Concurrent read-only leases work and prevent premature cleanup
    async with ws1.read_only_lease() as p1:
        async with ws1.read_only_lease() as p2:
            assert p1 == p2 == ws1.repo_dir
            assert ws1.is_frozen is True
            assert ws1.active_leases == 2
            with pytest.raises(RuntimeError):
                await ws1.cleanup()

    assert ws1.active_leases == 0
    assert await ws1.cleanup() is True
    assert not ws1.root.exists()

    # Orphan sweep deletes stale marked workspace but leaves unrelated directory untouched
    unrelated = mgr.base_dir / "keep_me"
    unrelated.mkdir()
    stale = mgr.base_dir / "aegis_ws_scan_deadbeef_12345678"
    stale.mkdir()
    (stale / ".aegis_workspace.json").write_text(
        json.dumps({"scan_id": "scan_deadbeef", "pid": 999999}),
        encoding="utf-8",
    )

    removed = mgr.sweep_orphaned_workspaces()
    assert removed == 1
    assert not stale.exists()
    assert unrelated.exists()
    assert await ws2.cleanup() is True


async def test_scan_cancellation_endpoint_and_cleanup(api_client_factory) -> None:
    cloner = FakeCloner(
        result=sample_ingestion_result(),
        delay_seconds=3.0,
        write_marker_file=True,
    )
    app, client = await api_client_factory(cloner_override=cloner)

    resp = await client.post("/api/scans", json={"repo_url": "https://github.com/acme/slow-repo"})
    assert resp.status_code == 202
    scan_id = resp.json()["scan_id"]

    await asyncio.wait_for(cloner.started_event.wait(), timeout=2.0)

    cancel_resp = await client.post(f"/api/scans/{scan_id}/cancel")
    assert cancel_resp.status_code == 200
    cdata = cancel_resp.json()
    assert cdata["cancelled"] is True
    assert cdata["status"] == "cancelled"

    scan = (await client.get(f"/api/scans/{scan_id}")).json()
    assert scan["status"] == "cancelled"
    assert scan["cleanup_succeeded"] is True
    assert all(a["state"] == "skipped" for a in scan["agents"])
    # Workspace deleted after cancellation
    assert cloner.seen_workspaces
    assert not cloner.seen_workspaces[0].exists()


async def test_orphaned_scan_recovery_on_startup(tmp_path: Path, api_client_factory) -> None:
    app1, client1 = await api_client_factory()
    # Seed a scan stuck in 'ingesting' + a stale workspace on disk
    stuck_id = "scan_1111222233334444"
    await app1.state.scans.create(
        scan_id=stuck_id,
        repo_url="https://github.com/acme/crashed",
        owner="acme",
        repo="crashed",
        status=ScanStatus.INGESTING,
    )
    await app1.state.agent_runs.upsert(
        AgentRunRecord(
            scan_id=stuck_id,
            agent=AgentName.SECURITY,
            display_name="Security Agent",
            implemented=False,
            state=AgentExecutionState.PENDING,
            summary="Awaiting ingestion.",
        )
    )
    stale_ws = app1.state.workspace_manager.base_dir / f"aegis_ws_{stuck_id}_abcd1234"
    stale_ws.mkdir(parents=True, exist_ok=True)
    (stale_ws / ".aegis_workspace.json").write_text(
        json.dumps({"scan_id": stuck_id, "pid": 1234}),
        encoding="utf-8",
    )

    recovered, removed_ws = await app1.state.orchestrator.recover_orphaned_scans()
    assert recovered == 1
    assert removed_ws == 1
    assert not stale_ws.exists()

    scan = (await client1.get(f"/api/scans/{stuck_id}")).json()
    assert scan["status"] == "failed"
    assert scan["error_code"] == "ORPHANED_ON_RESTART"
    assert scan["agents"][0]["state"] == "skipped"


async def test_queue_capacity_saturation_returns_429(api_client_factory) -> None:
    cloner = FakeCloner(result=sample_ingestion_result(), delay_seconds=1.5)
    app, client = await api_client_factory(
        cloner_override=cloner,
        max_concurrent_scans=1,
        max_pending_scans=1,
        rate_limit_requests=20,
    )

    r1 = await client.post("/api/scans", json={"repo_url": "https://github.com/acme/repo1"})
    r2 = await client.post("/api/scans", json={"repo_url": "https://github.com/acme/repo2"})
    r3 = await client.post("/api/scans", json={"repo_url": "https://github.com/acme/repo3"})

    assert r1.status_code == 202
    assert r2.status_code == 202
    assert r3.status_code == 429
    assert r3.json()["error_code"] == "QUEUE_CAPACITY_EXCEEDED"
    assert "retry-after" in {k.lower() for k in r3.headers}

    # Clean up in-flight tasks cleanly
    await client.post(f"/api/scans/{r1.json()['scan_id']}/cancel")
    await client.post(f"/api/scans/{r2.json()['scan_id']}/cancel")


async def test_rate_limiter_enforces_limit_and_ignores_spoofed_xff(api_client_factory) -> None:
    cloner = FakeCloner(result=sample_ingestion_result())
    app, client = await api_client_factory(
        cloner_override=cloner,
        rate_limit_requests=2,
        rate_limit_window_seconds=60,
        trust_proxy_headers=False,
    )

    r1 = await client.post(
        "/api/scans",
        json={"repo_url": "https://github.com/acme/r1"},
        headers={"X-Forwarded-For": "1.1.1.1"},
    )
    r2 = await client.post(
        "/api/scans",
        json={"repo_url": "https://github.com/acme/r2"},
        headers={"X-Forwarded-For": "2.2.2.2"},
    )
    r3 = await client.post(
        "/api/scans",
        json={"repo_url": "https://github.com/acme/r3"},
        headers={"X-Forwarded-For": "3.3.3.3"},
    )

    assert r1.status_code == 202
    assert r2.status_code == 202
    assert r3.status_code == 429
    assert r3.json()["error_code"] == "RATE_LIMIT_EXCEEDED"
    assert "retry-after" in {k.lower() for k in r3.headers}

    await app.state.orchestrator.wait_for_scan(r1.json()["scan_id"])
    await app.state.orchestrator.wait_for_scan(r2.json()["scan_id"])


async def test_concurrent_scans_isolated_workspaces_and_sqlite_writes(api_client_factory) -> None:
    cloner = FakeCloner(
        result=sample_ingestion_result(),
        delay_seconds=0.1,
        write_marker_file=True,
    )
    app, client = await api_client_factory(
        cloner_override=cloner,
        max_concurrent_scans=4,
        max_pending_scans=4,
        rate_limit_requests=20,
    )

    resps = await asyncio.gather(
        *[
            client.post("/api/scans", json={"repo_url": f"https://github.com/acme/repo-{i}"})
            for i in range(4)
        ]
    )
    assert all(r.status_code == 202 for r in resps)
    scan_ids = [r.json()["scan_id"] for r in resps]
    await asyncio.gather(*[app.state.orchestrator.wait_for_scan(sid) for sid in scan_ids])

    # Every scan got a unique isolated workspace and all were cleaned up
    assert len(set(cloner.seen_workspaces)) == 4
    assert all(not p.exists() for p in cloner.seen_workspaces)

    for sid in scan_ids:
        scan = (await client.get(f"/api/scans/{sid}")).json()
        assert scan["status"] == "ingested"
        assert scan["cleanup_succeeded"] is True
        assert scan["trust_score"]["score"] is None
        assert scan["report_status"] == "unavailable"


async def test_consistent_error_envelope_and_no_internal_leakage(api_client_factory) -> None:
    app, client = await api_client_factory()

    # Invalid scan_id pattern returns structured VALIDATION_ERROR
    bad_id = await client.get("/api/scans/bad$id;drop")
    assert bad_id.status_code == 422
    assert bad_id.json()["error_code"] == "VALIDATION_ERROR"

    # Unhandled internal error returns generic 500 without stack trace or host paths
    async def boom():
        raise RuntimeError(r"Secret crash at C:\Users\victim\secret.env token=ghp_12345678901234567890")

    app.add_api_route("/api/_test_boom", boom, methods=["GET"])
    crash = await client.get("/api/_test_boom")
    assert crash.status_code == 500
    body = crash.json()
    assert body["error_code"] == "INTERNAL_ERROR"
    assert "victim" not in body["message"]
    assert "ghp_" not in body["message"]
    assert "Traceback" not in crash.text


def test_expanded_secret_and_path_redaction() -> None:
    raw = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig "
        "password=myStrongPassword123 "
        "api_key=AIzaSyA123456789012345678901234567890 "
        "slack=xoxb-12345-67890-abcdef "
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"
    )
    redacted = redact_secrets(raw)
    assert "myStrongPassword123" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "AIzaSyA1234567890" not in redacted
    assert "xoxb-12345-67890-abcdef" not in redacted
    assert "MIIE..." not in redacted

    msg = sanitize_external_message(r"Failed reading C:\Users\alice\repo\key.pem and /home/alice/secret")
    assert "alice" not in msg
    assert "[REDACTED_PATH]" in msg
