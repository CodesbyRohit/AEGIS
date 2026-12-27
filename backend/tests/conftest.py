"""Shared pytest fixtures for AEGIS backend M2.1 tests."""

from __future__ import annotations

import asyncio
import os
import subprocess
import threading
from pathlib import Path

import httpx
import pytest

from app.config import Settings
from app.ingestion.models import IngestionError, IngestionErrorCode, IngestionResult, LanguageStat
from app.main import create_app
from app.workspace.manager import ScanWorkspace


def make_test_settings(tmp_path: Path, **overrides) -> Settings:
    defaults = dict(
        env="test",
        log_level="WARNING",
        log_json=True,
        database_path=str(tmp_path / "test_aegis.db"),
        temp_dir_base=str(tmp_path / "workspaces"),
        clone_timeout_seconds=10,
        command_timeout_seconds=10,
        clone_poll_interval_seconds=0.05,
        max_repo_size_mb=5,
        max_single_file_mb=1,
        max_file_count=50,
        max_concurrent_scans=2,
        max_pending_scans=10,
        rate_limit_requests=50,
        rate_limit_window_seconds=60,
        reject_symlinks=True,
        reject_case_collisions=True,
    )
    defaults.update(overrides)
    Path(defaults["temp_dir_base"]).mkdir(parents=True, exist_ok=True)
    return Settings(**defaults)


def run_git_fixture(args: list[str], cwd: Path) -> subprocess.CompletedProcess[bytes]:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "AEGIS Test",
        "GIT_AUTHOR_EMAIL": "test@aegis.local",
        "GIT_COMMITTER_NAME": "AEGIS Test",
        "GIT_COMMITTER_EMAIL": "test@aegis.local",
    }
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )


def create_fixture_repo(
    base_dir: Path,
    files: dict[str, bytes],
    *,
    object_format: str = "sha1",
    add_symlink: tuple[str, str] | None = None,
    add_gitlink: tuple[str, str] | None = None,
    add_raw_blobs: list[tuple[str, bytes]] | None = None,
) -> tuple[Path, str]:
    """Create a local git repository with deterministic contents."""
    repo = base_dir / f"fixture_{object_format}"
    repo.mkdir(parents=True, exist_ok=True)

    run_git_fixture(["init", f"--object-format={object_format}", "-b", "main"], cwd=repo)

    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    run_git_fixture(["add", "-A"], cwd=repo)

    # Inject raw blobs directly into the git index (e.g. case-colliding entries on Windows)
    for rel_path, blob_content in add_raw_blobs or []:
        blob_proc = subprocess.run(
            ["git", "hash-object", "-w", "--stdin"],
            cwd=str(repo),
            input=blob_content,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        blob_sha = blob_proc.stdout.decode("ascii").strip()
        run_git_fixture(
            ["update-index", "--add", "--cacheinfo", f"100644,{blob_sha},{rel_path}"],
            cwd=repo,
        )

    if add_symlink is not None:
        link_path, link_target = add_symlink
        blob_proc = subprocess.run(
            ["git", "hash-object", "-w", "--stdin"],
            cwd=str(repo),
            input=link_target.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        blob_sha = blob_proc.stdout.decode("ascii").strip()
        run_git_fixture(
            ["update-index", "--add", "--cacheinfo", f"120000,{blob_sha},{link_path}"],
            cwd=repo,
        )

    if add_gitlink is not None:
        sub_path, sub_sha = add_gitlink
        run_git_fixture(
            ["update-index", "--add", "--cacheinfo", f"160000,{sub_sha},{sub_path}"],
            cwd=repo,
        )

    run_git_fixture(["commit", "-m", "fixture commit"], cwd=repo)
    sha = run_git_fixture(["rev-parse", "HEAD"], cwd=repo).stdout.decode("ascii").strip()
    return repo, sha


class FakeCloner:
    """Deterministic stub cloner matching GitCloner.ingest_into_workspace."""

    def __init__(
        self,
        *,
        result: IngestionResult | None = None,
        error: IngestionError | None = None,
        delay_seconds: float = 0.0,
        write_marker_file: bool = False,
    ) -> None:
        self._result = result
        self._error = error
        self._delay_seconds = delay_seconds
        self._write_marker_file = write_marker_file
        self.called_urls: list[str] = []
        self.seen_workspaces: list[Path] = []
        self.started_event = asyncio.Event()

    async def ingest_into_workspace(
        self,
        raw_repo_url: str,
        workspace: ScanWorkspace,
        *,
        cancel_event: threading.Event | None = None,
    ) -> IngestionResult:
        self.called_urls.append(raw_repo_url)
        self.seen_workspaces.append(workspace.root)
        self.started_event.set()

        if self._write_marker_file:
            workspace.repo_dir.mkdir(parents=True, exist_ok=True)
            (workspace.repo_dir / "scan.txt").write_text(workspace.scan_id, encoding="utf-8")

        if self._delay_seconds > 0:
            elapsed = 0.0
            while elapsed < self._delay_seconds:
                if cancel_event is not None and cancel_event.is_set():
                    raise IngestionError(
                        IngestionErrorCode.SCAN_CANCELLED,
                        "Repository ingestion was cancelled.",
                        http_status=499,
                    )
                await asyncio.sleep(0.02)
                elapsed += 0.02

        if self._error is not None:
            raise self._error
        assert self._result is not None
        return self._result


def sample_ingestion_result(repo_url: str = "https://github.com/acme/demo-app") -> IngestionResult:
    return IngestionResult(
        repo_url=repo_url,
        owner="acme",
        repo="demo-app",
        commit_sha="a" * 40,
        default_branch="main",
        file_count=3,
        total_bytes=420,
        git_dir_bytes=12_000,
        languages=[
            LanguageStat(language="Python", file_count=2, byte_size=320, percentage=76.19),
            LanguageStat(language="JSON", file_count=1, byte_size=100, percentage=23.81),
        ],
        skipped_submodules=[],
        duration_ms=85,
        cleanup_succeeded=True,
        workspace_removed=False,
    )


@pytest.fixture
async def api_client_factory(tmp_path: Path):
    """Yield a helper to spin up an isolated FastAPI app + httpx.AsyncClient."""
    created_apps = []

    async def _create(
        cloner_override=None,
        security_agent_override=None,
        **settings_overrides,
    ) -> tuple[object, httpx.AsyncClient]:
        settings = make_test_settings(tmp_path, **settings_overrides)
        app = create_app(
            settings_override=settings,
            cloner_override=cloner_override,
            security_agent_override=security_agent_override,
        )
        ctx = app.router.lifespan_context(app)
        await ctx.__aenter__()
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        client = httpx.AsyncClient(transport=transport, base_url="http://testserver")
        created_apps.append((ctx, client))
        return app, client

    yield _create

    for ctx, client in reversed(created_apps):
        await client.aclose()
        await ctx.__aexit__(None, None, None)
