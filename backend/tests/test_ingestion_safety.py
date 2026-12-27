"""Safety, limit, timeout, cleanup, and environment isolation tests for GitCloner."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from app.config import Settings
from app.ingestion.git_cloner import GitCloner, build_scrubbed_git_env
from app.ingestion.models import IngestionError, IngestionErrorCode, ValidatedRepoUrl
from app.ingestion.safety import validate_relative_repo_path
from app.workspace.manager import WorkspaceManager
from tests.conftest import create_fixture_repo, make_test_settings


def _file_validated(repo_path: Path) -> ValidatedRepoUrl:
    url = repo_path.resolve().as_uri()
    return ValidatedRepoUrl(
        original_url=url,
        normalized_url="https://github.com/test/fixture",
        clone_url=url,
        owner="test",
        repo="fixture",
    )


def _remaining_ws_dirs(settings: Settings) -> list[Path]:
    assert settings.temp_dir_base is not None
    return list(Path(settings.temp_dir_base).glob("aegis_ws_*"))


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_safe_shallow_clone_captures_sha_languages_and_cleans_up(
    tmp_path: Path,
    object_format: str,
) -> None:
    repo_path, expected_sha = create_fixture_repo(
        tmp_path / "src",
        {
            "app.py": b"print('hello')\n" * 10,
            "src/index.ts": b"export const x = 1;\n" * 5,
            "package.json": b'{"name": "fixture"}\n',
            "README.md": b"# Fixture\n",
            "Dockerfile": b"FROM python:3.13-slim\n",
        },
        object_format=object_format,
    )

    settings = make_test_settings(tmp_path)
    ws = WorkspaceManager(settings.temp_dir_base).create("scan_0001")
    cloner = GitCloner(settings)
    result = cloner._ingest_into_workspace_sync(
        _file_validated(repo_path),
        ws,
        allowed_protocol_flag="file",
        cleanup_on_success=True,
    )

    assert result.commit_sha == expected_sha.lower()
    assert len(result.commit_sha) == (64 if object_format == "sha256" else 40)
    assert result.default_branch == "main"
    assert result.file_count == 5
    assert result.total_bytes > 0
    assert result.cleanup_succeeded is True
    assert result.workspace_removed is True
    detected = {item.language for item in result.languages}
    assert {"Python", "TypeScript", "JSON", "Markdown", "Dockerfile"}.issubset(detected)
    assert _remaining_ws_dirs(settings) == []


async def test_public_ingest_rejects_file_protocol(tmp_path: Path) -> None:
    settings = make_test_settings(tmp_path)
    cloner = GitCloner(settings)
    with pytest.raises(IngestionError) as exc_info:
        await cloner.ingest_public_repo("file:///tmp/some-repo")
    assert exc_info.value.code == IngestionErrorCode.UNSUPPORTED_PROTOCOL


def test_unavailable_repo_returns_explicit_error_and_cleans_up(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist-repo"
    settings = make_test_settings(tmp_path)
    ws = WorkspaceManager(settings.temp_dir_base).create("scan_0002")
    cloner = GitCloner(settings)

    with pytest.raises(IngestionError) as exc_info:
        cloner._ingest_into_workspace_sync(
            _file_validated(missing),
            ws,
            allowed_protocol_flag="file",
            cleanup_on_success=True,
        )

    assert exc_info.value.code == IngestionErrorCode.REPO_NOT_FOUND
    assert _remaining_ws_dirs(settings) == []


def test_clone_timeout_raises_explicit_error_and_cleans_up(tmp_path: Path) -> None:
    repo_path, _ = create_fixture_repo(tmp_path / "src", {"a.py": b"x = 1\n"})
    settings = make_test_settings(tmp_path, clone_timeout_seconds=5)
    ws = WorkspaceManager(settings.temp_dir_base).create("scan_0003")
    cloner = GitCloner(settings)

    with patch(
        "app.ingestion.git_cloner.run_bounded_subprocess",
        side_effect=IngestionError(
            IngestionErrorCode.CLONE_TIMEOUT,
            "Git operation timed out after 5 seconds.",
            http_status=504,
        ),
    ):
        with pytest.raises(IngestionError) as exc_info:
            cloner._ingest_into_workspace_sync(
                _file_validated(repo_path),
                ws,
                allowed_protocol_flag="file",
                cleanup_on_success=True,
            )

    assert exc_info.value.code == IngestionErrorCode.CLONE_TIMEOUT
    assert _remaining_ws_dirs(settings) == []


def test_file_count_limit_enforced_and_cleans_up(tmp_path: Path) -> None:
    files = {f"f_{i}.py": b"x = 1\n" for i in range(15)}
    repo_path, _ = create_fixture_repo(tmp_path / "src", files)
    settings = make_test_settings(tmp_path, max_file_count=10)
    ws = WorkspaceManager(settings.temp_dir_base).create("scan_0004")
    cloner = GitCloner(settings)

    with pytest.raises(IngestionError) as exc_info:
        cloner._ingest_into_workspace_sync(
            _file_validated(repo_path),
            ws,
            allowed_protocol_flag="file",
            cleanup_on_success=True,
        )

    assert exc_info.value.code == IngestionErrorCode.TOO_MANY_FILES
    assert _remaining_ws_dirs(settings) == []


def test_single_file_size_limit_enforced_and_cleans_up(tmp_path: Path) -> None:
    repo_path, _ = create_fixture_repo(
        tmp_path / "src",
        {"huge.bin": b"A" * (1024 * 1024 + 50)},
    )
    settings = make_test_settings(tmp_path, max_single_file_mb=1)
    ws = WorkspaceManager(settings.temp_dir_base).create("scan_0005")
    cloner = GitCloner(settings)

    with pytest.raises(IngestionError) as exc_info:
        cloner._ingest_into_workspace_sync(
            _file_validated(repo_path),
            ws,
            allowed_protocol_flag="file",
            cleanup_on_success=True,
        )

    assert exc_info.value.code == IngestionErrorCode.FILE_TOO_LARGE
    assert _remaining_ws_dirs(settings) == []


def test_total_repo_size_limit_enforced_and_cleans_up(tmp_path: Path) -> None:
    files = {
        "part1.bin": b"A" * (600 * 1024),
        "part2.bin": b"B" * (600 * 1024),
    }
    repo_path, _ = create_fixture_repo(tmp_path / "src", files)
    settings = make_test_settings(tmp_path, max_repo_size_mb=1, max_single_file_mb=1)
    ws = WorkspaceManager(settings.temp_dir_base).create("scan_0006")
    cloner = GitCloner(settings)

    with pytest.raises(IngestionError) as exc_info:
        cloner._ingest_into_workspace_sync(
            _file_validated(repo_path),
            ws,
            allowed_protocol_flag="file",
            cleanup_on_success=True,
        )

    assert exc_info.value.code == IngestionErrorCode.REPO_TOO_LARGE
    assert _remaining_ws_dirs(settings) == []


def test_symlink_tree_entry_rejected_before_checkout(tmp_path: Path) -> None:
    repo_path, _ = create_fixture_repo(
        tmp_path / "src",
        {"README.md": b"safe\n"},
        add_symlink=("evil_link", "/etc/passwd"),
    )
    settings = make_test_settings(tmp_path, reject_symlinks=True)
    ws = WorkspaceManager(settings.temp_dir_base).create("scan_0007")
    cloner = GitCloner(settings)

    with pytest.raises(IngestionError) as exc_info:
        cloner._ingest_into_workspace_sync(
            _file_validated(repo_path),
            ws,
            allowed_protocol_flag="file",
            cleanup_on_success=True,
        )

    assert exc_info.value.code == IngestionErrorCode.UNSAFE_SYMLINK
    assert _remaining_ws_dirs(settings) == []


def test_case_collision_rejected_before_checkout(tmp_path: Path) -> None:
    repo_path, _ = create_fixture_repo(
        tmp_path / "src",
        {"src/Auth.py": b"safe = True\n"},
        add_raw_blobs=[("src/auth.py", b"safe = False\n")],
    )
    settings = make_test_settings(tmp_path, reject_case_collisions=True)
    ws = WorkspaceManager(settings.temp_dir_base).create("scan_0008")
    cloner = GitCloner(settings)

    with pytest.raises(IngestionError) as exc_info:
        cloner._ingest_into_workspace_sync(
            _file_validated(repo_path),
            ws,
            allowed_protocol_flag="file",
            cleanup_on_success=True,
        )

    assert exc_info.value.code == IngestionErrorCode.PATH_COLLISION
    assert _remaining_ws_dirs(settings) == []


def test_submodule_gitlink_is_recorded_and_never_fetched(tmp_path: Path) -> None:
    repo_path, _ = create_fixture_repo(
        tmp_path / "src",
        {"README.md": b"root\n"},
        add_gitlink=("vendor/sub", "b" * 40),
    )
    settings = make_test_settings(tmp_path)
    ws = WorkspaceManager(settings.temp_dir_base).create("scan_0009")
    cloner = GitCloner(settings)

    result = cloner._ingest_into_workspace_sync(
        _file_validated(repo_path),
        ws,
        allowed_protocol_flag="file",
        cleanup_on_success=True,
    )

    assert result.skipped_submodules == ["vendor/sub"]
    assert result.file_count == 1
    assert _remaining_ws_dirs(settings) == []


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "",
        "../outside.py",
        "src/../../escape.py",
        "/etc/passwd",
        "C:/Windows/System32/cmd.exe",
        "src\\windows.py",
        "foo/bar\x00.py",
        "./relative.py",
        "docs/CON.txt",
        "NUL",
        ".git/config",
        "nested/.GIT/hooks/post-checkout",
        "file.txt:hidden_stream",
        "trailing_dot.",
        "trailing_space ",
    ],
)
def test_unsafe_relative_paths_rejected(unsafe_path: str) -> None:
    with pytest.raises(IngestionError) as exc_info:
        validate_relative_repo_path(unsafe_path)
    assert exc_info.value.code == IngestionErrorCode.UNSAFE_PATH


def test_scrubbed_git_env_strips_host_credentials_and_proxies(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_supersecret1234567890123456")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-supersecret1234567890123456")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock")
    monkeypatch.setenv("HTTP_PROXY", "http://evil-proxy:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://evil-proxy:8080")
    monkeypatch.setenv("ALL_PROXY", "socks5://evil-proxy:1080")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_SSH", "/usr/bin/evil")

    env = build_scrubbed_git_env()

    for forbidden in (
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "SSH_AUTH_SOCK",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "GIT_CONFIG_COUNT",
        "GIT_SSH",
    ):
        assert forbidden not in env

    assert "GIT_HOOKS_PATH" not in env  # bogus env var removed in M2.1
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GCM_INTERACTIVE"] == "never"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["GIT_NO_REPLACE_OBJECTS"] == "1"
    assert env["GIT_SSH_COMMAND"] == "false"


def test_settings_reject_wildcard_cors_and_shell_chars_in_git_binary() -> None:
    with pytest.raises(ValueError):
        Settings(cors_origins=["*"])
    with pytest.raises(ValueError):
        Settings(git_binary="git; rm -rf /")
    with pytest.raises(ValueError):
        Settings(git_binary="git > out.txt")


def test_git_hooks_are_never_executed_during_ingestion(tmp_path: Path) -> None:
    repo_path, _ = create_fixture_repo(tmp_path / "src", {"main.py": b"print(1)\n"})
    marker = tmp_path / "hook_ran.marker"
    hook = repo_path / ".git" / "hooks" / "post-checkout"
    hook.write_text(f"#!/bin/sh\necho pwned > '{marker.as_posix()}'\n", encoding="utf-8")

    settings = make_test_settings(tmp_path)
    ws = WorkspaceManager(settings.temp_dir_base).create("scan_0010")
    cloner = GitCloner(settings)
    cloner._ingest_into_workspace_sync(
        _file_validated(repo_path),
        ws,
        allowed_protocol_flag="file",
        cleanup_on_success=True,
    )

    assert not marker.exists()
    assert _remaining_ws_dirs(settings) == []
