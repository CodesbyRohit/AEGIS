"""Hardened subprocess-based shallow GitHub cloner supporting managed workspaces."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING

from ..workspace.manager import ScanWorkspace, WorkspaceManager, remove_directory_safely
from .language_detector import detect_languages
from .models import IngestionError, IngestionErrorCode, IngestionResult, ValidatedRepoUrl
from .process_runner import run_bounded_subprocess
from .safety import (
    detect_case_collisions,
    directory_size_bytes,
    validate_relative_repo_path,
    verify_checked_out_workspace,
)
from .url_validator import validate_github_repo_url

if TYPE_CHECKING:
    from ..config import Settings

logger = logging.getLogger("aegis.ingestion.git_cloner")

_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")


def build_scrubbed_git_env() -> dict[str, str]:
    """Construct a minimal env stripping host credentials, proxies, SSH, and Git config."""
    env: dict[str, str] = {
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "",
        "GCM_INTERACTIVE": "never",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_SSH_COMMAND": "false",
    }

    # Strict OS runtime allowlist — excludes HTTP(S)_PROXY, ALL_PROXY, SSH_AUTH_SOCK,
    # GITHUB_TOKEN, OPENAI_API_KEY, AWS_*, GIT_CONFIG_COUNT/KEY/VALUE, etc.
    allowlist = (
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LANG",
        "LC_ALL",
    )
    for key in allowlist:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    return env


def build_hardened_git_config_args(
    empty_hooks_dir: Path,
    *,
    allowed_protocol_flag: str = "https",
) -> list[str]:
    """Return `-c` flags disabling hooks, symlinks, proxies, redirects, filters, and LFS."""
    return [
        "-c", f"core.hooksPath={empty_hooks_dir}",
        "-c", "core.symlinks=false",
        "-c", "core.fsmonitor=false",
        "-c", f"core.attributesFile={os.devnull}",
        "-c", "core.autocrlf=false",
        "-c", "core.protectNTFS=true",
        "-c", "core.protectHFS=true",
        "-c", "core.pager=cat",
        "-c", "core.editor=true",
        "-c", "core.sshCommand=false",
        "-c", "credential.helper=",
        "-c", "submodule.recurse=false",
        "-c", "diff.external=",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.clean=",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
        "-c", "http.followRedirects=false",
        "-c", "http.sslVerify=true",
        "-c", "http.proxy=",
        "-c", "https.proxy=",
        "-c", "protocol.allow=never",
        "-c", f"protocol.{allowed_protocol_flag}.allow=always",
    ]


def _classify_git_clone_error(stderr: str) -> tuple[IngestionErrorCode, str, int]:
    """Translate raw Git stderr into explicit, safe error messages without leaking paths."""
    lower = stderr.lower()
    if "redirect" in lower or "301" in lower or "302" in lower or "307" in lower or "308" in lower:
        return (
            IngestionErrorCode.REDIRECT_REJECTED,
            "Repository URL triggered an HTTP redirect, which is rejected for security.",
            400,
        )
    if (
        "repository not found" in lower
        or "does not appear to be a git repository" in lower
        or "not found" in lower
        or "404" in lower
    ):
        return (
            IngestionErrorCode.REPO_NOT_FOUND,
            "The GitHub repository could not be found or is private.",
            404,
        )
    if (
        "authentication failed" in lower
        or "could not read username" in lower
        or "permission denied" in lower
        or "403" in lower
        or "terminal prompts disabled" in lower
    ):
        return (
            IngestionErrorCode.REPO_INACCESSIBLE,
            "Repository is not publicly accessible without authentication.",
            403,
        )
    if (
        "remote end hung up" in lower
        or "could not resolve host" in lower
        or "failed to connect" in lower
    ):
        return (
            IngestionErrorCode.REPO_INACCESSIBLE,
            "Could not reach github.com to clone the repository.",
            502,
        )
    return (
        IngestionErrorCode.GIT_ERROR,
        "Failed to clone the repository safely.",
        502,
    )


class GitCloner:
    """Safely clones a public GitHub repository into an isolated ScanWorkspace."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def _run_git(
        self,
        args: list[str],
        *,
        cwd: Path | None,
        env: dict[str, str],
        empty_hooks_dir: Path,
        allowed_protocol_flag: str,
        timeout_seconds: int,
        timeout_code: IngestionErrorCode,
        cancel_event: threading.Event | None = None,
        monitor_dir: Path | None = None,
        max_dir_bytes: int | None = None,
    ):
        cfg = build_hardened_git_config_args(
            empty_hooks_dir,
            allowed_protocol_flag=allowed_protocol_flag,
        )
        cmd = [self._settings.git_binary, *cfg, *args]
        return run_bounded_subprocess(
            cmd,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
            timeout_code=timeout_code,
            max_output_bytes=self._settings.max_git_output_bytes,
            cancel_event=cancel_event,
            monitor_dir=monitor_dir,
            max_dir_bytes=max_dir_bytes,
            poll_interval_seconds=self._settings.clone_poll_interval_seconds,
        )

    def _inspect_tree_before_checkout(
        self,
        repo_dir: Path,
        env: dict[str, str],
        empty_hooks_dir: Path,
        *,
        allowed_protocol_flag: str,
        cancel_event: threading.Event | None = None,
    ) -> tuple[int, int, list[str]]:
        """Inspect `git ls-tree -r -l -z HEAD` prior to checking out any files to disk."""
        proc = self._run_git(
            ["ls-tree", "-r", "-l", "-z", "HEAD"],
            cwd=repo_dir,
            env=env,
            empty_hooks_dir=empty_hooks_dir,
            allowed_protocol_flag=allowed_protocol_flag,
            timeout_seconds=self._settings.command_timeout_seconds,
            timeout_code=IngestionErrorCode.COMMAND_TIMEOUT,
            cancel_event=cancel_event,
        )
        if proc.returncode != 0:
            raise IngestionError(
                IngestionErrorCode.GIT_ERROR,
                "Could not inspect repository file tree prior to checkout.",
                http_status=502,
            )

        raw = proc.stdout
        if not raw:
            return 0, 0, []

        file_count = 0
        declared_bytes = 0
        skipped_submodules: list[str] = []
        seen_paths: list[str] = []

        for entry in raw.split(b"\x00"):
            if not entry:
                continue
            try:
                meta_bytes, path_bytes = entry.split(b"\t", 1)
                meta_parts = meta_bytes.decode("ascii").split()
                mode, obj_type, _obj_hash, size_str = meta_parts[:4]
                rel_path = path_bytes.decode("utf-8")
            except (ValueError, UnicodeDecodeError) as exc:
                raise IngestionError(
                    IngestionErrorCode.UNSAFE_PATH,
                    "Repository contains malformed or non-UTF-8 tree metadata.",
                    http_status=422,
                ) from exc

            safe_path = validate_relative_repo_path(rel_path)

            if mode == "120000":
                if self._settings.reject_symlinks:
                    raise IngestionError(
                        IngestionErrorCode.UNSAFE_SYMLINK,
                        f"Repository contains a symlink entry: '{safe_path}'.",
                        http_status=422,
                    )
                continue

            if mode == "160000" or obj_type == "commit":
                skipped_submodules.append(safe_path)
                continue

            size = 0 if size_str == "-" else int(size_str)
            if size > self._settings.max_single_file_bytes:
                raise IngestionError(
                    IngestionErrorCode.FILE_TOO_LARGE,
                    f"File '{safe_path}' exceeds single-file limit ({self._settings.max_single_file_bytes} bytes).",
                    http_status=413,
                    details={"file": safe_path, "size_bytes": size},
                )

            file_count += 1
            declared_bytes += size
            seen_paths.append(safe_path)

            if file_count > self._settings.max_file_count:
                raise IngestionError(
                    IngestionErrorCode.TOO_MANY_FILES,
                    f"Repository exceeds maximum file count limit ({self._settings.max_file_count}).",
                    http_status=413,
                    details={"limit": self._settings.max_file_count},
                )

            if declared_bytes > self._settings.max_repo_size_bytes:
                raise IngestionError(
                    IngestionErrorCode.REPO_TOO_LARGE,
                    f"Repository exceeds maximum size limit ({self._settings.max_repo_size_bytes} bytes).",
                    http_status=413,
                    details={"limit_bytes": self._settings.max_repo_size_bytes},
                )

        if self._settings.reject_case_collisions:
            collisions = detect_case_collisions(seen_paths)
            if collisions:
                first, second = collisions[0]
                raise IngestionError(
                    IngestionErrorCode.PATH_COLLISION,
                    f"Repository contains case-insensitive path collision: '{first}' vs '{second}'.",
                    http_status=422,
                )

        return file_count, declared_bytes, skipped_submodules

    def _ingest_into_workspace_sync(
        self,
        validated: ValidatedRepoUrl,
        workspace: ScanWorkspace,
        *,
        allowed_protocol_flag: str = "https",
        cancel_event: threading.Event | None = None,
        cleanup_on_success: bool = False,
    ) -> IngestionResult:
        started = time.monotonic()
        repo_dir = workspace.repo_dir
        empty_hooks_dir = workspace.empty_hooks_dir
        env = build_scrubbed_git_env()

        try:
            clone_proc = self._run_git(
                [
                    "clone",
                    "--depth", "1",
                    "--single-branch",
                    "--no-tags",
                    "--no-recurse-submodules",
                    "--no-checkout",
                    "--",
                    validated.clone_url,
                    str(repo_dir),
                ],
                cwd=workspace.root,
                env=env,
                empty_hooks_dir=empty_hooks_dir,
                allowed_protocol_flag=allowed_protocol_flag,
                timeout_seconds=self._settings.clone_timeout_seconds,
                timeout_code=IngestionErrorCode.CLONE_TIMEOUT,
                cancel_event=cancel_event,
                monitor_dir=repo_dir,
                max_dir_bytes=self._settings.max_git_dir_bytes,
            )
            if clone_proc.returncode != 0:
                stderr_text = clone_proc.stderr.decode("utf-8", errors="replace")
                code, msg, status = _classify_git_clone_error(stderr_text)
                raise IngestionError(code, msg, http_status=status)

            git_dir_bytes = directory_size_bytes(repo_dir / ".git")
            if git_dir_bytes > self._settings.max_git_dir_bytes:
                raise IngestionError(
                    IngestionErrorCode.REPO_TOO_LARGE,
                    f"Repository git object database exceeds allowed limit ({self._settings.max_git_dir_bytes} bytes).",
                    http_status=413,
                    details={
                        "git_dir_bytes": git_dir_bytes,
                        "limit_bytes": self._settings.max_git_dir_bytes,
                    },
                )

            sha_proc = self._run_git(
                ["rev-parse", "--verify", "HEAD"],
                cwd=repo_dir,
                env=env,
                empty_hooks_dir=empty_hooks_dir,
                allowed_protocol_flag=allowed_protocol_flag,
                timeout_seconds=self._settings.command_timeout_seconds,
                timeout_code=IngestionErrorCode.COMMAND_TIMEOUT,
                cancel_event=cancel_event,
            )
            if sha_proc.returncode != 0:
                raise IngestionError(
                    IngestionErrorCode.EMPTY_REPOSITORY,
                    "Repository appears empty or has no default branch commit.",
                    http_status=422,
                )

            commit_sha = sha_proc.stdout.decode("ascii", errors="ignore").strip().lower()
            if not _COMMIT_SHA_RE.match(commit_sha):
                raise IngestionError(
                    IngestionErrorCode.INVALID_COMMIT_SHA,
                    "Repository returned an unexpected commit hash format.",
                    http_status=502,
                )

            branch_proc = self._run_git(
                ["symbolic-ref", "--short", "HEAD"],
                cwd=repo_dir,
                env=env,
                empty_hooks_dir=empty_hooks_dir,
                allowed_protocol_flag=allowed_protocol_flag,
                timeout_seconds=self._settings.command_timeout_seconds,
                timeout_code=IngestionErrorCode.COMMAND_TIMEOUT,
                cancel_event=cancel_event,
            )
            default_branch = (
                branch_proc.stdout.decode("utf-8", errors="replace").strip()
                if branch_proc.returncode == 0
                else "HEAD"
            ) or "HEAD"

            _count, _declared_bytes, skipped_submodules = self._inspect_tree_before_checkout(
                repo_dir,
                env,
                empty_hooks_dir,
                allowed_protocol_flag=allowed_protocol_flag,
                cancel_event=cancel_event,
            )

            checkout_proc = self._run_git(
                ["checkout", "--force", "HEAD"],
                cwd=repo_dir,
                env=env,
                empty_hooks_dir=empty_hooks_dir,
                allowed_protocol_flag=allowed_protocol_flag,
                timeout_seconds=self._settings.command_timeout_seconds,
                timeout_code=IngestionErrorCode.COMMAND_TIMEOUT,
                cancel_event=cancel_event,
            )
            if checkout_proc.returncode != 0:
                raise IngestionError(
                    IngestionErrorCode.GIT_ERROR,
                    "Failed to check out validated repository tree.",
                    http_status=502,
                )

            checked_files, total_bytes = verify_checked_out_workspace(
                repo_dir,
                max_file_count=self._settings.max_file_count,
                max_total_bytes=self._settings.max_repo_size_bytes,
                max_single_file_bytes=self._settings.max_single_file_bytes,
                reject_symlinks=self._settings.reject_symlinks,
                reject_case_collisions=self._settings.reject_case_collisions,
            )

            languages = detect_languages(checked_files)
            workspace.freeze_read_only()

            cleanup_ok = False
            if cleanup_on_success:
                cleanup_ok = remove_directory_safely(workspace.root)
                if not cleanup_ok:
                    logger.error(
                        "repository_cleanup_incomplete",
                        extra={"scan_id": workspace.scan_id},
                    )

            duration_ms = int((time.monotonic() - started) * 1000)
            logger.info(
                "repository_ingested",
                extra={
                    "scan_id": workspace.scan_id,
                    "repo_url": validated.normalized_url,
                    "commit_sha": commit_sha,
                    "file_count": len(checked_files),
                    "total_bytes": total_bytes,
                    "duration_ms": duration_ms,
                    "cleanup_succeeded": cleanup_ok if cleanup_on_success else None,
                },
            )

            return IngestionResult(
                repo_url=validated.normalized_url,
                owner=validated.owner,
                repo=validated.repo,
                commit_sha=commit_sha,
                default_branch=default_branch,
                file_count=len(checked_files),
                total_bytes=total_bytes,
                git_dir_bytes=git_dir_bytes,
                languages=languages,
                skipped_submodules=skipped_submodules,
                duration_ms=duration_ms,
                cleanup_succeeded=cleanup_ok if cleanup_on_success else True,
                workspace_removed=cleanup_ok,
            )
        except Exception:
            remove_directory_safely(workspace.root)
            raise

    async def ingest_into_workspace(
        self,
        raw_repo_url: str,
        workspace: ScanWorkspace,
        *,
        cancel_event: threading.Event | None = None,
    ) -> IngestionResult:
        """Validate URL and safely clone into a caller-managed isolated workspace."""
        validated = validate_github_repo_url(raw_repo_url)
        return await asyncio.to_thread(
            self._ingest_into_workspace_sync,
            validated,
            workspace,
            cancel_event=cancel_event,
            cleanup_on_success=False,
        )

    async def ingest_public_repo(self, raw_repo_url: str) -> IngestionResult:
        """Validate URL, safely clone into an ephemeral workspace, and delete immediately."""
        validated = validate_github_repo_url(raw_repo_url)
        manager = WorkspaceManager(self._settings.temp_dir_base)
        ws = manager.create(f"ephemeral_{int(time.time() * 1000)}")
        return await asyncio.to_thread(
            self._ingest_into_workspace_sync,
            validated,
            ws,
            cleanup_on_success=True,
        )
