"""Safe subprocess-based shallow GitHub repository cloner with guaranteed cleanup."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from ..config import Settings
from .language_detector import detect_languages
from .models import IngestionError, IngestionErrorCode, IngestionResult, ValidatedRepoUrl
from .safety import (
    directory_size_bytes,
    validate_relative_repo_path,
    verify_checked_out_workspace,
)
from .url_validator import validate_github_repo_url

logger = logging.getLogger("aegis.ingestion.git_cloner")

_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")


def _force_remove_readonly(func, path: str, _exc_info) -> None:
    """Windows-safe rmtree error handler for read-only `.git/objects/pack/*` files."""
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except OSError:
        pass


def remove_directory_safely(path: Path) -> bool:
    """Reliably remove a temporary directory across Windows and POSIX."""
    if not path.exists():
        return True
    try:
        shutil.rmtree(path, onerror=_force_remove_readonly)
        return not path.exists()
    except OSError as exc:
        logger.warning(
            "temp_dir_cleanup_failed",
            extra={"path": str(path), "error": str(exc)},
        )
        return False


def build_scrubbed_git_env(empty_hooks_dir: Path) -> dict[str, str]:
    """Construct a minimal environment that strips host credentials and Git config."""
    env: dict[str, str] = {
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "",
        "GCM_INTERACTIVE": "never",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_HOOKS_PATH": str(empty_hooks_dir),
    }

    # Allow only strictly required OS runtime variables so git/TLS work cleanly
    allowlist = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL")
    for key in allowlist:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    return env


def _classify_git_clone_error(stderr: str) -> tuple[IngestionErrorCode, str, int]:
    """Translate raw Git stderr into an explicit, safe error without leaking internals."""
    lower = stderr.lower()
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
    if "remote end hung up" in lower or "could not resolve host" in lower or "failed to connect" in lower:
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
    """Safely clones a public GitHub repository, inspects metadata, and cleans up."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def _run_git(
        self,
        args: list[str],
        *,
        cwd: Path | None,
        env: dict[str, str],
        timeout_seconds: int,
        timeout_code: IngestionErrorCode,
    ) -> subprocess.CompletedProcess[bytes]:
        cmd = [self._settings.git_binary, *args]
        try:
            return subprocess.run(
                cmd,
                cwd=str(cwd) if cwd else None,
                env=env,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_seconds,
                check=False,
            )
        except FileNotFoundError as exc:
            raise IngestionError(
                IngestionErrorCode.GIT_UNAVAILABLE,
                "Git executable is not available on the host.",
                http_status=503,
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise IngestionError(
                timeout_code,
                f"Git operation timed out after {timeout_seconds} seconds.",
                http_status=504,
                details={"timeout_seconds": timeout_seconds},
            ) from exc

    def _inspect_tree_before_checkout(
        self,
        repo_dir: Path,
        env: dict[str, str],
        empty_hooks_dir: Path,
    ) -> tuple[int, int, list[str]]:
        """Inspect `git ls-tree -r -l -z HEAD` prior to checking out any files to disk."""
        proc = self._run_git(
            [
                "-c", f"core.hooksPath={empty_hooks_dir}",
                "-c", "core.symlinks=false",
                "-c", "core.fsmonitor=false",
                "ls-tree", "-r", "-l", "-z", "HEAD",
            ],
            cwd=repo_dir,
            env=env,
            timeout_seconds=self._settings.command_timeout_seconds,
            timeout_code=IngestionErrorCode.COMMAND_TIMEOUT,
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
                # Submodule gitlink — never fetched recursively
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

        return file_count, declared_bytes, skipped_submodules

    def _ingest_validated_sync(
        self,
        validated: ValidatedRepoUrl,
        *,
        allowed_protocol_flag: str = "https",
    ) -> IngestionResult:
        started = time.monotonic()
        temp_root = Path(
            tempfile.mkdtemp(
                prefix="aegis_ingest_",
                dir=self._settings.temp_dir_base or None,
            )
        )
        repo_dir = temp_root / "repo"
        empty_hooks_dir = temp_root / "empty_hooks"
        cleanup_ok = False

        try:
            empty_hooks_dir.mkdir(parents=True, exist_ok=True)
            env = build_scrubbed_git_env(empty_hooks_dir)

            clone_args = [
                "-c", f"core.hooksPath={empty_hooks_dir}",
                "-c", "core.symlinks=false",
                "-c", "core.fsmonitor=false",
                "-c", "credential.helper=",
                "-c", "submodule.recurse=false",
                "-c", "protocol.allow=never",
                "-c", f"protocol.{allowed_protocol_flag}.allow=always",
                "clone",
                "--depth", "1",
                "--single-branch",
                "--no-tags",
                "--no-recurse-submodules",
                "--no-checkout",
                "--",
                validated.clone_url,
                str(repo_dir),
            ]

            clone_proc = self._run_git(
                clone_args,
                cwd=temp_root,
                env=env,
                timeout_seconds=self._settings.clone_timeout_seconds,
                timeout_code=IngestionErrorCode.CLONE_TIMEOUT,
            )
            if clone_proc.returncode != 0:
                stderr_text = clone_proc.stderr.decode("utf-8", errors="replace")
                code, msg, status = _classify_git_clone_error(stderr_text)
                raise IngestionError(code, msg, http_status=status)

            # Cap raw .git pack size before touching checkout
            git_dir_bytes = directory_size_bytes(repo_dir / ".git")
            max_git_bytes = self._settings.max_repo_size_bytes * 2
            if git_dir_bytes > max_git_bytes:
                raise IngestionError(
                    IngestionErrorCode.REPO_TOO_LARGE,
                    f"Repository git object database exceeds allowed limit ({max_git_bytes} bytes).",
                    http_status=413,
                    details={"git_dir_bytes": git_dir_bytes, "limit_bytes": max_git_bytes},
                )

            # Capture exact analyzed commit SHA (supports both 40-char SHA-1 and 64-char SHA-256)
            sha_proc = self._run_git(
                ["rev-parse", "--verify", "HEAD"],
                cwd=repo_dir,
                env=env,
                timeout_seconds=self._settings.command_timeout_seconds,
                timeout_code=IngestionErrorCode.COMMAND_TIMEOUT,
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
                timeout_seconds=self._settings.command_timeout_seconds,
                timeout_code=IngestionErrorCode.COMMAND_TIMEOUT,
            )
            default_branch = (
                branch_proc.stdout.decode("utf-8", errors="replace").strip()
                if branch_proc.returncode == 0
                else "HEAD"
            ) or "HEAD"

            # Pre-checkout tree verification (symlinks, traversal, file count, sizes)
            _count, _declared_bytes, skipped_submodules = self._inspect_tree_before_checkout(
                repo_dir, env, empty_hooks_dir
            )

            # Safe checkout with hooks/symlinks/fsmonitor disabled
            checkout_proc = self._run_git(
                [
                    "-c", f"core.hooksPath={empty_hooks_dir}",
                    "-c", "core.symlinks=false",
                    "-c", "core.fsmonitor=false",
                    "checkout", "--force", "HEAD",
                ],
                cwd=repo_dir,
                env=env,
                timeout_seconds=self._settings.command_timeout_seconds,
                timeout_code=IngestionErrorCode.COMMAND_TIMEOUT,
            )
            if checkout_proc.returncode != 0:
                raise IngestionError(
                    IngestionErrorCode.GIT_ERROR,
                    "Failed to check out validated repository tree.",
                    http_status=502,
                )

            # Post-checkout filesystem verification
            checked_files, total_bytes = verify_checked_out_workspace(
                repo_dir,
                max_file_count=self._settings.max_file_count,
                max_total_bytes=self._settings.max_repo_size_bytes,
                max_single_file_bytes=self._settings.max_single_file_bytes,
                reject_symlinks=self._settings.reject_symlinks,
            )

            languages = detect_languages(checked_files)
            cleanup_ok = remove_directory_safely(temp_root)
            duration_ms = int((time.monotonic() - started) * 1000)

            if not cleanup_ok:
                logger.error(
                    "repository_cleanup_incomplete",
                    extra={"temp_root": str(temp_root)},
                )

            logger.info(
                "repository_ingested",
                extra={
                    "repo_url": validated.normalized_url,
                    "commit_sha": commit_sha,
                    "file_count": len(checked_files),
                    "total_bytes": total_bytes,
                    "duration_ms": duration_ms,
                    "cleanup_succeeded": cleanup_ok,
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
                cleanup_succeeded=cleanup_ok,
                workspace_removed=cleanup_ok,
            )
        finally:
            if temp_root.exists():
                cleanup_ok = remove_directory_safely(temp_root)
                if not cleanup_ok:
                    logger.error(
                        "repository_cleanup_incomplete",
                        extra={"temp_root": str(temp_root)},
                    )

    async def ingest_public_repo(self, raw_repo_url: str) -> IngestionResult:
        """Strictly validate a public GitHub URL and ingest it asynchronously."""
        validated = validate_github_repo_url(raw_repo_url)
        return await asyncio.to_thread(self._ingest_validated_sync, validated)
