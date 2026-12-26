"""Path traversal, symlink, file-count, and size enforcement helpers."""

from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath

from .models import IngestionError, IngestionErrorCode

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def validate_relative_repo_path(rel_path: str) -> str:
    """Validate that a Git tree entry path is strictly relative and traversal-free."""
    if not rel_path or "\x00" in rel_path:
        raise IngestionError(
            IngestionErrorCode.UNSAFE_PATH,
            "Repository contains an empty or null-byte file path.",
            http_status=422,
        )

    if "\\" in rel_path:
        raise IngestionError(
            IngestionErrorCode.UNSAFE_PATH,
            f"Repository path contains disallowed backslash separator: '{rel_path}'.",
            http_status=422,
        )

    if rel_path.startswith("/") or _WINDOWS_DRIVE_RE.match(rel_path):
        raise IngestionError(
            IngestionErrorCode.UNSAFE_PATH,
            f"Repository contains an absolute path entry: '{rel_path}'.",
            http_status=422,
        )

    for raw_seg in rel_path.split("/"):
        if raw_seg in ("", ".", ".."):
            raise IngestionError(
                IngestionErrorCode.UNSAFE_PATH,
                f"Repository path contains unsafe traversal segment: '{rel_path}'.",
                http_status=422,
            )

    posix = PurePosixPath(rel_path)
    if posix.is_absolute():
        raise IngestionError(
            IngestionErrorCode.UNSAFE_PATH,
            f"Repository contains an absolute path entry: '{rel_path}'.",
            http_status=422,
        )

    for part in posix.parts:
        if part in ("", ".", ".."):
            raise IngestionError(
                IngestionErrorCode.UNSAFE_PATH,
                f"Repository path contains unsafe traversal segment: '{rel_path}'.",
                http_status=422,
            )
        stem = part.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise IngestionError(
                IngestionErrorCode.UNSAFE_PATH,
                f"Repository path contains reserved device name '{part}': '{rel_path}'.",
                http_status=422,
            )

    return posix.as_posix()


def verify_checked_out_workspace(
    repo_root: Path,
    *,
    max_file_count: int,
    max_total_bytes: int,
    max_single_file_bytes: int,
    reject_symlinks: bool = True,
) -> tuple[list[tuple[str, int]], int]:
    """Walk the checked-out repository (excluding `.git/`) enforcing safety limits.

    Returns `(files, total_bytes)` where `files` is a list of `(relative_posix_path, size)`.
    """
    resolved_root = repo_root.resolve()
    files: list[tuple[str, int]] = []
    total_bytes = 0

    for current_dir, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_path = Path(current_dir)

        # Never descend into .git metadata directory during working-tree verification
        if current_path == resolved_root and ".git" in dirnames:
            dirnames.remove(".git")

        # Inspect subdirectories for symlinks before descending
        for dname in list(dirnames):
            dpath = current_path / dname
            if dpath.is_symlink():
                if reject_symlinks:
                    raise IngestionError(
                        IngestionErrorCode.UNSAFE_SYMLINK,
                        f"Repository contains a symlink directory: '{dpath.relative_to(resolved_root)}'.",
                        http_status=422,
                    )
                dirnames.remove(dname)
                continue

            resolved_dir = dpath.resolve()
            try:
                resolved_dir.relative_to(resolved_root)
            except ValueError as exc:
                raise IngestionError(
                    IngestionErrorCode.UNSAFE_PATH,
                    f"Directory resolves outside workspace root: '{dname}'.",
                    http_status=422,
                ) from exc

        for fname in filenames:
            fpath = current_path / fname
            rel_posix = fpath.relative_to(resolved_root).as_posix()
            validate_relative_repo_path(rel_posix)

            if fpath.is_symlink():
                if reject_symlinks:
                    raise IngestionError(
                        IngestionErrorCode.UNSAFE_SYMLINK,
                        f"Repository contains a symlink file: '{rel_posix}'.",
                        http_status=422,
                    )
                continue

            resolved_file = fpath.resolve()
            try:
                resolved_file.relative_to(resolved_root)
            except ValueError as exc:
                raise IngestionError(
                    IngestionErrorCode.UNSAFE_PATH,
                    f"File resolves outside workspace root: '{rel_posix}'.",
                    http_status=422,
                ) from exc

            size = fpath.lstat().st_size
            if size > max_single_file_bytes:
                raise IngestionError(
                    IngestionErrorCode.FILE_TOO_LARGE,
                    f"File '{rel_posix}' exceeds single-file limit ({max_single_file_bytes} bytes).",
                    http_status=413,
                    details={"file": rel_posix, "size_bytes": size},
                )

            files.append((rel_posix, size))
            total_bytes += size

            if len(files) > max_file_count:
                raise IngestionError(
                    IngestionErrorCode.TOO_MANY_FILES,
                    f"Repository exceeds maximum file count limit ({max_file_count}).",
                    http_status=413,
                    details={"limit": max_file_count},
                )

            if total_bytes > max_total_bytes:
                raise IngestionError(
                    IngestionErrorCode.REPO_TOO_LARGE,
                    f"Repository working tree exceeds size limit ({max_total_bytes} bytes).",
                    http_status=413,
                    details={"limit_bytes": max_total_bytes, "observed_bytes": total_bytes},
                )

    return files, total_bytes


def directory_size_bytes(path: Path) -> int:
    """Compute total byte size of a directory without following symlinks."""
    total = 0
    if not path.exists():
        return 0
    for current_dir, _dirnames, filenames in os.walk(path, followlinks=False):
        current_path = Path(current_dir)
        for fname in filenames:
            fpath = current_path / fname
            try:
                if not fpath.is_symlink():
                    total += fpath.lstat().st_size
            except OSError:
                continue
    return total
