"""Path traversal, collision, symlink/reparse, file-count, and size safety guards."""

from __future__ import annotations

import os
import re
import stat
import unicodedata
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
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def is_symlink_or_reparse_point(path: Path) -> bool:
    """Detect POSIX symlinks as well as Windows NTFS junctions/reparse points."""
    try:
        if path.is_symlink():
            return True
        st = path.lstat()
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & _REPARSE_ATTR)
    except OSError:
        return False


def validate_relative_repo_path(rel_path: str) -> str:
    """Validate that a Git tree entry path is strictly relative, safe on Linux & Windows."""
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
        if raw_seg.lower() == ".git":
            raise IngestionError(
                IngestionErrorCode.UNSAFE_PATH,
                f"Repository path targets reserved '.git' metadata directory: '{rel_path}'.",
                http_status=422,
            )
        if ":" in raw_seg:
            raise IngestionError(
                IngestionErrorCode.UNSAFE_PATH,
                f"Repository path contains disallowed ':' character (ADS risk): '{rel_path}'.",
                http_status=422,
            )
        if raw_seg.endswith(".") or raw_seg.endswith(" "):
            raise IngestionError(
                IngestionErrorCode.UNSAFE_PATH,
                f"Repository path segment has trailing dot or space: '{rel_path}'.",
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


def detect_case_collisions(paths: list[str]) -> list[tuple[str, str]]:
    """Detect Unicode-NFC case-insensitive path collisions (critical on Windows/macOS)."""
    seen: dict[str, str] = {}
    collisions: list[tuple[str, str]] = []
    for path in paths:
        canonical = unicodedata.normalize("NFC", path).casefold()
        if canonical in seen:
            collisions.append((seen[canonical], path))
        else:
            seen[canonical] = path
    return collisions


def verify_checked_out_workspace(
    repo_root: Path,
    *,
    max_file_count: int,
    max_total_bytes: int,
    max_single_file_bytes: int,
    reject_symlinks: bool = True,
    reject_case_collisions: bool = True,
) -> tuple[list[tuple[str, int]], int]:
    """Walk checked-out repository (excluding `.git/`) enforcing all filesystem guards."""
    resolved_root = repo_root.resolve()
    files: list[tuple[str, int]] = []
    total_bytes = 0

    for current_dir, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_path = Path(current_dir)

        if current_path == resolved_root and ".git" in dirnames:
            dirnames.remove(".git")

        for dname in list(dirnames):
            dpath = current_path / dname
            if is_symlink_or_reparse_point(dpath):
                if reject_symlinks:
                    raise IngestionError(
                        IngestionErrorCode.UNSAFE_SYMLINK,
                        f"Repository contains a symlink or reparse directory: '{dpath.relative_to(resolved_root).as_posix()}'.",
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
                    "Directory resolves outside workspace root.",
                    http_status=422,
                ) from exc

        for fname in filenames:
            fpath = current_path / fname
            rel_posix = fpath.relative_to(resolved_root).as_posix()
            validate_relative_repo_path(rel_posix)

            if is_symlink_or_reparse_point(fpath):
                if reject_symlinks:
                    raise IngestionError(
                        IngestionErrorCode.UNSAFE_SYMLINK,
                        f"Repository contains a symlink or reparse file: '{rel_posix}'.",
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

    if reject_case_collisions:
        collisions = detect_case_collisions([p for p, _ in files])
        if collisions:
            first, second = collisions[0]
            raise IngestionError(
                IngestionErrorCode.PATH_COLLISION,
                f"Repository contains case-insensitive path collision: '{first}' vs '{second}'.",
                http_status=422,
            )

    return files, total_bytes


def directory_size_bytes(path: Path) -> int:
    """Compute total byte size of a directory without following symlinks/reparse points."""
    total = 0
    if not path.exists():
        return 0
    for current_dir, dirnames, filenames in os.walk(path, followlinks=False):
        current_path = Path(current_dir)
        for dname in list(dirnames):
            if is_symlink_or_reparse_point(current_path / dname):
                dirnames.remove(dname)
        for fname in filenames:
            fpath = current_path / fname
            try:
                if not is_symlink_or_reparse_point(fpath):
                    total += fpath.lstat().st_size
            except OSError:
                continue
    return total
