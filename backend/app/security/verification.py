"""Verify scanner-reported file paths and line ranges exist in the real workspace."""

from __future__ import annotations

from pathlib import Path

from ..ingestion.safety import is_symlink_or_reparse_point, validate_relative_repo_path


def normalize_and_verify_location(
    workspace_root: Path,
    reported_path: str,
    line_start: int,
    line_end: int,
) -> tuple[str, int, int, str] | None:
    """Verify file path and 1-indexed line span exist inside `workspace_root`.

    Returns `(rel_posix_path, start, end, snippet_from_disk)` or `None` if invalid.
    Never invents file paths or line ranges.
    """
    if not reported_path or line_start < 1 or line_end < line_start:
        return None

    resolved_root = workspace_root.resolve()
    raw = reported_path.replace("\\", "/")

    # Strip workspace root prefix if analyzer emitted absolute paths
    root_posix = resolved_root.as_posix().rstrip("/") + "/"
    if raw.lower().startswith(root_posix.lower()):
        raw = raw[len(root_posix) :]
    elif raw.startswith("./"):
        raw = raw[2:]
    raw = raw.lstrip("/") if not raw.startswith("/") else ""

    if not raw:
        return None

    try:
        safe_rel = validate_relative_repo_path(raw)
    except Exception:
        return None

    target = resolved_root / safe_rel
    if not target.is_file() or is_symlink_or_reparse_point(target):
        return None

    try:
        target.resolve().relative_to(resolved_root)
    except ValueError:
        return None

    try:
        content = target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    lines = content.splitlines()
    if not lines or line_start > len(lines):
        return None

    clamped_end = min(line_end, len(lines))
    snippet = "\n".join(lines[line_start - 1 : clamped_end])
    return safe_rel, line_start, clamped_end, snippet
