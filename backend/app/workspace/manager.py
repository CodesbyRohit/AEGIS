"""Isolated per-scan workspace management with read-only leases and orphan cleanup.

Design invariants:
- Each scan receives a dedicated directory `<base>/aegis_ws_<scan_id>_<nonce>` with `0700` permissions.
- Concurrent scans cannot traverse into or mutate each other's workspaces.
- Future parallel agents borrow read-only leases; the workspace cannot be removed while active leases remain.
- `freeze_read_only()` removes write bits recursively on checked-out files (best-effort on Windows).
- `cleanup()` restores write permissions (including read-only `.git/objects/pack/*`) and deletes the workspace.
- `sweep_orphaned_workspaces()` removes leftover workspaces from previous interrupted processes on startup.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import stat
import tempfile
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator

logger = logging.getLogger("aegis.workspace")

_SAFE_SCAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_WS_PREFIX = "aegis_ws_"
_MARKER_FILE = ".aegis_workspace.json"


def _force_remove_readonly(func, path: str, _exc_info) -> None:
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
    except OSError:
        pass
    try:
        func(path)
    except OSError:
        pass


def restore_writable_recursive(root: Path) -> None:
    """Restore owner write bits so Windows/POSIX can delete read-only trees cleanly."""
    if not root.exists():
        return
    for current_dir, dirnames, filenames in os.walk(root, followlinks=False):
        cpath = Path(current_dir)
        try:
            os.chmod(cpath, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
        except OSError:
            pass
        for dname in dirnames:
            dpath = cpath / dname
            try:
                if not dpath.is_symlink():
                    os.chmod(dpath, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
            except OSError:
                pass
        for fname in filenames:
            fpath = cpath / fname
            try:
                if not fpath.is_symlink():
                    os.chmod(fpath, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass


def remove_directory_safely(path: Path) -> bool:
    """Reliably remove a workspace directory across Windows and POSIX."""
    if not path.exists():
        return True
    try:
        restore_writable_recursive(path)
        shutil.rmtree(path, onerror=_force_remove_readonly)
        return not path.exists()
    except OSError as exc:
        logger.warning(
            "workspace_cleanup_failed",
            extra={"workspace_name": path.name, "error": str(exc)},
        )
        return False


def freeze_directory_read_only(root: Path) -> None:
    """Mark checked-out repository files read-only (best-effort OS enforcement)."""
    if not root.exists():
        return
    for current_dir, dirnames, filenames in os.walk(root, followlinks=False):
        cpath = Path(current_dir)
        # Keep .git untouched for metadata/cleanup; freeze working-tree files
        if cpath == root and ".git" in dirnames:
            dirnames.remove(".git")
        for fname in filenames:
            fpath = cpath / fname
            try:
                if not fpath.is_symlink():
                    os.chmod(fpath, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
            except OSError:
                continue


class ScanWorkspace:
    """Isolated filesystem workspace bound to a single scan ID."""

    def __init__(self, scan_id: str, root: Path, *, manager: WorkspaceManager) -> None:
        self.scan_id = scan_id
        self.root = root
        self.repo_dir = root / "repo"
        self.empty_hooks_dir = root / "empty_hooks"
        self._manager = manager
        self._lock = asyncio.Lock()
        self._active_leases = 0
        self._frozen = False
        self._cleaned = False

    @property
    def is_frozen(self) -> bool:
        return self._frozen

    @property
    def is_cleaned(self) -> bool:
        return self._cleaned

    @property
    def active_leases(self) -> int:
        return self._active_leases

    def prepare_dirs(self) -> None:
        """Create isolated empty hooks directory alongside the clone target."""
        self.empty_hooks_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
            os.chmod(self.empty_hooks_dir, 0o500)
        except OSError:
            pass

    def freeze_read_only(self) -> None:
        """Freeze checked-out repository tree to read-only for future parallel analyzers."""
        if not self._frozen and self.repo_dir.exists():
            freeze_directory_read_only(self.repo_dir)
            self._frozen = True

    @asynccontextmanager
    async def read_only_lease(self) -> AsyncIterator[Path]:
        """Grant a concurrent read-only lease to an analysis agent."""
        async with self._lock:
            if self._cleaned:
                raise RuntimeError(f"Workspace for scan '{self.scan_id}' has already been cleaned up.")
            self.freeze_read_only()
            self._active_leases += 1
        try:
            yield self.repo_dir
        finally:
            async with self._lock:
                self._active_leases = max(0, self._active_leases - 1)

    async def cleanup(self) -> bool:
        """Delete the workspace once no active agent leases remain."""
        async with self._lock:
            if self._active_leases > 0:
                raise RuntimeError(
                    f"Cannot clean up workspace for scan '{self.scan_id}' while "
                    f"{self._active_leases} read-only lease(s) are still active."
                )
            if self._cleaned and not self.root.exists():
                return True
            ok = remove_directory_safely(self.root)
            self._cleaned = ok
            self._manager._forget(self.scan_id)
            return ok


class WorkspaceManager:
    """Allocates, tracks, isolates, and recovers per-scan temporary workspaces."""

    def __init__(self, base_dir: str | None = None) -> None:
        self._base_dir = Path(base_dir).expanduser().resolve() if base_dir else Path(tempfile.gettempdir()).resolve() / "aegis_workspaces"
        self._active: dict[str, ScanWorkspace] = {}

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    def create(self, scan_id: str) -> ScanWorkspace:
        if not _SAFE_SCAN_ID_RE.match(scan_id):
            raise ValueError(f"Invalid scan_id for workspace allocation: '{scan_id}'.")
        if scan_id in self._active:
            raise ValueError(f"Workspace already exists for scan '{scan_id}'.")

        self._base_dir.mkdir(parents=True, exist_ok=True)
        nonce = uuid.uuid4().hex[:8]
        ws_root = (self._base_dir / f"{_WS_PREFIX}{scan_id}_{nonce}").resolve()

        # Verify workspace strictly resides beneath base_dir
        ws_root.relative_to(self._base_dir)
        ws_root.mkdir(parents=False, exist_ok=False)

        marker = ws_root / _MARKER_FILE
        marker.write_text(
            json.dumps(
                {
                    "scan_id": scan_id,
                    "pid": os.getpid(),
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            ),
            encoding="utf-8",
        )

        ws = ScanWorkspace(scan_id, ws_root, manager=self)
        ws.prepare_dirs()
        self._active[scan_id] = ws
        return ws

    def get(self, scan_id: str) -> ScanWorkspace | None:
        return self._active.get(scan_id)

    def _forget(self, scan_id: str) -> None:
        self._active.pop(scan_id, None)

    def sweep_orphaned_workspaces(self) -> int:
        """Remove any leftover AEGIS workspaces on startup (safe marker check)."""
        if not self._base_dir.exists():
            return 0
        removed = 0
        for child in list(self._base_dir.iterdir()):
            if not child.is_dir() or not child.name.startswith(_WS_PREFIX):
                continue
            marker = child / _MARKER_FILE
            if not marker.exists():
                continue
            try:
                meta = json.loads(marker.read_text(encoding="utf-8"))
                scan_id = meta.get("scan_id")
                if scan_id in self._active:
                    continue
            except (OSError, json.JSONDecodeError):
                # Corrupt marker inside our own base_dir & prefix — safe to remove
                pass
            if remove_directory_safely(child):
                removed += 1
                logger.info(
                    "orphaned_workspace_removed",
                    extra={"workspace_name": child.name},
                )
        return removed
