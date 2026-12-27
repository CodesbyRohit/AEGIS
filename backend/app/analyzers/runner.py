"""Hardened arg-array subprocess execution engine shared by AEGIS analyzers."""

from __future__ import annotations

import logging
import os
import re
import shutil
import tempfile
import threading
import time
from pathlib import Path

from ..ingestion.models import IngestionError, IngestionErrorCode
from ..ingestion.process_runner import run_bounded_subprocess
from ..logging_config import sanitize_external_message
from ..workspace.manager import remove_directory_safely
from .models import (
    AnalyzerAvailability,
    AnalyzerExecutionStatus,
    AnalyzerInvocation,
    AnalyzerOutput,
    IsolationMode,
)

logger = logging.getLogger("aegis.analyzers.runner")

_VERSION_RE = re.compile(r"\b(\d+\.\d+\.\d+)\b")


def detect_isolation_posture(configured_mode: IsolationMode) -> IsolationMode:
    """Never silently upgrade to unrestricted host execution."""
    return configured_mode


def detect_executable(configured_path: str | None, default_name: str, local_candidates: list[Path] | None = None) -> str | None:
    """Locate an analyzer executable from explicit config, local `.tools`, or PATH."""
    if configured_path:
        p = Path(configured_path)
        if p.is_file():
            return str(p.resolve())
        found = shutil.which(configured_path)
        return found

    for candidate in local_candidates or []:
        if candidate.is_file():
            return str(candidate.resolve())

    return shutil.which(default_name)


def build_scrubbed_analyzer_env(temp_output_dir: Path, extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Strip host credentials, proxies, tokens, and arbitrary config pointers."""
    env: dict[str, str] = {
        "TMP": str(temp_output_dir),
        "TEMP": str(temp_output_dir),
        "TMPDIR": str(temp_output_dir),
        "HOME": str(temp_output_dir),
        "USERPROFILE": str(temp_output_dir),
        "XDG_CONFIG_HOME": str(temp_output_dir),
        "XDG_CACHE_HOME": str(temp_output_dir),
        "NO_COLOR": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }

    # Strictly minimal OS runtime allowlist — excludes secrets, cloud creds, proxies
    allowlist = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "LANG", "LC_ALL", "PATHEXT")
    for key in allowlist:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    for key, val in (extra_env or {}).items():
        env[key] = val

    return env


class AnalyzerRunner:
    """Executes trusted static analyzers in isolated temp output dirs with hard bounds."""

    def __init__(self, *, temp_dir_base: str | None = None, max_output_bytes: int = 8 * 1024 * 1024) -> None:
        self._temp_dir_base = temp_dir_base
        self._max_output_bytes = max_output_bytes

    def probe_version(
        self,
        *,
        tool: str,
        executable: str | None,
        version_args: list[str],
        expected_version: str | None = None,
        timeout_seconds: int = 10,
    ) -> AnalyzerAvailability:
        if not executable:
            return AnalyzerAvailability(
                tool=tool,
                available=False,
                expected_version=expected_version,
                reason=f"{tool} executable was not found in local tooling or PATH.",
            )

        if self._temp_dir_base:
            Path(self._temp_dir_base).mkdir(parents=True, exist_ok=True)
        temp_dir = Path(tempfile.mkdtemp(prefix=f"aegis_probe_{tool}_", dir=self._temp_dir_base or None))
        try:
            env = build_scrubbed_analyzer_env(temp_dir)
            res = run_bounded_subprocess(
                [executable, *version_args],
                cwd=temp_dir,
                env=env,
                timeout_seconds=timeout_seconds,
                timeout_code=IngestionErrorCode.COMMAND_TIMEOUT,
                max_output_bytes=65_536,
                poll_interval_seconds=0.05,
            )
            combined = (res.stdout + b"\n" + res.stderr).decode("utf-8", errors="replace")
            if res.returncode != 0:
                return AnalyzerAvailability(
                    tool=tool,
                    available=False,
                    executable_path=None,
                    expected_version=expected_version,
                    reason=f"{tool} version check exited with status {res.returncode}.",
                )
            match = _VERSION_RE.search(combined)
            detected = match.group(1) if match else combined.strip().splitlines()[0][:32]
            version_matches = expected_version is None or detected == expected_version
            return AnalyzerAvailability(
                tool=tool,
                available=True,
                executable_path=executable,
                version=detected,
                expected_version=expected_version,
                version_matches=version_matches,
                reason=None
                if version_matches
                else f"Detected {tool} {detected}, expected pinned {expected_version}.",
            )
        except IngestionError as exc:
            return AnalyzerAvailability(
                tool=tool,
                available=False,
                expected_version=expected_version,
                reason=sanitize_external_message(exc.message),
            )
        finally:
            remove_directory_safely(temp_dir)

    def run(
        self,
        invocation: AnalyzerInvocation,
        *,
        cancel_event: threading.Event | None = None,
    ) -> AnalyzerOutput:
        """Run one analyzer invocation using an isolated temp output dir and scrubbed env."""
        started = time.monotonic()
        if self._temp_dir_base:
            Path(self._temp_dir_base).mkdir(parents=True, exist_ok=True)
        temp_out = Path(
            tempfile.mkdtemp(prefix="ag_", dir=self._temp_dir_base or None)
        )
        short_ipc_dir: Path | None = None
        try:
            # On Windows, OCaml socketpair() (used by semgrep-core) enforces a 108-byte AF_UNIX path limit.
            ipc_env_override: dict[str, str] = dict(invocation.extra_env)
            if os.name == "nt" and len(str(temp_out)) > 55:
                short_ipc_dir = Path(tempfile.mkdtemp(prefix="as_"))
                ipc_env_override.setdefault("TEMP", str(short_ipc_dir))
                ipc_env_override.setdefault("TMP", str(short_ipc_dir))
            env = build_scrubbed_analyzer_env(temp_out, ipc_env_override)
            args = [
                arg.replace("{OUTPUT_DIR}", str(temp_out))
                for arg in invocation.args
            ]
            # Never run with target repo as writable output location
            cmd = [invocation.executable, *args]

            res = run_bounded_subprocess(
                cmd,
                cwd=invocation.target_dir,
                env=env,
                timeout_seconds=invocation.timeout_seconds,
                timeout_code=IngestionErrorCode.COMMAND_TIMEOUT,
                max_output_bytes=min(invocation.max_output_bytes, self._max_output_bytes),
                cancel_event=cancel_event,
                monitor_dir=temp_out,
                max_dir_bytes=invocation.max_output_bytes * 2,
                poll_interval_seconds=0.1,
            )

            duration_ms = int((time.monotonic() - started) * 1000)

            output_file_bytes: bytes | None = None
            if invocation.output_file_name:
                out_path = temp_out / invocation.output_file_name
                if out_path.is_file():
                    size = out_path.stat().st_size
                    if size > invocation.max_output_bytes:
                        return AnalyzerOutput(
                            tool=invocation.tool,
                            status=AnalyzerExecutionStatus.FAILED,
                            returncode=res.returncode,
                            duration_ms=duration_ms,
                            error_code="OUTPUT_TOO_LARGE",
                            error_message=f"{invocation.tool} report exceeded {invocation.max_output_bytes} bytes.",
                        )
                    output_file_bytes = out_path.read_bytes()

            if res.returncode not in invocation.accepted_exit_codes:
                return AnalyzerOutput(
                    tool=invocation.tool,
                    status=AnalyzerExecutionStatus.FAILED,
                    returncode=res.returncode,
                    stdout=res.stdout,
                    stderr=res.stderr,
                    output_file_bytes=output_file_bytes,
                    duration_ms=duration_ms,
                    error_code="ANALYZER_EXIT_ERROR",
                    error_message=f"{invocation.tool} exited with unexpected status {res.returncode}.",
                )

            return AnalyzerOutput(
                tool=invocation.tool,
                status=AnalyzerExecutionStatus.COMPLETED,
                returncode=res.returncode,
                stdout=res.stdout,
                stderr=res.stderr,
                output_file_bytes=output_file_bytes,
                duration_ms=duration_ms,
            )

        except IngestionError as exc:
            duration_ms = int((time.monotonic() - started) * 1000)
            if exc.code == IngestionErrorCode.SCAN_CANCELLED:
                status = AnalyzerExecutionStatus.CANCELLED
            elif exc.code in (IngestionErrorCode.COMMAND_TIMEOUT, IngestionErrorCode.CLONE_TIMEOUT):
                status = AnalyzerExecutionStatus.TIMED_OUT
            else:
                status = AnalyzerExecutionStatus.FAILED
            return AnalyzerOutput(
                tool=invocation.tool,
                status=status,
                duration_ms=duration_ms,
                error_code=exc.code.value,
                error_message=sanitize_external_message(exc.message),
            )
        finally:
            remove_directory_safely(temp_out)
            if short_ipc_dir is not None:
                remove_directory_safely(short_ipc_dir)
