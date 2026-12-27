"""Hardened subprocess runner with tree termination, output caps, cancellation, and disk watchdog."""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .models import IngestionError, IngestionErrorCode
from .safety import directory_size_bytes

logger = logging.getLogger("aegis.ingestion.process_runner")


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    stdout: bytes
    stderr: bytes


def terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a subprocess and all its descendants cross-platform."""
    if proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            # Kill entire Windows process tree (git.exe + git-remote-https.exe + helpers)
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        pass
    finally:
        try:
            if proc.poll() is None:
                proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:
            pass


def _bounded_reader(
    stream,
    limit: int,
    chunks: list[bytes],
    overflow_flag: threading.Event,
) -> None:
    total = 0
    try:
        while True:
            chunk = stream.read(65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                overflow_flag.set()
                break
            chunks.append(chunk)
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def run_bounded_subprocess(
    cmd: list[str],
    *,
    cwd: Path | None,
    env: dict[str, str],
    timeout_seconds: int,
    timeout_code: IngestionErrorCode,
    max_output_bytes: int,
    cancel_event: threading.Event | None = None,
    monitor_dir: Path | None = None,
    max_dir_bytes: int | None = None,
    poll_interval_seconds: float = 0.2,
) -> ProcessResult:
    """Execute a subprocess safely without a shell, enforcing time, RAM, cancel, and disk caps."""
    creationflags = 0
    start_new_session = False
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        start_new_session = True

    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=env,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=creationflags,
            start_new_session=start_new_session,
        )
    except FileNotFoundError as exc:
        raise IngestionError(
            IngestionErrorCode.GIT_UNAVAILABLE,
            "Git executable is not available on the host.",
            http_status=503,
        ) from exc

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_overflow = threading.Event()
    stderr_overflow = threading.Event()

    t_out = threading.Thread(
        target=_bounded_reader,
        args=(proc.stdout, max_output_bytes, stdout_chunks, stdout_overflow),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_bounded_reader,
        args=(proc.stderr, max_output_bytes, stderr_chunks, stderr_overflow),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    deadline = time.monotonic() + timeout_seconds
    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                terminate_process_tree(proc)
                raise IngestionError(
                    IngestionErrorCode.SCAN_CANCELLED,
                    "Repository ingestion was cancelled.",
                    http_status=499,
                )

            if stdout_overflow.is_set() or stderr_overflow.is_set():
                terminate_process_tree(proc)
                raise IngestionError(
                    IngestionErrorCode.OUTPUT_TOO_LARGE,
                    f"Git command output exceeded allowed memory cap ({max_output_bytes} bytes).",
                    http_status=413,
                    details={"limit_bytes": max_output_bytes},
                )

            if monitor_dir is not None and max_dir_bytes is not None:
                observed = directory_size_bytes(monitor_dir)
                if observed > max_dir_bytes:
                    terminate_process_tree(proc)
                    raise IngestionError(
                        IngestionErrorCode.REPO_TOO_LARGE,
                        f"Repository exceeded disk limit during clone ({max_dir_bytes} bytes).",
                        http_status=413,
                        details={"limit_bytes": max_dir_bytes, "observed_bytes": observed},
                    )

            rc = proc.poll()
            if rc is not None:
                break

            if time.monotonic() >= deadline:
                terminate_process_tree(proc)
                raise IngestionError(
                    timeout_code,
                    f"Git operation timed out after {timeout_seconds} seconds.",
                    http_status=504,
                    details={"timeout_seconds": timeout_seconds},
                )

            time.sleep(poll_interval_seconds)
    finally:
        if proc.poll() is None:
            terminate_process_tree(proc)
        t_out.join(timeout=2)
        t_err.join(timeout=2)

    if stdout_overflow.is_set() or stderr_overflow.is_set():
        raise IngestionError(
            IngestionErrorCode.OUTPUT_TOO_LARGE,
            f"Git command output exceeded allowed memory cap ({max_output_bytes} bytes).",
            http_status=413,
            details={"limit_bytes": max_output_bytes},
        )

    return ProcessResult(
        returncode=proc.returncode if proc.returncode is not None else -1,
        stdout=b"".join(stdout_chunks),
        stderr=b"".join(stderr_chunks),
    )
