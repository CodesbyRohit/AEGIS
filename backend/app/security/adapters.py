"""Pinned tool adapters for Bandit, Gitleaks, and Semgrep (zero repo config overrides)."""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from pathlib import Path

from ..analyzers.models import (
    AnalyzerAvailability,
    AnalyzerExecutionRecord,
    AnalyzerExecutionStatus,
    AnalyzerInvocation,
)
from ..analyzers.runner import AnalyzerRunner, detect_executable
from ..config import Settings
from ..findings.models import Finding
from .mappings import SecurityMappingRegistry
from .parsers import (
    AnalyzerParseError,
    parse_bandit_output,
    parse_gitleaks_output,
    parse_semgrep_output,
)

_RULES_DIR = Path(__file__).parent / "rules"
_BACKEND_ROOT = Path(__file__).resolve().parents[2]


class SecurityAnalyzerAdapter(ABC):
    tool_name: str
    supported_languages: frozenset[str]

    @abstractmethod
    def check_availability(self) -> AnalyzerAvailability:
        """Probe executable existence and pinned version."""

    @abstractmethod
    def execute(
        self,
        *,
        scan_id: str,
        workspace_root: Path,
        registry: SecurityMappingRegistry,
        cancel_event: threading.Event | None = None,
    ) -> tuple[list[Finding], AnalyzerExecutionRecord]:
        """Execute scanner read-only and return `(verified_findings, execution_record)`."""


def _local_tool_candidates(tool: str) -> list[Path]:
    tools_dir = _BACKEND_ROOT / ".tools"
    if tool == "bandit":
        return [
            tools_dir / "bandit-venv" / "Scripts" / "bandit.exe",
            tools_dir / "bandit-venv" / "bin" / "bandit",
        ]
    if tool == "gitleaks":
        return [
            tools_dir / "gitleaks" / "gitleaks.exe",
            tools_dir / "gitleaks" / "gitleaks",
        ]
    if tool == "semgrep":
        return [
            tools_dir / "semgrep-venv" / "Scripts" / "semgrep.exe",
            tools_dir / "semgrep-venv" / "bin" / "semgrep",
        ]
    return []


class BanditAdapter(SecurityAnalyzerAdapter):
    tool_name = "bandit"
    supported_languages = frozenset({"Python"})

    def __init__(self, settings: Settings, runner: AnalyzerRunner) -> None:
        self._settings = settings
        self._runner = runner
        self._config_path = _RULES_DIR / "aegis-bandit.yml"

    def check_availability(self) -> AnalyzerAvailability:
        exe = detect_executable(
            self._settings.bandit_executable,
            "bandit",
            _local_tool_candidates("bandit"),
        )
        return self._runner.probe_version(
            tool=self.tool_name,
            executable=exe,
            version_args=["--version"],
            expected_version=self._settings.pinned_bandit_version,
        )

    def execute(
        self,
        *,
        scan_id: str,
        workspace_root: Path,
        registry: SecurityMappingRegistry,
        cancel_event: threading.Event | None = None,
    ) -> tuple[list[Finding], AnalyzerExecutionRecord]:
        avail = self.check_availability()
        if not avail.available or not avail.executable_path:
            return [], AnalyzerExecutionRecord(
                tool=self.tool_name,
                status=AnalyzerExecutionStatus.UNAVAILABLE,
                error_code="ANALYZER_UNAVAILABLE",
                error_message=avail.reason,
            )

        invocation = AnalyzerInvocation(
            tool=self.tool_name,
            executable=avail.executable_path,
            args=[
                "-r", ".",
                "-c", str(self._config_path),
                "-f", "json",
                "-o", "{OUTPUT_DIR}/bandit.json",
                "-q",
                "--exit-zero",
            ],
            target_dir=workspace_root,
            timeout_seconds=self._settings.analyzer_timeout_seconds,
            max_output_bytes=self._settings.analyzer_max_output_bytes,
            accepted_exit_codes=(0,),
            output_file_name="bandit.json",
            extra_env={"PYTHONUTF8": "1"},
        )
        out = self._runner.run(invocation, cancel_event=cancel_event)
        if out.status != AnalyzerExecutionStatus.COMPLETED:
            return [], AnalyzerExecutionRecord(
                tool=self.tool_name,
                version=avail.version,
                status=out.status,
                duration_ms=out.duration_ms,
                error_code=out.error_code,
                error_message=out.error_message,
            )

        try:
            findings, raw_count, rejected = parse_bandit_output(
                out.output_file_bytes or b"",
                scan_id=scan_id,
                workspace_root=workspace_root,
                tool_version=avail.version or "unknown",
                registry=registry,
            )
        except AnalyzerParseError as exc:
            return [], AnalyzerExecutionRecord(
                tool=self.tool_name,
                version=avail.version,
                status=AnalyzerExecutionStatus.FAILED,
                duration_ms=out.duration_ms,
                error_code="MALFORMED_OUTPUT",
                error_message=str(exc),
            )

        status = (
            AnalyzerExecutionStatus.PARTIALLY_COMPLETED
            if rejected > 0 and findings
            else AnalyzerExecutionStatus.COMPLETED
        )
        return findings, AnalyzerExecutionRecord(
            tool=self.tool_name,
            version=avail.version,
            status=status,
            duration_ms=out.duration_ms,
            raw_findings_count=raw_count,
            accepted_findings_count=len(findings),
            rejected_findings_count=rejected,
        )


class GitleaksAdapter(SecurityAnalyzerAdapter):
    tool_name = "gitleaks"
    supported_languages = frozenset({"Python", "JavaScript", "TypeScript", "JSON", "YAML", "TOML", "Shell"})

    def __init__(self, settings: Settings, runner: AnalyzerRunner) -> None:
        self._settings = settings
        self._runner = runner
        self._config_path = _RULES_DIR / "aegis-gitleaks.toml"

    def check_availability(self) -> AnalyzerAvailability:
        exe = detect_executable(
            self._settings.gitleaks_executable,
            "gitleaks",
            _local_tool_candidates("gitleaks"),
        )
        return self._runner.probe_version(
            tool=self.tool_name,
            executable=exe,
            version_args=["version"],
            expected_version=self._settings.pinned_gitleaks_version,
        )

    def execute(
        self,
        *,
        scan_id: str,
        workspace_root: Path,
        registry: SecurityMappingRegistry,
        cancel_event: threading.Event | None = None,
    ) -> tuple[list[Finding], AnalyzerExecutionRecord]:
        avail = self.check_availability()
        if not avail.available or not avail.executable_path:
            return [], AnalyzerExecutionRecord(
                tool=self.tool_name,
                status=AnalyzerExecutionStatus.UNAVAILABLE,
                error_code="ANALYZER_UNAVAILABLE",
                error_message=avail.reason,
            )

        invocation = AnalyzerInvocation(
            tool=self.tool_name,
            executable=avail.executable_path,
            args=[
                "dir",
                ".",
                "--config", str(self._config_path),
                "--report-format", "json",
                "--report-path", "{OUTPUT_DIR}/gitleaks.json",
                "--redact=100",
                "--no-banner",
                "--exit-code", "42",
            ],
            target_dir=workspace_root,
            timeout_seconds=self._settings.analyzer_timeout_seconds,
            max_output_bytes=self._settings.analyzer_max_output_bytes,
            accepted_exit_codes=(0, 42),
            output_file_name="gitleaks.json",
        )
        out = self._runner.run(invocation, cancel_event=cancel_event)
        if out.status != AnalyzerExecutionStatus.COMPLETED:
            return [], AnalyzerExecutionRecord(
                tool=self.tool_name,
                version=avail.version,
                status=out.status,
                duration_ms=out.duration_ms,
                error_code=out.error_code,
                error_message=out.error_message,
            )

        try:
            findings, raw_count, rejected = parse_gitleaks_output(
                out.output_file_bytes if out.output_file_bytes is not None else b"",
                scan_id=scan_id,
                workspace_root=workspace_root,
                tool_version=avail.version or "unknown",
                registry=registry,
            )
        except AnalyzerParseError as exc:
            return [], AnalyzerExecutionRecord(
                tool=self.tool_name,
                version=avail.version,
                status=AnalyzerExecutionStatus.FAILED,
                duration_ms=out.duration_ms,
                error_code="MALFORMED_OUTPUT",
                error_message=str(exc),
            )

        status = (
            AnalyzerExecutionStatus.PARTIALLY_COMPLETED
            if rejected > 0 and findings
            else AnalyzerExecutionStatus.COMPLETED
        )
        return findings, AnalyzerExecutionRecord(
            tool=self.tool_name,
            version=avail.version,
            status=status,
            duration_ms=out.duration_ms,
            raw_findings_count=raw_count,
            accepted_findings_count=len(findings),
            rejected_findings_count=rejected,
        )


class SemgrepAdapter(SecurityAnalyzerAdapter):
    tool_name = "semgrep"
    supported_languages = frozenset({"Python", "JavaScript", "TypeScript"})

    def __init__(self, settings: Settings, runner: AnalyzerRunner) -> None:
        self._settings = settings
        self._runner = runner
        self._rules_path = _RULES_DIR / "aegis-semgrep-rules.yml"

    def check_availability(self) -> AnalyzerAvailability:
        exe = detect_executable(
            self._settings.semgrep_executable,
            "semgrep",
            _local_tool_candidates("semgrep"),
        )
        return self._runner.probe_version(
            tool=self.tool_name,
            executable=exe,
            version_args=["--version"],
            expected_version=self._settings.pinned_semgrep_version,
            timeout_seconds=20,
        )

    def execute(
        self,
        *,
        scan_id: str,
        workspace_root: Path,
        registry: SecurityMappingRegistry,
        cancel_event: threading.Event | None = None,
    ) -> tuple[list[Finding], AnalyzerExecutionRecord]:
        avail = self.check_availability()
        if not avail.available or not avail.executable_path:
            return [], AnalyzerExecutionRecord(
                tool=self.tool_name,
                status=AnalyzerExecutionStatus.UNAVAILABLE,
                error_code="ANALYZER_UNAVAILABLE",
                error_message=avail.reason,
            )

        invocation = AnalyzerInvocation(
            tool=self.tool_name,
            executable=avail.executable_path,
            args=[
                "scan",
                "--config", str(self._rules_path),
                "--json",
                "--output", "{OUTPUT_DIR}/semgrep.json",
                "--no-git-ignore",
                "--metrics=off",
                "--disable-version-check",
                "--timeout", "30",
                "--max-target-bytes", "1048576",
                "--exclude", ".git",
                "--exclude", "node_modules",
                "--exclude", ".next",
                "--exclude", "__pycache__",
                "--exclude", ".venv",
                ".",
            ],
            target_dir=workspace_root,
            timeout_seconds=self._settings.analyzer_timeout_seconds,
            max_output_bytes=self._settings.analyzer_max_output_bytes,
            accepted_exit_codes=(0,),
            output_file_name="semgrep.json",
            extra_env={"PYTHONUTF8": "1"},
        )
        out = self._runner.run(invocation, cancel_event=cancel_event)
        if out.status != AnalyzerExecutionStatus.COMPLETED:
            return [], AnalyzerExecutionRecord(
                tool=self.tool_name,
                version=avail.version,
                status=out.status,
                duration_ms=out.duration_ms,
                error_code=out.error_code,
                error_message=out.error_message,
            )

        try:
            findings, raw_count, rejected = parse_semgrep_output(
                out.output_file_bytes or b"",
                scan_id=scan_id,
                workspace_root=workspace_root,
                tool_version=avail.version or "unknown",
                registry=registry,
            )
        except AnalyzerParseError as exc:
            return [], AnalyzerExecutionRecord(
                tool=self.tool_name,
                version=avail.version,
                status=AnalyzerExecutionStatus.FAILED,
                duration_ms=out.duration_ms,
                error_code="MALFORMED_OUTPUT",
                error_message=str(exc),
            )

        status = (
            AnalyzerExecutionStatus.PARTIALLY_COMPLETED
            if rejected > 0 and findings
            else AnalyzerExecutionStatus.COMPLETED
        )
        return findings, AnalyzerExecutionRecord(
            tool=self.tool_name,
            version=avail.version,
            status=status,
            duration_ms=out.duration_ms,
            raw_findings_count=raw_count,
            accepted_findings_count=len(findings),
            rejected_findings_count=rejected,
        )
