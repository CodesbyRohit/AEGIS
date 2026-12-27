"""Real evidence-driven Security Agent orchestrating Bandit, Gitleaks, and Semgrep."""

from __future__ import annotations

import asyncio
import time

from ..agents.base import BaseAgent
from ..agents.models import AgentContext, AgentExecutionState, AgentResult
from ..analyzers.models import AnalyzerExecutionRecord, AnalyzerExecutionStatus, IsolationMode
from ..analyzers.runner import AnalyzerRunner
from ..config import Settings
from ..findings.models import AgentName, Finding
from .adapters import (
    BanditAdapter,
    GitleaksAdapter,
    SecurityAnalyzerAdapter,
    SemgrepAdapter,
)
from .deduplication import deduplicate_findings
from .mappings import SecurityMappingRegistry

SUPPORTED_CODE_LANGUAGES: frozenset[str] = frozenset({"Python", "JavaScript", "TypeScript"})
_SECRET_SCANNED_EXTENSIONS_LANGS: frozenset[str] = frozenset(
    {"Python", "JavaScript", "TypeScript", "JSON", "YAML", "TOML", "Shell", "Markdown"}
)


class SecurityAgent(BaseAgent):
    """Real static security analyzer backed by pinned Bandit, Gitleaks, and Semgrep rules."""

    def __init__(
        self,
        settings: Settings,
        *,
        adapters: list[SecurityAnalyzerAdapter] | None = None,
        registry: SecurityMappingRegistry | None = None,
    ) -> None:
        self._settings = settings
        self._registry = registry or SecurityMappingRegistry()
        self._runner = AnalyzerRunner(
            temp_dir_base=settings.temp_dir_base,
            max_output_bytes=settings.analyzer_max_output_bytes,
        )
        self._adapters: list[SecurityAnalyzerAdapter] = adapters or [
            SemgrepAdapter(settings, self._runner),
            GitleaksAdapter(settings, self._runner),
            BanditAdapter(settings, self._runner),
        ]

    @property
    def name(self) -> AgentName:
        return AgentName.SECURITY

    @property
    def display_name(self) -> str:
        return "Security Agent"

    @property
    def description(self) -> str:
        return (
            "Evidence-driven static security analysis (Semgrep, Gitleaks, Bandit) "
            "for Python, JavaScript, and TypeScript with CWE/OWASP and optional MITRE mapping."
        )

    @property
    def implemented(self) -> bool:
        return True

    def isolation_block_reason(self) -> str | None:
        """Return explicit reason if current host isolation blocks running scanners."""
        if (
            self._settings.security_isolation_mode == IsolationMode.RESTRICTED_FIXTURES_ONLY
            and not self._settings.allow_unisolated_local_fixtures
        ):
            return (
                "OS/container analyzer isolation is unavailable on this host. "
                "Security Agent refused unrestricted host execution for safety."
            )
        return None

    def _run_sync(self, context: AgentContext) -> AgentResult:
        started = time.monotonic()
        detected_langs = [lang.language for lang in context.languages]
        supported = [lang for lang in detected_langs if lang in SUPPORTED_CODE_LANGUAGES]
        unsupported = [
            lang
            for lang in detected_langs
            if lang not in SUPPORTED_CODE_LANGUAGES and lang not in _SECRET_SCANNED_EXTENSIONS_LANGS
        ]

        warnings: list[str] = []
        if unsupported:
            warnings.append(
                f"Static code rules do not cover detected language(s): {', '.join(unsupported)}. "
                "Secret pattern scanning still applies where text files exist."
            )

        # Strict isolation gate: never silently fall back to unrestricted host execution
        if (
            self._settings.security_isolation_mode == IsolationMode.RESTRICTED_FIXTURES_ONLY
            and not self._settings.allow_unisolated_local_fixtures
        ):
            warnings.append(
                "OS/container analyzer isolation is unavailable on this host. "
                "Security Agent refused unrestricted host execution for safety."
            )
            return AgentResult(
                agent=self.name,
                state=AgentExecutionState.SKIPPED,
                summary=(
                    "Security Agent skipped: host lacks container/OS sandbox isolation "
                    "(configure isolated Linux CI/container or controlled-fixture mode)."
                ),
                findings=[],
                checks_executed=0,
                checks_passed=0,
                supported_languages=supported,
                unsupported_languages=unsupported,
                warnings=warnings,
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        if context.workspace_path is None or not context.workspace_path.exists():
            return AgentResult(
                agent=self.name,
                state=AgentExecutionState.FAILED,
                summary="Security Agent could not run because the repository workspace is unavailable.",
                error_code="WORKSPACE_UNAVAILABLE",
                error_message="Validated repository workspace path does not exist.",
                supported_languages=supported,
                unsupported_languages=unsupported,
                warnings=warnings,
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        all_findings: list[Finding] = []
        executions: list[AnalyzerExecutionRecord] = []

        for adapter in self._adapters:
            if context.cancel_event is not None and context.cancel_event.is_set():
                executions.append(
                    AnalyzerExecutionRecord(
                        tool=adapter.tool_name,
                        status=AnalyzerExecutionStatus.CANCELLED,
                        error_code="SCAN_CANCELLED",
                        error_message="Scan was cancelled before analyzer started.",
                    )
                )
                continue

            # Skip Python-only Bandit honestly if repository contains no Python files
            if adapter.tool_name == "bandit" and detected_langs and "Python" not in detected_langs:
                executions.append(
                    AnalyzerExecutionRecord(
                        tool=adapter.tool_name,
                        status=AnalyzerExecutionStatus.SKIPPED,
                        error_message="Repository contains no Python source files.",
                    )
                )
                continue

            found, record = adapter.execute(
                scan_id=context.scan_id,
                workspace_root=context.workspace_path,
                registry=self._registry,
                cancel_event=context.cancel_event,
            )
            all_findings.extend(found)
            executions.append(record)

            if record.status in (
                AnalyzerExecutionStatus.FAILED,
                AnalyzerExecutionStatus.TIMED_OUT,
                AnalyzerExecutionStatus.UNAVAILABLE,
            ):
                warnings.append(
                    f"Analyzer '{record.tool}' ended with status '{record.status.value}': "
                    f"{record.error_message or 'no details'}"
                )

        deduped = deduplicate_findings(all_findings)
        completed_ok = [
            e
            for e in executions
            if e.status
            in (AnalyzerExecutionStatus.COMPLETED, AnalyzerExecutionStatus.PARTIALLY_COMPLETED)
        ]
        failed_or_missing = [
            e
            for e in executions
            if e.status
            in (
                AnalyzerExecutionStatus.FAILED,
                AnalyzerExecutionStatus.TIMED_OUT,
                AnalyzerExecutionStatus.UNAVAILABLE,
                AnalyzerExecutionStatus.CANCELLED,
            )
        ]
        any_partial = any(
            e.status == AnalyzerExecutionStatus.PARTIALLY_COMPLETED for e in executions
        )

        if context.cancel_event is not None and context.cancel_event.is_set() and not completed_ok:
            state = AgentExecutionState.FAILED
            err_code = "SCAN_CANCELLED"
            err_msg = "Security analysis was cancelled."
        elif not completed_ok:
            state = AgentExecutionState.FAILED if failed_or_missing else AgentExecutionState.SKIPPED
            err_code = "NO_ANALYZER_SUCCEEDED" if failed_or_missing else None
            err_msg = "No security analyzers completed successfully." if failed_or_missing else None
        elif failed_or_missing or any_partial:
            state = AgentExecutionState.PARTIALLY_COMPLETED
            err_code = None
            err_msg = None
        else:
            state = AgentExecutionState.COMPLETED
            err_code = None
            err_msg = None

        duration_ms = int((time.monotonic() - started) * 1000)
        summary = (
            f"Executed {len(completed_ok)} security analyzer(s); "
            f"identified {len(deduped)} deduplicated evidence-backed finding(s) "
            f"from {len(all_findings)} raw finding(s)."
        )
        if unsupported:
            summary += f" Unsupported languages: {', '.join(unsupported)}."

        return AgentResult(
            agent=self.name,
            state=state,
            summary=summary,
            findings=deduped,
            checks_executed=len(completed_ok),
            checks_passed=0,  # Never claim static scans "passed" comprehensive security
            supported_languages=supported,
            unsupported_languages=unsupported,
            analyzer_executions=executions,
            error_code=err_code,
            error_message=err_msg,
            warnings=warnings,
            duration_ms=duration_ms,
        )

    async def run(self, context: AgentContext) -> AgentResult:
        return await asyncio.to_thread(self._run_sync, context)
