"""Benchmark harness measuring real TP, FP, FN, Precision, Recall, F1, and duration.

Constructs synthetic, non-functional secret literals dynamically in a temporary workspace
copy so zero secret-shaped tokens are ever committed to Git.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.agents.models import AgentContext  # noqa: E402
from app.analyzers.models import IsolationMode  # noqa: E402
from app.config import Settings  # noqa: E402
from app.ingestion.language_detector import detect_languages  # noqa: E402
from app.security.agent import SecurityAgent  # noqa: E402


def _build_synthetic_secrets() -> tuple[str, list[str]]:
    """Build non-functional synthetic secret strings dynamically at runtime."""
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    gh = "ghp_" + ("0123456789abcdef" * 2) + "ABCD"
    db = "postgresql://appuser:" + "SyntheticFixturePass99" + "@db.invalid:5432/demo"
    content = f"AWS_KEY={aws}\nGITHUB_TOKEN={gh}\nDATABASE_URL={db}\n"
    raw_values = [aws, gh, "SyntheticFixturePass99"]
    return content, raw_values


def _cwe_matches(expected: str, actual: str | None) -> bool:
    if not actual:
        return False
    if expected == "CWE-259_OR_798":
        return actual in {"CWE-259", "CWE-798"}
    if expected == "CWE-327":
        return actual in {"CWE-327", "CWE-328"}
    return actual == expected


async def run_benchmark() -> dict:
    bench_dir = Path(__file__).parent
    fixtures_src = bench_dir / "fixtures"
    gt = json.loads((bench_dir / "ground_truth.json").read_text(encoding="utf-8"))
    expected = gt["expected_vulnerabilities"]

    temp_ws = Path(tempfile.mkdtemp(prefix="aegis_benchmark_"))
    try:
        target = temp_ws / "repo"
        shutil.copytree(fixtures_src, target)

        # Inject synthetic secrets only inside temp copy (never committed)
        secret_text, raw_secrets = _build_synthetic_secrets()
        sec_dir = target / "synthetic_secrets"
        sec_dir.mkdir(parents=True, exist_ok=True)
        (sec_dir / "secrets.txt").write_text(secret_text, encoding="utf-8")

        files = [
            (p.relative_to(target).as_posix(), p.stat().st_size)
            for p in target.rglob("*")
            if p.is_file()
        ]
        languages = detect_languages(files)

        settings = Settings(
            env="test",
            log_json=False,
            temp_dir_base=str(temp_ws / "tmp"),
            security_isolation_mode=IsolationMode.RESTRICTED_FIXTURES_ONLY,
            allow_unisolated_local_fixtures=True,
        )
        agent = SecurityAgent(settings)
        ctx = AgentContext(
            scan_id="scan_benchmark_m3a",
            repo_url="https://github.com/aegis-benchmark/controlled-fixtures",
            commit_sha="0" * 40,
            workspace_path=target,
            languages=languages,
            file_count=len(files),
        )

        t0 = time.perf_counter()
        result = await agent.run(ctx)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

        # Verify ZERO raw secrets leaked into any finding field
        serialized = json.dumps([f.model_dump(mode="json") for f in result.findings])
        leaked = [s for s in raw_secrets if s in serialized]
        assert not leaked, f"RAW SECRET LEAKED IN FINDINGS: {leaked}"

        matched_expected: set[str] = set()
        matched_findings: set[int] = set()

        for exp in expected:
            for idx, f in enumerate(result.findings):
                if idx in matched_findings:
                    continue
                if (
                    f.file_path == exp["file_path"]
                    and not (f.line_range.end < exp["line_start"] or f.line_range.start > exp["line_end"])
                    and _cwe_matches(exp["cwe_id"], f.cwe_id)
                ):
                    matched_expected.add(exp["id"])
                    matched_findings.add(idx)
                    break

        tp = len(matched_expected)
        fn = len(expected) - tp
        unmatched_findings = [
            result.findings[i] for i in range(len(result.findings)) if i not in matched_findings
        ]
        fp = len(unmatched_findings)
        precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
        recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
        f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0

        failed_analyzers = sum(
            1
            for rec in result.analyzer_executions
            if rec.status.value in ("failed", "timed_out", "unavailable")
        )
        failure_rate = round(failed_analyzers / max(1, len(result.analyzer_executions)), 4)

        return {
            "agent_state": result.state.value,
            "duration_ms": elapsed_ms,
            "analyzers": [r.model_dump() for r in result.analyzer_executions],
            "analyzer_failure_rate": failure_rate,
            "supported_languages": result.supported_languages,
            "unsupported_languages": result.unsupported_languages,
            "warnings": result.warnings,
            "ground_truth_count": len(expected),
            "findings_returned": len(result.findings),
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "raw_secrets_leaked": 0,
            "clean_file_findings": [
                {"file": f.file_path, "line": f.line_range.start, "tool": f.detection_tool, "rule": f.rule_id}
                for f in result.findings
                if f.file_path in gt["expected_clean_files"]
            ],
            "missed_ground_truth": [e for e in expected if e["id"] not in matched_expected],
            "unmatched_findings": [
                {
                    "file": f.file_path,
                    "line": f.line_range.start,
                    "cwe": f.cwe_id,
                    "tool": f.detection_tool,
                    "rule": f.rule_id,
                    "title": f.title,
                }
                for f in unmatched_findings
            ],
            "sample_findings": [
                {
                    "file": f.file_path,
                    "line_range": f.line_range.model_dump(),
                    "tool": f.detection_tool,
                    "version": f.detection_tool_version,
                    "rule_id": f.rule_id,
                    "cwe_id": f.cwe_id,
                    "owasp_category": f.owasp_category,
                    "mitre_attack": f.mitre_attack.model_dump() if f.mitre_attack else None,
                    "nature": f.finding_nature.value,
                    "severity": f.severity.value,
                    "evidence": f.evidence,
                    "provenance": [p.model_dump() for p in f.provenance],
                }
                for f in result.findings[:5]
            ],
        }
    finally:
        shutil.rmtree(temp_ws, ignore_errors=True)


if __name__ == "__main__":
    summary = asyncio.run(run_benchmark())
    print(json.dumps(summary, indent=2))
