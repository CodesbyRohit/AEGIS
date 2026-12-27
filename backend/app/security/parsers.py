"""Strict JSON output parsers turning Bandit, Gitleaks, and Semgrep outputs into normalized Findings."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from ..findings.models import (
    AgentName,
    Confidence,
    Finding,
    FindingNature,
    LineRange,
    RecommendedRemediation,
    Severity,
    ToolProvenance,
    VerificationStatus,
)
from .deduplication import compute_fingerprint
from .mappings import SecurityMappingRegistry
from .redaction import redact_evidence
from .verification import normalize_and_verify_location


class AnalyzerParseError(ValueError):
    """Raised when an analyzer emits malformed, truncated, or unexpected JSON."""


_BANDIT_SEV = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}
_BANDIT_CONF = {
    "HIGH": Confidence.HIGH,
    "MEDIUM": Confidence.MEDIUM,
    "LOW": Confidence.LOW,
}
_SEMGREP_SEV = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}
_CONF_MAP = {
    "high": Confidence.HIGH,
    "medium": Confidence.MEDIUM,
    "low": Confidence.LOW,
}
_NATURE_MAP = {
    "confirmed": FindingNature.CONFIRMED,
    "potential": FindingNature.POTENTIAL,
    "informational": FindingNature.INFORMATIONAL,
}


def _make_finding_id(scan_id: str, fingerprint: str) -> str:
    short = uuid.uuid4().hex[:6]
    return f"sec_{scan_id[-8:]}_{fingerprint[:12]}_{short}"


def _load_json_bytes(raw: bytes, tool: str) -> Any:
    if not raw or not raw.strip():
        raise AnalyzerParseError(f"{tool} returned empty output where JSON was expected.")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AnalyzerParseError(f"{tool} returned malformed JSON output.") from exc


def parse_bandit_output(
    raw: bytes,
    *,
    scan_id: str,
    workspace_root: Path,
    tool_version: str,
    registry: SecurityMappingRegistry,
) -> tuple[list[Finding], int, int]:
    """Parse Bandit JSON report. Returns `(accepted_findings, raw_count, rejected_count)`."""
    data = _load_json_bytes(raw, "bandit")
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise AnalyzerParseError("bandit JSON is missing expected 'results' array.")

    accepted: list[Finding] = []
    rejected = 0
    results = data["results"]

    for item in results:
        if not isinstance(item, dict):
            rejected += 1
            continue
        rule_id = str(item.get("test_id") or "").strip()
        filename = str(item.get("filename") or "").strip()
        line_no = item.get("line_number")
        line_range_raw = item.get("line_range")
        issue_text = str(item.get("issue_text") or "").strip()

        if not rule_id or not filename or not isinstance(line_no, int) or line_no < 1 or not issue_text:
            rejected += 1
            continue

        line_end = line_no
        if isinstance(line_range_raw, list) and line_range_raw and all(isinstance(x, int) for x in line_range_raw):
            line_end = max(line_range_raw)

        verified = normalize_and_verify_location(workspace_root, filename, line_no, line_end)
        if verified is None:
            rejected += 1
            continue
        rel_path, start, end, disk_snippet = verified

        cwe_obj = item.get("issue_cwe")
        bandit_cwe = (
            f"CWE-{cwe_obj['id']}"
            if isinstance(cwe_obj, dict) and isinstance(cwe_obj.get("id"), int)
            else None
        )
        # Prefer AEGIS versioned rule registry when explicitly mapped; fall back to Bandit CWE
        mapping = registry.lookup(tool="bandit", rule_id=rule_id, explicit_cwe=None)
        if mapping.cwe_id is None and bandit_cwe is not None:
            mapping = registry.lookup(tool="bandit", rule_id=rule_id, explicit_cwe=bandit_cwe)

        sev = _BANDIT_SEV.get(str(item.get("issue_severity") or "").upper(), Severity.MEDIUM)
        conf = _BANDIT_CONF.get(str(item.get("issue_confidence") or "").upper(), Confidence.MEDIUM)
        if rule_id in {"B101", "B403", "B404"}:
            nature = FindingNature.INFORMATIONAL
        elif conf == Confidence.HIGH and rule_id in {"B102", "B201", "B301", "B303", "B307", "B324", "B501", "B506"}:
            nature = FindingNature.CONFIRMED
        else:
            nature = FindingNature.POTENTIAL

        sanitized = redact_evidence(disk_snippet)
        fp = compute_fingerprint(
            file_path=rel_path,
            line_start=start,
            line_end=end,
            cwe_id=mapping.cwe_id,
            rule_id=rule_id,
            sanitized_evidence=sanitized,
        )

        accepted.append(
            Finding(
                finding_id=_make_finding_id(scan_id, fp),
                scan_id=scan_id,
                agent=AgentName.SECURITY,
                title=f"Bandit {rule_id}: {issue_text}"[:240],
                description=issue_text,
                severity=sev,
                confidence=conf,
                finding_nature=nature,
                file_path=rel_path,
                line_range=LineRange(start=start, end=end),
                evidence=sanitized,
                evidence_verified=True,
                detection_tool="bandit",
                detection_tool_version=tool_version,
                rule_id=rule_id,
                fingerprint=fp,
                provenance=[ToolProvenance(tool="bandit", version=tool_version, rule_id=rule_id)],
                cwe_id=mapping.cwe_id,
                owasp_category=mapping.owasp_category,
                mitre_attack=mapping.mitre_attack,
                classification_references=list(mapping.references),
                business_impact=mapping.business_impact,
                recommended_remediation=RecommendedRemediation(
                    summary=mapping.remediation_summary,
                    references=list(mapping.references),
                ),
                verification_status=VerificationStatus.UNVERIFIED,
            )
        )

    return accepted, len(results), rejected


def parse_gitleaks_output(
    raw: bytes,
    *,
    scan_id: str,
    workspace_root: Path,
    tool_version: str,
    registry: SecurityMappingRegistry,
) -> tuple[list[Finding], int, int]:
    """Parse Gitleaks JSON array (always redacts raw secrets before creating Findings)."""
    data = _load_json_bytes(raw, "gitleaks")
    if not isinstance(data, list):
        raise AnalyzerParseError("gitleaks JSON must be an array.")

    accepted: list[Finding] = []
    rejected = 0

    for item in data:
        if not isinstance(item, dict):
            rejected += 1
            continue
        rule_id = str(item.get("RuleID") or "").strip()
        file_path = str(item.get("File") or "").strip()
        start_line = item.get("StartLine")
        end_line = item.get("EndLine") or start_line
        description = str(item.get("Description") or f"Potential secret detected by rule {rule_id}").strip()
        raw_secret = str(item.get("Secret")) if item.get("Secret") is not None else None

        if not rule_id or not file_path or not isinstance(start_line, int) or start_line < 1:
            rejected += 1
            continue
        if not isinstance(end_line, int) or end_line < start_line:
            end_line = start_line

        verified = normalize_and_verify_location(workspace_root, file_path, start_line, end_line)
        if verified is None:
            rejected += 1
            continue
        rel_path, start, end, disk_snippet = verified

        # Always redact BOTH the reported secret and any regex-matched credential pattern
        sanitized = redact_evidence(disk_snippet, raw_secret=raw_secret)
        mapping = registry.lookup(tool="gitleaks", rule_id=rule_id, explicit_cwe="CWE-798")

        severity = Severity.HIGH if "private-key" not in rule_id and "stripe" not in rule_id and "aws" not in rule_id else Severity.CRITICAL
        fp = compute_fingerprint(
            file_path=rel_path,
            line_start=start,
            line_end=end,
            cwe_id=mapping.cwe_id,
            rule_id=rule_id,
            sanitized_evidence=sanitized,
        )

        accepted.append(
            Finding(
                finding_id=_make_finding_id(scan_id, fp),
                scan_id=scan_id,
                agent=AgentName.SECURITY,
                title=f"Secret exposure ({rule_id}): {description}"[:240],
                description=f"{description}. Raw secret material was redacted prior to storage.",
                severity=severity,
                confidence=Confidence.HIGH,
                finding_nature=FindingNature.CONFIRMED,
                file_path=rel_path,
                line_range=LineRange(start=start, end=end),
                evidence=sanitized,
                evidence_verified=True,
                detection_tool="gitleaks",
                detection_tool_version=tool_version,
                rule_id=rule_id,
                fingerprint=fp,
                provenance=[ToolProvenance(tool="gitleaks", version=tool_version, rule_id=rule_id)],
                cwe_id=mapping.cwe_id,
                owasp_category=mapping.owasp_category,
                mitre_attack=mapping.mitre_attack,
                classification_references=list(mapping.references),
                business_impact=mapping.business_impact,
                recommended_remediation=RecommendedRemediation(
                    summary=mapping.remediation_summary,
                    references=list(mapping.references),
                ),
                verification_status=VerificationStatus.UNVERIFIED,
            )
        )

    return accepted, len(data), rejected


def _normalize_semgrep_rule_id(check_id: str) -> str:
    """Strip host filesystem prefix Semgrep prepends to local `--config` rule IDs."""
    cleaned = check_id.strip()
    marker = ".aegis."
    if marker in cleaned:
        return "aegis." + cleaned.split(marker, 1)[1]
    if cleaned.startswith("aegis."):
        return cleaned
    return cleaned.rsplit(".", 1)[-1] if ("Users." in cleaned or "home." in cleaned) else cleaned


def parse_semgrep_output(
    raw: bytes,
    *,
    scan_id: str,
    workspace_root: Path,
    tool_version: str,
    registry: SecurityMappingRegistry,
) -> tuple[list[Finding], int, int]:
    """Parse Semgrep JSON output with strict schema and workspace-line verification."""
    data = _load_json_bytes(raw, "semgrep")
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise AnalyzerParseError("semgrep JSON is missing expected 'results' array.")

    accepted: list[Finding] = []
    rejected = 0
    results = data["results"]

    for item in results:
        if not isinstance(item, dict):
            rejected += 1
            continue
        rule_id = _normalize_semgrep_rule_id(str(item.get("check_id") or ""))
        file_path = str(item.get("path") or "").strip()
        start_obj = item.get("start")
        end_obj = item.get("end")
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        message = str(extra.get("message") or "").strip()

        if (
            not rule_id
            or not file_path
            or not isinstance(start_obj, dict)
            or not isinstance(start_obj.get("line"), int)
            or not message
        ):
            rejected += 1
            continue

        start_line = start_obj["line"]
        end_line = end_obj["line"] if isinstance(end_obj, dict) and isinstance(end_obj.get("line"), int) else start_line
        if end_line < start_line:
            end_line = start_line

        verified = normalize_and_verify_location(workspace_root, file_path, start_line, end_line)
        if verified is None:
            rejected += 1
            continue
        rel_path, start, end, disk_snippet = verified

        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        explicit_cwe = str(metadata.get("cwe")).strip() if metadata.get("cwe") else None
        if explicit_cwe and not explicit_cwe.upper().startswith("CWE-"):
            explicit_cwe = None
        mapping = registry.lookup(tool="semgrep", rule_id=rule_id, explicit_cwe=explicit_cwe)

        sev = _SEMGREP_SEV.get(str(extra.get("severity") or "").upper(), Severity.MEDIUM)
        conf = _CONF_MAP.get(str(metadata.get("confidence") or "").lower(), Confidence.MEDIUM)
        nature = _NATURE_MAP.get(str(metadata.get("nature") or "").lower(), FindingNature.POTENTIAL)

        sanitized = redact_evidence(disk_snippet)
        fp = compute_fingerprint(
            file_path=rel_path,
            line_start=start,
            line_end=end,
            cwe_id=mapping.cwe_id,
            rule_id=rule_id,
            sanitized_evidence=sanitized,
        )

        accepted.append(
            Finding(
                finding_id=_make_finding_id(scan_id, fp),
                scan_id=scan_id,
                agent=AgentName.SECURITY,
                title=f"{rule_id}: {message}"[:240],
                description=message,
                severity=sev,
                confidence=conf,
                finding_nature=nature,
                file_path=rel_path,
                line_range=LineRange(start=start, end=end),
                evidence=sanitized,
                evidence_verified=True,
                detection_tool="semgrep",
                detection_tool_version=tool_version,
                rule_id=rule_id,
                fingerprint=fp,
                provenance=[ToolProvenance(tool="semgrep", version=tool_version, rule_id=rule_id)],
                cwe_id=mapping.cwe_id,
                owasp_category=mapping.owasp_category,
                mitre_attack=mapping.mitre_attack,
                classification_references=list(mapping.references),
                business_impact=mapping.business_impact,
                recommended_remediation=RecommendedRemediation(
                    summary=mapping.remediation_summary,
                    references=list(mapping.references),
                ),
                verification_status=VerificationStatus.UNVERIFIED,
            )
        )

    return accepted, len(results), rejected
