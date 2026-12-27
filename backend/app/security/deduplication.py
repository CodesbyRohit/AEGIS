"""Deterministic finding fingerprinting and multi-tool overlap deduplication."""

from __future__ import annotations

import hashlib

from ..findings.models import Confidence, Finding, FindingNature, Severity, ToolProvenance

_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
_CONFIDENCE_RANK = {
    Confidence.HIGH: 3,
    Confidence.MEDIUM: 2,
    Confidence.LOW: 1,
}
_NATURE_RANK = {
    FindingNature.CONFIRMED: 3,
    FindingNature.POTENTIAL: 2,
    FindingNature.INFORMATIONAL: 1,
}


_CWE_EQUIVALENCE_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"CWE-259", "CWE-798"}),  # Hardcoded password / credentials
    frozenset({"CWE-327", "CWE-328"}),  # Weak cryptographic hash / algorithm
    frozenset({"CWE-94", "CWE-95"}),    # Code / eval injection
)


def _canonical_cwe_family(cwe_id: str | None) -> str | None:
    if not cwe_id:
        return None
    upper = cwe_id.upper()
    for group in _CWE_EQUIVALENCE_GROUPS:
        if upper in group:
            return min(group)
    return upper


def compute_fingerprint(
    *,
    file_path: str,
    line_start: int,
    line_end: int,
    cwe_id: str | None,
    rule_id: str,
    sanitized_evidence: str,
) -> str:
    """Stable SHA-256 fingerprint across repeated scans of unchanged code."""
    family = _canonical_cwe_family(cwe_id)
    bucket = family if family else f"RULE:{rule_id}"
    canonical = f"{file_path}|{line_start}|{line_end}|{bucket}|{sanitized_evidence.strip()}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def _ranges_overlap(a: Finding, b: Finding) -> bool:
    return not (a.line_range.end < b.line_range.start or b.line_range.end < a.line_range.start)


def _same_vulnerability_class(a: Finding, b: Finding) -> bool:
    fam_a = _canonical_cwe_family(a.cwe_id)
    fam_b = _canonical_cwe_family(b.cwe_id)
    if fam_a and fam_b:
        return fam_a == fam_b
    return a.detection_tool == b.detection_tool and a.rule_id == b.rule_id


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Merge only truly overlapping findings of the SAME vulnerability class at the SAME location.

    - Preserves original tool provenance for every merged detector.
    - Never merges unrelated vulnerabilities in the same file.
    - Retains the highest-severity/highest-confidence primary metadata deterministically.
    """
    ordered = sorted(
        findings,
        key=lambda f: (
            f.file_path,
            f.line_range.start,
            f.line_range.end,
            f.cwe_id or "",
            -_SEVERITY_RANK[f.severity],
            -_CONFIDENCE_RANK[f.confidence],
            f.detection_tool,
            f.rule_id,
        ),
    )

    merged: list[Finding] = []
    for candidate in ordered:
        matched_idx: int | None = None
        for idx, existing in enumerate(merged):
            if (
                existing.file_path == candidate.file_path
                and _ranges_overlap(existing, candidate)
                and _same_vulnerability_class(existing, candidate)
            ):
                matched_idx = idx
                break

        if matched_idx is None:
            merged.append(candidate)
            continue

        existing = merged[matched_idx]
        # Combine provenance deterministically without duplicates
        seen_prov = {
            (p.tool, p.version, p.rule_id) for p in existing.provenance
        }
        combined_prov: list[ToolProvenance] = list(existing.provenance)
        for p in candidate.provenance:
            key = (p.tool, p.version, p.rule_id)
            if key not in seen_prov:
                combined_prov.append(p)
                seen_prov.add(key)

        combined_prov.sort(key=lambda p: (p.tool, p.rule_id))

        # Prefer higher severity/confidence/nature; keep union of classification references
        pick_candidate = (
            _SEVERITY_RANK[candidate.severity],
            _CONFIDENCE_RANK[candidate.confidence],
            _NATURE_RANK[candidate.finding_nature],
        ) > (
            _SEVERITY_RANK[existing.severity],
            _CONFIDENCE_RANK[existing.confidence],
            _NATURE_RANK[existing.finding_nature],
        )
        primary = candidate if pick_candidate else existing
        merged_refs = sorted(set(existing.classification_references) | set(candidate.classification_references))

        # Keep exact primary line range if disjoint? Already overlapping; expand slightly to cover full span
        merged[matched_idx] = primary.model_copy(
            update={
                "line_range": primary.line_range.model_copy(
                    update={
                        "start": min(existing.line_range.start, candidate.line_range.start),
                        "end": max(existing.line_range.end, candidate.line_range.end),
                    }
                ),
                "provenance": combined_prov,
                "classification_references": merged_refs,
            }
        )

    return merged
