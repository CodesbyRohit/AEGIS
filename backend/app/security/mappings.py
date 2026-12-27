"""Versioned CWE, OWASP Top 10 (2021), and optional MITRE ATT&CK mapping registry."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from ..findings.models import MitreAttackMapping

_DEFAULT_REGISTRY_PATH = Path(__file__).parent / "rules" / "mappings.json"


@dataclass(frozen=True)
class ClassificationMapping:
    cwe_id: str | None
    owasp_category: str | None
    mitre_attack: MitreAttackMapping | None
    business_impact: str
    remediation_summary: str
    references: tuple[str, ...]


class SecurityMappingRegistry:
    """Authoritative, versioned mapping registry that never forces invalid mappings."""

    def __init__(self, registry_path: Path = _DEFAULT_REGISTRY_PATH) -> None:
        raw = json.loads(registry_path.read_text(encoding="utf-8"))
        self.version: str = raw["version"]
        self._by_cwe: dict[str, dict] = raw.get("by_cwe", {})
        self._by_tool_rule: dict[str, str] = raw.get("by_tool_rule", {})

    def lookup(
        self,
        *,
        tool: str,
        rule_id: str,
        explicit_cwe: str | None = None,
    ) -> ClassificationMapping:
        cwe = explicit_cwe.upper() if explicit_cwe else self._by_tool_rule.get(f"{tool}:{rule_id}")
        entry = self._by_cwe.get(cwe) if cwe else None

        if entry is None:
            # Honestly leave unmapped when no authoritative registry entry exists
            return ClassificationMapping(
                cwe_id=cwe,
                owasp_category=None,
                mitre_attack=None,
                business_impact=(
                    "A static security analyzer flagged this code pattern for review. "
                    "Impact depends on runtime exposure and surrounding controls."
                ),
                remediation_summary=(
                    "Review the flagged code location and apply language-appropriate "
                    "secure coding controls before deployment."
                ),
                references=(),
            )

        mitre_raw = entry.get("mitre_attack")
        mitre = MitreAttackMapping(**mitre_raw) if mitre_raw else None
        return ClassificationMapping(
            cwe_id=cwe,
            owasp_category=entry.get("owasp_category"),
            mitre_attack=mitre,
            business_impact=entry["business_impact"],
            remediation_summary=entry["remediation"],
            references=tuple(entry.get("references", [])),
        )
