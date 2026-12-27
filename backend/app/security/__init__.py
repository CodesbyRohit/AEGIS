"""Real evidence-driven Security Agent (Milestone M3-A)."""

from .agent import SUPPORTED_CODE_LANGUAGES, SecurityAgent
from .deduplication import compute_fingerprint, deduplicate_findings
from .mappings import SecurityMappingRegistry
from .redaction import redact_evidence
from .verification import normalize_and_verify_location

__all__ = [
    "SUPPORTED_CODE_LANGUAGES",
    "SecurityAgent",
    "SecurityMappingRegistry",
    "compute_fingerprint",
    "deduplicate_findings",
    "normalize_and_verify_location",
    "redact_evidence",
]
