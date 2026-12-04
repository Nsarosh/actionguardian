"""Finding model (ARCHITECTURE.md §3).

Every rule emits the same shape. The engine computes fingerprints; rules
never set them. Secret values are redacted before they enter a finding.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

# Patterns that look like real credential material (not mere references to
# `secrets.*`, which are names, not values). Matched values are redacted.
_SECRET_PATTERNS = (
    re.compile(r"(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}"),
    re.compile(r"\b[A-Za-z0-9_-]{32,}\b"),  # long high-entropy token-ish strings
    re.compile(r"(?i)(password|passwd|token|api[_-]?key)\s*[:=]\s*['\"]?[^\s'\";]{8,}"),
)


def redact_text(text: str) -> str:
    """Redact anything that looks like a secret *value* in ``text``.

    References such as ``${{ secrets.MY_TOKEN }}`` are names, not values, and
    are kept — they are the evidence. Only concrete credential-looking material
    is replaced with ``<redacted>``.
    """
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub("<redacted>", out)
    return out


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"

    @property
    def rank(self) -> int:
        return {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}[self.value]

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        return cls(str(value).lower())


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class Evidence:
    kind: str  # "expression" | "taint-hop" | "taint-source" | "taint-sink" | "config-value" | "reference" | ...
    text: str  # exact source text (redacted of secret values)
    location: "SourceRange"
    note: str = ""

    def __post_init__(self) -> None:
        redacted = redact_text(self.text)
        if redacted != self.text:
            object.__setattr__(self, "text", redacted)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    rule_name: str
    title: str
    severity: Severity
    confidence: Confidence
    path: str  # relative to scan root
    location: "SourceRange"
    evidence: tuple[Evidence, ...]
    explanation: str
    why_it_matters: str
    remediation: str
    secure_example: str
    references: tuple[str, ...]
    fingerprint: str = ""
    assumptions: tuple[str, ...] = ()
    fixable: bool = False
    suggested_fix: str = ""
    # Engine-managed bookkeeping (not set by rules):
    baseline_status: str = "new"  # new | unchanged | resolved | unverified
    suppression_reason: str = ""
    logical_location: str = ""

    def __post_init__(self) -> None:
        for name in ("title", "explanation", "why_it_matters", "remediation", "secure_example"):
            if not getattr(self, name):
                raise ValueError(f"Finding {self.rule_id}: {name} is mandatory and must not be empty")
        if not self.references:
            raise ValueError(f"Finding {self.rule_id}: references are mandatory")


# Imported lazily at the bottom to avoid a circular import: SourceRange lives
# in model.py, which does not import findings.py.
from actionguardian.model import SourceRange  # noqa: E402  (re-exported for typing)
