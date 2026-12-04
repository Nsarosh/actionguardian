"""Shared helpers for reporters.

Reporters are written against the documented Finding model
(ARCHITECTURE.md §3) but access fields defensively (``getattr`` with
defaults) so they keep working if the engine adds fields, and so tests can
drive them with lightweight stand-ins.
"""
from __future__ import annotations

import enum

SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")


def severity_str(value) -> str:
    """Normalize a Severity enum / string to its lowercase name."""
    if isinstance(value, enum.Enum):
        value = value.value
    return str(value).lower()


def severity_rank(value) -> int:
    try:
        return SEVERITY_ORDER.index(severity_str(value))
    except ValueError:
        return len(SEVERITY_ORDER)


def at_or_above(severity, threshold: str) -> bool:
    """True if ``severity`` is at least as severe as ``threshold``."""
    if threshold == "never":
        return False
    order = {name: len(SEVERITY_ORDER) - i for i, name in enumerate(SEVERITY_ORDER)}
    return order.get(severity_str(severity), 0) >= order.get(threshold.lower(), 0)


def finding_sort_key(finding):
    loc = getattr(finding, "location", None)
    return (
        getattr(finding, "path", ""),
        getattr(loc, "line", 0) if loc is not None else 0,
        getattr(loc, "column", 0) if loc is not None else 0,
        getattr(finding, "rule_id", ""),
    )


def sort_findings(findings):
    return sorted(findings, key=finding_sort_key)


def location_dict(location) -> dict:
    """Serialize a SourceRange to the JSON shape (ARCH §7.2)."""
    if location is None:
        return {"path": "", "line": 0, "column": 0, "end_line": 0, "snippet": ""}
    return {
        "path": getattr(location, "path", ""),
        "line": getattr(location, "line", 0),
        "column": getattr(location, "column", 0),
        "end_line": getattr(location, "end_line", 0),
        "snippet": getattr(location, "snippet", ""),
    }


def evidence_dict(evidence) -> dict:
    return {
        "kind": getattr(evidence, "kind", ""),
        "text": getattr(evidence, "text", ""),
        "location": location_dict(getattr(evidence, "location", None)),
        "note": getattr(evidence, "note", ""),
    }


def finding_dict(finding) -> dict:
    """Serialize one Finding to the JSON-report shape (ARCH §7.2)."""
    return {
        "rule_id": getattr(finding, "rule_id", ""),
        "rule_name": getattr(finding, "rule_name", ""),
        "title": getattr(finding, "title", ""),
        "severity": severity_str(getattr(finding, "severity", "informational")),
        "confidence": severity_str(getattr(finding, "confidence", "medium")),
        "path": getattr(finding, "path", ""),
        "location": location_dict(getattr(finding, "location", None)),
        "evidence": [evidence_dict(e) for e in getattr(finding, "evidence", ()) or ()],
        "explanation": getattr(finding, "explanation", ""),
        "why_it_matters": getattr(finding, "why_it_matters", ""),
        "remediation": getattr(finding, "remediation", ""),
        "secure_example": getattr(finding, "secure_example", ""),
        "references": list(getattr(finding, "references", ()) or ()),
        "fingerprint": getattr(finding, "fingerprint", ""),
        "assumptions": list(getattr(finding, "assumptions", ()) or ()),
        "fixable": bool(getattr(finding, "fixable", False)),
        "suggested_fix": getattr(finding, "suggested_fix", ""),
        "baseline_status": getattr(finding, "baseline_status", "new"),
        "suppression_reason": getattr(finding, "suppression_reason", ""),
        "logical_location": getattr(finding, "logical_location", ""),
    }


def diagnostic_dict(diagnostic) -> dict:
    return {
        "rule_id": getattr(diagnostic, "rule_id", "AG000"),
        "message": getattr(diagnostic, "message", ""),
        "path": getattr(diagnostic, "path", ""),
        "line": getattr(diagnostic, "line", 1),
        "column": getattr(diagnostic, "column", 1),
        "severity": severity_str(getattr(diagnostic, "severity", "informational")),
    }


def stats_dict(stats) -> dict:
    """Serialize ScanStats defensively — unknown engine fields are carried over."""
    if stats is None:
        return {}
    if isinstance(stats, dict):
        return dict(stats)
    out: dict = {}
    for name in (
        "files_scanned", "files_skipped", "rules_run", "duration_ms",
        "findings", "suppressed", "diagnostics",
    ):
        if hasattr(stats, name):
            out[name] = getattr(stats, name)
    # Any other public attributes the engine added: carry them verbatim.
    if hasattr(stats, "__dict__"):
        for key, value in vars(stats).items():
            if not key.startswith("_") and key not in out:
                try:
                    out[key] = value
                except Exception:
                    pass
    return out


def count_by_severity(findings) -> dict[str, int]:
    counts = {name: 0 for name in SEVERITY_ORDER}
    for f in findings:
        counts[severity_str(getattr(f, "severity", "informational"))] = (
            counts.get(severity_str(getattr(f, "severity", "informational")), 0) + 1
        )
    return counts
