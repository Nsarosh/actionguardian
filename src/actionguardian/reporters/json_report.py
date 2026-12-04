"""JSON report, schema v1 (ARCHITECTURE.md §7.2).

One JSON object: ``schema_version`` 1, ``tool`` ``actionguardian``,
``tool_version``, ``findings[]`` (full Finding fields), ``suppressed[]``,
``diagnostics[]``, ``stats``, ``config`` (effective config echo). Stable key
order (insertion order, deterministic), findings sorted. This JSON *is* the
baseline format (ARCHITECTURE.md §5.3).

NOTE (S2/S3 overlap): PLAN.md §1.1 step 9 lists ``reporters/json_report.py``
under S2. This module is written here because the CLI needs ``--format json``
now; it follows the §7.2 schema exactly. If S2 lands its own version, the two
must be reconciled — the schema must not fork.
"""
from __future__ import annotations

import json

from actionguardian.reporters._common import (
    diagnostic_dict,
    finding_dict,
    sort_findings,
    stats_dict,
)

SCHEMA_VERSION = 1


def build_json_report(result, *, tool_version: str, baseline_info=None,
                      config_echo: dict | None = None) -> dict:
    """Build the schema-v1 JSON report dict from a ScanResult."""
    findings = sort_findings(getattr(result, "findings", ()) or ())
    suppressed = sort_findings(getattr(result, "suppressed", ()) or ())
    diagnostics = list(getattr(result, "diagnostics", ()) or ())
    report: dict = {
        "schema_version": SCHEMA_VERSION,
        "tool": "actionguardian",
        "tool_version": tool_version,
        "findings": [finding_dict(f) for f in findings],
        "suppressed": [finding_dict(f) for f in suppressed],
        "diagnostics": [diagnostic_dict(d) for d in diagnostics],
        "stats": stats_dict(getattr(result, "stats", None)),
        "config": config_echo if config_echo is not None else {},
    }
    if baseline_info is not None:
        report["baseline"] = dict(baseline_info)
    return report


def render_json_report(result, *, tool_version: str, baseline_info=None,
                       config_echo: dict | None = None) -> str:
    """Render the schema-v1 JSON report as text (deterministic bytes)."""
    report = build_json_report(
        result, tool_version=tool_version, baseline_info=baseline_info,
        config_echo=config_echo,
    )
    return json.dumps(report, indent=2) + "\n"
