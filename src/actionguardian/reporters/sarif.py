"""SARIF 2.1.0 report (ARCHITECTURE.md §7.3).

One ``run`` per scan; ``tool.driver.name`` ``ActionGuardian``; ``rules[]``
built from the registry; each finding ⇒ one ``result`` with level mapping
(error Critical/High, warning Medium, note Low/Informational),
``partialFingerprints``, and ``codeFlows`` for taint findings (evidence chains
with two or more hops). Suppressed findings are included with a SARIF
``suppressions`` entry and ``properties.suppressed: true`` — never deleted.
"""
from __future__ import annotations

import json

from actionguardian.reporters._common import (
    severity_str,
    sort_findings,
)

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
# Public repository URL, used as the SARIF driver informationUri.
# (Stage 9 audit, 2026-12-04, omitted it because the repository did not
# exist yet and the URL 404d; restored 2026-12-04 once the public
# repository was created at this URL.)
PROJECT_URL = "https://github.com/Nsarosh/actionguardian"
# Rule-level helpUri falls back to nothing when a rule has no references
# (all shipped rules have references, so helpUri is normally present).

_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
}


def _rule_entry(rule_id: str, name: str, title: str, description: str,
                severity: str, references) -> dict:
    entry = {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": title or name},
        "fullDescription": {"text": description or title or name},
        "defaultConfiguration": {"level": _LEVEL.get(severity, "warning")},
        "properties": {
            "severity": severity,
            "references": list(references),
        },
    }
    if references:
        entry["helpUri"] = references[0]
    return entry


def _region(location) -> tuple[dict, bool]:
    """SARIF region + whether the location is exact.

    Missing-property findings (no usable line) get startLine 1 with
    regionExact false; every real location is exact.
    """
    line = getattr(location, "line", 0) if location is not None else 0
    column = getattr(location, "column", 0) if location is not None else 0
    end_line = getattr(location, "end_line", 0) if location is not None else 0
    if line and line >= 1:
        region = {"startLine": line}
        if column and column >= 1:
            region["startColumn"] = column
        if end_line and end_line >= line:
            region["endLine"] = end_line
        return region, True
    return {"startLine": 1}, False


def _result(finding, *, suppressed: bool = False) -> dict:
    sev = severity_str(getattr(finding, "severity", "informational"))
    explanation = (getattr(finding, "explanation", "") or "").strip()
    message = getattr(finding, "title", "") or getattr(finding, "rule_id", "")
    if explanation:
        message = f"{message} — {explanation.splitlines()[0]}"
    region, _exact = _region(getattr(finding, "location", None))
    physical = {
        "artifactLocation": {"uri": getattr(finding, "path", "")},
        "region": region,
    }
    result: dict = {
        "ruleId": getattr(finding, "rule_id", ""),
        "level": _LEVEL.get(sev, "warning"),
        "message": {"text": message},
        "locations": [{"physicalLocation": physical}],
        "properties": {
            "confidence": severity_str(getattr(finding, "confidence", "medium")),
            "remediation": getattr(finding, "remediation", ""),
            "secureExample": getattr(finding, "secure_example", ""),
            "references": list(getattr(finding, "references", ()) or ()),
            "suppressed": suppressed,
            "suppressionReason": getattr(finding, "suppression_reason", ""),
            "baselineStatus": getattr(finding, "baseline_status", "new"),
            "fingerprint": getattr(finding, "fingerprint", ""),
        },
    }
    fingerprint = getattr(finding, "fingerprint", "")
    if fingerprint:
        result["partialFingerprints"] = {"actionguardian": fingerprint}
    if suppressed:
        result["suppressions"] = [{
            "kind": "inSource",
            "justification": getattr(finding, "suppression_reason", "") or "suppressed",
        }]
    # Taint findings: evidence chain (>= 2 hops) as a codeFlow.
    evidence = list(getattr(finding, "evidence", ()) or ())
    if len(evidence) >= 2:
        flow_locations = []
        for ev in evidence:
            ev_region, _ = _region(getattr(ev, "location", None))
            flow_locations.append({
                "location": {
                    "physicalLocation": {
                        "artifactLocation": {"uri": getattr(finding, "path", "")},
                        "region": ev_region,
                    },
                    "message": {"text": f"[{getattr(ev, 'kind', '')}] {getattr(ev, 'text', '')}"},
                }
            })
        result["codeFlows"] = [{
            "threadFlows": [{
                "locations": flow_locations,
                "message": {"text": "Taint flow: " + " → ".join(
                    getattr(ev, "kind", "") for ev in evidence
                )},
            }]
        }]
    return result


def build_sarif(result, *, tool_version: str, rules=None) -> dict:
    """Build the SARIF 2.1.0 document dict from a ScanResult.

    ``rules`` is an iterable of rule metadata objects/dicts (id, name, title,
    description, default_severity, references) — normally the engine registry.
    When omitted, rule entries are derived from the findings themselves.
    """
    findings = sort_findings(getattr(result, "findings", ()) or ())
    suppressed = sort_findings(getattr(result, "suppressed", ()) or ())

    rule_entries: dict[str, dict] = {}
    if rules:
        for r in rules:
            if isinstance(r, dict):
                rid, name = r.get("id", ""), r.get("name", "")
                title = r.get("title", "") or r.get("description", "")
                desc = r.get("description", "") or title
                sev = str(r.get("default_severity", r.get("severity", "medium"))).lower()
                refs = r.get("references", ())
            else:
                meta = getattr(r, "metadata", r)
                rid = getattr(meta, "id", "")
                name = getattr(meta, "name", "")
                title = getattr(meta, "title", "")
                desc = getattr(meta, "description", "") or title
                sev = severity_str(getattr(meta, "default_severity", "medium"))
                refs = getattr(meta, "references", ())
            if rid:
                rule_entries[rid] = _rule_entry(rid, name, title, desc, sev, refs)
    for f in list(findings) + list(suppressed):
        rid = getattr(f, "rule_id", "")
        if rid and rid not in rule_entries:
            rule_entries[rid] = _rule_entry(
                rid, getattr(f, "rule_name", ""), getattr(f, "title", ""),
                getattr(f, "explanation", ""),
                severity_str(getattr(f, "severity", "medium")),
                getattr(f, "references", ()),
            )

    results = [_result(f) for f in findings]
    results += [_result(f, suppressed=True) for f in suppressed]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ActionGuardian",
                    "version": tool_version,
                    "informationUri": PROJECT_URL,
                    "rules": [rule_entries[k] for k in sorted(rule_entries)],
                }
            },
            "results": results,
        }],
    }


def render_sarif(result, *, tool_version: str, rules=None) -> str:
    """Render the SARIF 2.1.0 document as text (deterministic bytes)."""
    return json.dumps(
        build_sarif(result, tool_version=tool_version, rules=rules), indent=2
    ) + "\n"
