"""Human terminal report (ARCHITECTURE.md §7.1).

Grouped by file, then severity (Critical first), then line. Each finding:
severity badge, rule ID, title, ``path:line:column``, one-line explanation,
and the remediation's first line. ``--verbose`` prints the full remediation,
the secure example, the evidence chain, and references.

Colors only when stdout is a TTY (the caller decides and passes
``color=True``); plain text otherwise — never ANSI codes into a pipe.
"""
from __future__ import annotations

from actionguardian.reporters._common import (
    SEVERITY_ORDER,
    count_by_severity,
    severity_rank,
    severity_str,
    sort_findings,
)

_BADGES = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
}

_COLORS = {
    "critical": "\x1b[1;31m",  # bold red
    "high": "\x1b[31m",  # red
    "medium": "\x1b[33m",  # yellow
    "low": "\x1b[36m",  # cyan
    "informational": "\x1b[2m",  # dim
}
_RESET = "\x1b[0m"


def _badge(severity: str, color: bool) -> str:
    label = _BADGES.get(severity, severity.upper())
    if color and severity in _COLORS:
        return f"{_COLORS[severity]}[{label}]{_RESET}"
    return f"[{label}]"


def _first_line(text: str) -> str:
    return (text or "").strip().splitlines()[0] if (text or "").strip() else ""


def _finding_lines(finding, *, verbose: bool, color: bool) -> list[str]:
    sev = severity_str(getattr(finding, "severity", "informational"))
    loc = getattr(finding, "location", None)
    line = getattr(loc, "line", 0) if loc is not None else 0
    col = getattr(loc, "column", 0) if loc is not None else 0
    where = f"{getattr(finding, 'path', '')}:{line}:{col}"
    head = (
        f"{_badge(sev, color)} {getattr(finding, 'rule_id', '')} "
        f"{getattr(finding, 'rule_name', '')} — {getattr(finding, 'title', '')}"
    )
    lines = [head, f"  {where}"]
    explanation = (getattr(finding, "explanation", "") or "").strip()
    if explanation:
        lines.append(f"  {explanation}" if verbose else f"  {_first_line(explanation)}")
    remediation = (getattr(finding, "remediation", "") or "").strip()
    if remediation:
        if verbose:
            lines.append("  Fix:")
            lines.extend(f"    {l}" for l in remediation.splitlines())
        else:
            lines.append(f"  Fix: {_first_line(remediation)}")
    if verbose:
        evidence = getattr(finding, "evidence", ()) or ()
        if evidence:
            lines.append("  Evidence:")
            for ev in evidence:
                eloc = getattr(ev, "location", None)
                eline = getattr(eloc, "line", 0) if eloc is not None else 0
                note = getattr(ev, "note", "") or ""
                lines.append(
                    f"    [{getattr(ev, 'kind', '')}] {getattr(ev, 'text', '')} "
                    f"({getattr(finding, 'path', '')}:{eline})"
                    + (f" — {note}" if note else "")
                )
        secure = (getattr(finding, "secure_example", "") or "").strip()
        if secure:
            lines.append("  Secure example:")
            lines.extend(f"    {l}" for l in secure.splitlines())
        refs = getattr(finding, "references", ()) or ()
        if refs:
            lines.append("  References: " + ", ".join(refs))
        assumptions = getattr(finding, "assumptions", ()) or ()
        if assumptions:
            lines.append("  Assumptions: " + "; ".join(assumptions))
        confidence = getattr(finding, "confidence", "")
        if confidence:
            lines.append(f"  Confidence: {severity_str(confidence)}")
    return lines


def summary_lines(result, *, fail_on: str, baseline_info=None, config_note: str | None = None) -> list[str]:
    """The summary footer: counts, suppressed, baseline status, fail-on."""
    findings = list(getattr(result, "findings", ()) or ())
    suppressed = list(getattr(result, "suppressed", ()) or ())
    diagnostics = list(getattr(result, "diagnostics", ()) or ())
    stats = getattr(result, "stats", None)
    files_scanned = getattr(stats, "files_scanned", None) if stats is not None else None
    counts = count_by_severity(findings)
    parts = ", ".join(f"{counts[s]} {s}" for s in SEVERITY_ORDER if counts[s])
    lines = [""]
    if files_scanned is not None:
        lines.append(f"Scanned {files_scanned} file(s); {len(findings)} finding(s) ({parts or 'none'})")
    else:
        lines.append(f"{len(findings)} finding(s) ({parts or 'none'})")
    if suppressed:
        lines.append(f"Suppressed: {len(suppressed)} finding(s) (listed below, not deleted)")
    if diagnostics:
        lines.append(f"Diagnostics: {len(diagnostics)} (parse/other non-finding notes)")
    if baseline_info:
        lines.append(
            "Baseline: "
            + ", ".join(
                f"{baseline_info.get(k, 0)} {k}"
                for k in ("new", "unchanged", "resolved", "unverified")
            )
        )
    if config_note:
        lines.append(config_note)
    lines.append(f"Fail-on threshold: {fail_on}")
    return lines


def render_terminal(result, *, verbose: bool = False, color: bool = False,
                    quiet: bool = False, fail_on: str = "high",
                    baseline_info=None, config_note: str | None = None) -> str:
    """Render a ScanResult as human terminal text."""
    findings = sort_findings(getattr(result, "findings", ()) or ())
    suppressed = sort_findings(getattr(result, "suppressed", ()) or ())
    diagnostics = list(getattr(result, "diagnostics", ()) or ())

    if quiet:
        counts = count_by_severity(findings)
        parts = ", ".join(f"{counts[s]} {s}" for s in SEVERITY_ORDER if counts[s])
        return f"actionguardian: {len(findings)} finding(s) ({parts or 'none'}) — fail-on {fail_on}\n"

    lines: list[str] = []
    if config_note:
        lines.append(config_note)
    if not findings and not diagnostics and not suppressed:
        lines.append("No findings. Workflows look clean under the enabled rules.")
        lines.append("(A clean scan does not prove a workflow safe — see SECURITY.md.)")
    # Group by file, severity (Critical first), then line.
    by_file: dict[str, list] = {}
    for f in findings:
        by_file.setdefault(getattr(f, "path", ""), []).append(f)
    for path in sorted(by_file):
        lines.append("")
        lines.append(f"{path}")
        group = sorted(by_file[path], key=lambda f: (severity_rank(getattr(f, "severity", "")), getattr(getattr(f, "location", None), "line", 0) if getattr(f, "location", None) is not None else 0))
        for f in group:
            lines.extend(_finding_lines(f, verbose=verbose, color=color))
    if diagnostics:
        lines.append("")
        lines.append("Diagnostics:")
        for d in diagnostics:
            lines.append(
                f"  [{severity_str(getattr(d, 'severity', 'informational')).upper()}] "
                f"{getattr(d, 'rule_id', 'AG000')} {getattr(d, 'path', '')}:{getattr(d, 'line', 1)} "
                f"{getattr(d, 'message', '')}"
            )
    if suppressed:
        lines.append("")
        lines.append("Suppressed findings (kept, not deleted):")
        for f in suppressed:
            loc = getattr(f, "location", None)
            line = getattr(loc, "line", 0) if loc is not None else 0
            reason = getattr(f, "suppression_reason", "") or "(no reason recorded)"
            lines.append(
                f"  {getattr(f, 'rule_id', '')} {getattr(f, 'path', '')}:{line} — {reason}"
            )
    lines.extend(summary_lines(result, fail_on=fail_on, baseline_info=baseline_info, config_note=None))
    return "\n".join(lines) + "\n"
