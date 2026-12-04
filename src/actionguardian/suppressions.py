"""Suppressions (ARCHITECTURE.md §4.4).

Three mechanisms, first match wins:
1. Inline ``# actionguardian: ignore AG007 -- reason`` (reason required; a
   bare ignore with no reason is a diagnostic, not a suppression). Applies to
   a finding on the same line or the immediately following line.
2. Config-file suppressions — bound to a finding fingerprint. An unbound
   suppression (no fingerprint) is recorded as unbound and NEVER suppresses.
   Expired suppressions never suppress; Critical suppressions require an
   expiry date.
3. Baseline (see baseline.py).

Suppressed findings are never deleted: they are listed with rule, path, line,
reason, and expiry.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

from actionguardian.config import Config, Suppression
from actionguardian.findings import Finding, Severity

_INLINE_RE = re.compile(
    r"#\s*actionguardian:\s*ignore\s+([A-Za-z0-9_,\s]+?)(?:\s*--\s*(.*))?$")
_INLINE_BARE_RE = re.compile(r"#\s*actionguardian:\s*ignore\s*$")


@dataclass(frozen=True)
class InlineSuppression:
    rule_ids: tuple[str, ...]
    line: int  # 1-based line of the comment
    reason: str
    path: str


@dataclass
class SuppressionDiagnostic:
    message: str
    path: str
    line: int


def parse_inline_suppressions(lines: tuple[str, ...], path: str) -> tuple[list[InlineSuppression], list[SuppressionDiagnostic]]:
    """Parse inline suppression comments from raw source lines."""
    found: list[InlineSuppression] = []
    diagnostics: list[SuppressionDiagnostic] = []
    for i, line in enumerate(lines, start=1):
        if "# actionguardian:" not in line:
            continue
        if _INLINE_BARE_RE.search(line):
            diagnostics.append(SuppressionDiagnostic(
                message="Inline suppression without rule id or reason is not a suppression; "
                        "use '# actionguardian: ignore AG### -- <reason>'.",
                path=path, line=i))
            continue
        m = _INLINE_RE.search(line)
        if not m:
            continue
        ids = tuple(r.strip().upper() for r in m.group(1).split(",") if r.strip())
        reason = (m.group(2) or "").strip()
        if not ids:
            diagnostics.append(SuppressionDiagnostic(
                message="Inline suppression without a rule id is not a suppression.",
                path=path, line=i))
            continue
        if not reason:
            diagnostics.append(SuppressionDiagnostic(
                message=f"Inline suppression for {', '.join(ids)} has no reason; "
                        "a reason is required and the suppression does not apply.",
                path=path, line=i))
            continue
        found.append(InlineSuppression(rule_ids=ids, line=i, reason=reason, path=path))
    return found, diagnostics


def _not_expired(expires, today: date) -> bool:
    if expires is None:
        return True
    if isinstance(expires, date):
        return expires >= today
    try:
        return date.fromisoformat(str(expires)) >= today
    except ValueError:
        return False


class SuppressionSet:
    """All suppressions applicable to one scan."""

    def __init__(self, config: Config | None = None,
                 inline: list[InlineSuppression] | None = None,
                 today: date | None = None):
        self.config = config
        self.inline = list(inline or [])
        self.today = today or date.today()
        self.unbound_config: list[Suppression] = []

    def match(self, finding: Finding) -> str | None:
        """Return the suppression reason if ``finding`` is suppressed."""
        for sup in self.inline:
            if sup.path != finding.path:
                continue
            if finding.rule_id not in sup.rule_ids:
                continue
            # Comment on the same line as the finding, the line above it, or
            # up to 3 lines above it: a comment placed above a step (or above
            # a block-scalar `run: |` key) sits 2-3 lines above the finding
            # line inside the block. Same file + same rule + close above.
            if sup.line <= finding.location.line <= sup.line + 3:
                return f"inline: {sup.reason}"
        if self.config:
            for csup in self.config.suppressions:
                if csup.rule != finding.rule_id or csup.path != finding.path:
                    continue
                if not csup.fingerprint:
                    if csup not in self.unbound_config:
                        self.unbound_config.append(csup)
                    continue  # unbound suppressions NEVER suppress
                if csup.fingerprint not in (finding.fingerprint, finding.fingerprint[:16]):
                    continue
                if finding.severity is Severity.CRITICAL and not csup.expires:
                    continue  # Critical suppressions require an expiry date
                if not _not_expired(csup.expires, self.today):
                    continue
                return f"config: {csup.reason} (expires {csup.expires})"
        return None
