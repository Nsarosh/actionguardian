"""Baselines (ARCHITECTURE.md §5.3).

A baseline is a JSON file produced by a previous scan (the JSON report
itself is the baseline format). Comparison is by fingerprint:

- ``new`` — fingerprint not in the baseline.
- ``unchanged`` — fingerprint in the baseline and the source file scanned.
- ``resolved`` — in the baseline, absent now, and its source file WAS scanned.
- ``unverified`` — in the baseline, but its source file was NOT scanned in
  this run (a missing file is never reported as "resolved").
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from actionguardian.findings import Finding


@dataclass
class Baseline:
    fingerprints: dict[str, dict] = field(default_factory=dict)  # fingerprint -> entry

    @classmethod
    def from_json_report(cls, data: dict) -> "Baseline":
        entries = {}
        for finding in data.get("findings", []):
            fp = finding.get("fingerprint")
            if fp:
                entries[fp] = finding
        for finding in data.get("suppressed", []):
            fp = finding.get("fingerprint")
            if fp:
                entries.setdefault(fp, finding)
        return cls(fingerprints=entries)

    @classmethod
    def load(cls, path: str) -> "Baseline":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_json_report(json.load(fh))

    def compare(self, findings: list[Finding], scanned_paths: set[str]) -> dict[str, str]:
        """Map fingerprint -> status for current findings, plus resolved/unverified.

        Returns ``{"<fingerprint>": "new"|"unchanged", ...}`` for current
        findings, and ``resolved``/``unverified`` entries are available via
        :meth:`resolved_and_unverified`.
        """
        result: dict[str, str] = {}
        for finding in findings:
            result[finding.fingerprint] = (
                "unchanged" if finding.fingerprint in self.fingerprints else "new")
        return result

    def resolved_and_unverified(self, current_fingerprints: set[str],
                                scanned_paths: set[str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for fp, entry in self.fingerprints.items():
            if fp in current_fingerprints:
                continue
            entry_path = entry.get("path", "")
            out[fp] = "resolved" if entry_path in scanned_paths else "unverified"
        return out
