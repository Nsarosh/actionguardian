"""Fingerprint + finding-model tests (ARCHITECTURE.md §3)."""
from __future__ import annotations

import pytest

from actionguardian.findings import Confidence, Evidence, Finding, Severity, redact_text
from actionguardian.fingerprints import compute_fingerprint, display_fingerprint
from actionguardian.model import SourceRange


def _loc(line=1):
    return SourceRange(path="w.yml", line=line, column=1, end_line=line, snippet="x")


def test_fingerprint_stable_and_structural():
    a = compute_fingerprint("w.yml", "AG007", "jobs.b.steps[0].run", "${{ github.event.issue.title }}")
    b = compute_fingerprint("w.yml", "AG007", "jobs.b.steps[0].run", "${{ github.event.issue.title }}")
    assert a == b
    assert display_fingerprint(a) == a[:16]
    # Evidence change => new fingerprint.
    c = compute_fingerprint("w.yml", "AG007", "jobs.b.steps[0].run", "${{ github.event.issue.body }}")
    assert c != a
    # Path change => new fingerprint; line number is NOT part of it.
    d = compute_fingerprint("other.yml", "AG007", "jobs.b.steps[0].run", "${{ github.event.issue.title }}")
    assert d != a


def test_finding_requires_mandatory_fields():
    with pytest.raises(ValueError):
        Finding(rule_id="AG007", rule_name="x", title="", severity=Severity.HIGH,
                confidence=Confidence.HIGH, path="w.yml", location=_loc(),
                evidence=(), explanation="e", why_it_matters="w",
                remediation="r", secure_example="s", references=("https://example.com",))
    with pytest.raises(ValueError):
        Finding(rule_id="AG007", rule_name="x", title="t", severity=Severity.HIGH,
                confidence=Confidence.HIGH, path="w.yml", location=_loc(),
                evidence=(), explanation="e", why_it_matters="w",
                remediation="r", secure_example="s", references=())


def test_secret_values_redacted_in_evidence():
    text = 'run: echo "ghp_abcdefghij1234567890ABCDEFGH"'
    assert "<redacted>" in redact_text(text)
    ev = Evidence(kind="expression", text=text, location=_loc())
    assert "ghp_" not in ev.text
    # A secrets.* *reference* is a name, not a value, and is kept.
    ref = 'run: echo "${{ secrets.MY_TOKEN }}"'
    assert "secrets.MY_TOKEN" in redact_text(ref)


def test_severity_ranking():
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank
    assert Severity.from_str("HIGH") is Severity.HIGH
