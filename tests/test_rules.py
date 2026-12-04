"""Per-rule tests: every rule fires on its vulnerable fixture with the
catalog severity and an exact line, and does not fire on its clean fixture.
"""
from __future__ import annotations

import pytest

from conftest import fixture_text, marker_line, rule_findings, scan_fixture
from actionguardian.engine import scan_paths

# rule_id -> (vulnerable fixture, clean fixture, expected severity, marker text, expected count)
CASES = [
    ("AG001", "ag001_vuln.yml", "ag001_clean.yml", "high", "checkout@v4", 1),
    ("AG002", "ag002_vuln.yml", "ag002_clean.yml", "critical", "checkout@main", 1),
    ("AG003", "ag003_vuln.yml", "ag003_clean.yml", "high", "github.event.inputs.ref", 3),
    ("AG004", "ag004_vuln.yml", "ag004_clean.yml", "high", "write-all", 1),
    ("AG005", "ag005_vuln.yml", "ag005_clean.yml", "medium", None, 1),
    ("AG006", "ag006_vuln.yml", "ag006_clean.yml", "medium", "secrets: inherit", 1),
    ("AG007", "ag007_vuln.yml", "ag007_clean.yml", "critical", "pull_request.title", 1),
    ("AG008", "ag008_vuln.yml", "ag008_clean.yml", "high", "steps.pass.outputs.out", 1),
    ("AG009", "ag009_vuln.yml", "ag009_clean.yml", "high", "pull_request.body", 1),
    ("AG010", "ag010_vuln.yml", "ag010_clean.yml", "high", "secrets.MY_TOKEN", 1),
    ("AG011", "ag011_vuln.yml", "ag011_clean.yml", "high", "secrets.MY_TOKEN", 1),
    ("AG012", "ag012_vuln.yml", "ag012_clean.yml", "critical", "head.sha", 1),
    ("AG013", "ag013_vuln.yml", "ag013_clean.yml", "high", None, 1),
    ("AG014", "ag014_vuln.yml", "ag014_clean.yml", "high", "head_ref", 1),
    ("AG015", "ag015_vuln.yml", "ag015_clean.yml", "medium", "run-artifact", 1),
    ("AG016", "ag016_vuln.yml", "ag016_clean.yml", "high", "| bash", 2),
    ("AG017", "ag017_vuln.yml", "ag017_clean.yml", "medium", "self-hosted", 2),
    ("AG018", "ag018_vuln.yml", "ag018_clean.yml", "low", "node:20", 2),
]


@pytest.mark.parametrize("rule_id,vuln,clean,severity,marker,count", CASES)
def test_rule_fires_on_vulnerable_fixture(rule_id, vuln, clean, severity, marker, count):
    result = scan_fixture(vuln)
    found = rule_findings(result, rule_id)
    assert len(found) == count, (
        f"{rule_id} on {vuln}: expected {count}, got {len(found)}: "
        f"{[(f.location.line, f.title) for f in found]}")
    for f in found:
        assert f.severity.value == severity, f"{rule_id}: expected {severity}, got {f.severity.value}"
        assert f.explanation and f.why_it_matters and f.remediation
        assert f.secure_example and f.references
        assert f.fingerprint
        assert f.evidence, f"{rule_id}: finding must carry evidence"
    if marker is not None:
        expected_line = marker_line(fixture_text(vuln), marker)
        assert any(f.location.line == expected_line for f in found), (
            f"{rule_id}: expected a finding on line {expected_line}, got "
            f"{[f.location.line for f in found]}")


@pytest.mark.parametrize("rule_id,vuln,clean,severity,marker,count", CASES)
def test_rule_does_not_fire_on_clean_fixture(rule_id, vuln, clean, severity, marker, count):
    result = scan_fixture(clean)
    found = rule_findings(result, rule_id)
    assert found == [], (
        f"{rule_id} false positive on {clean}: "
        f"{[(f.location.line, f.title) for f in found]}")


def test_ag007_vs_ag008_dedup():
    # Direct interpolation => AG007 only (no AG008 anywhere in that file).
    direct = scan_fixture("ag007_vuln.yml")
    assert rule_findings(direct, "AG007") and not rule_findings(direct, "AG008")
    # Chained fixture: AG007 fires on the GITHUB_OUTPUT *write* line (a real
    # direct interpolation), AG008 owns the downstream *sink* line — and no
    # AG007 fires on that sink line. De-duplication is per sink, not per file.
    chained = scan_fixture("ag008_vuln.yml")
    ag008 = rule_findings(chained, "AG008")
    assert len(ag008) == 1
    sink_line = ag008[0].location.line
    assert not [f for f in rule_findings(chained, "AG007")
                if f.location.line == sink_line]


def test_ag012_suppresses_ag013_on_same_job():
    result = scan_fixture("ag012_vuln.yml")
    assert rule_findings(result, "AG012")
    assert not rule_findings(result, "AG013")


def test_ag008_evidence_chain_is_complete():
    result = scan_fixture("ag008_vuln.yml")
    found = rule_findings(result, "AG008")
    assert len(found) == 1
    kinds = [e.kind for e in found[0].evidence]
    assert kinds[0] == "taint-source" and kinds[-1] == "taint-sink"
    assert "taint-hop" in kinds


def test_ag001_sha_without_comment_is_low_note():
    text = """name: t
on: push
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
"""
    from actionguardian.engine import scan_text
    result = scan_text(text, path="t.yml")
    found = rule_findings(result, "AG001")
    assert len(found) == 1
    assert found[0].severity.value == "low"


def test_examples_vulnerable_and_clean():
    vuln = scan_paths(["examples/vulnerable.yml"])
    assert len(vuln.findings) >= 10
    assert {f.rule_id for f in vuln.findings} >= {"AG001", "AG002", "AG004", "AG007", "AG012"}
    clean = scan_paths(["examples/clean.yml"])
    assert len(clean.findings) == 0
    assert len(clean.diagnostics) == 0


def test_secure_examples_are_valid_yaml():
    import yaml
    # Direct check: scan each vulnerable fixture and validate every finding's
    # secure_example parses as YAML.
    for rule_id, vuln, *_ in CASES:
        result = scan_fixture(vuln)
        for f in rule_findings(result, rule_id):
            yaml.safe_load(f.secure_example)  # raises on invalid YAML
