"""Engine tests: determinism, suppressions, baselines, config, discovery."""
from __future__ import annotations

import json
import pathlib

import pytest

from actionguardian.config import Config, ConfigError, load_config_file
from actionguardian.engine import scan_paths, scan_text
from actionguardian.reporters.json_report import render_json_report

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "workflows"


def test_determinism_two_runs_byte_identical():
    a = scan_paths(["examples/vulnerable.yml"])
    b = scan_paths(["examples/vulnerable.yml"])
    ja = render_json_report(a, tool_version="0.1.0")
    jb = render_json_report(b, tool_version="0.1.0")
    # duration_ms in stats legitimately varies run to run; everything else
    # (findings, order, fingerprints) must be byte-identical.
    import re as _re
    norm = lambda t: _re.sub(r'"duration_ms": \d+', '"duration_ms": 0', t)
    assert norm(ja) == norm(jb)
    # Fingerprints stable across runs.
    assert [f.fingerprint for f in a.findings] == [f.fingerprint for f in b.findings]


def test_fingerprint_survives_line_move():
    from conftest import fixture_text
    text = fixture_text("ag007_vuln.yml")
    moved = "# a comment line\n" + text
    a = scan_text(text, path="t.yml")
    b = scan_text(moved, path="t.yml")
    fa = [f for f in a.findings if f.rule_id == "AG007"][0]
    fb = [f for f in b.findings if f.rule_id == "AG007"][0]
    assert fa.fingerprint == fb.fingerprint
    assert fb.location.line == fa.location.line + 1


def test_malformed_yaml_does_not_stop_scan(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text("on: [push,\n  bad: : :\n", encoding="utf-8")
    good = tmp_path / "good.yml"
    good.write_text((FIXTURES / "ag001_vuln.yml").read_text(), encoding="utf-8")
    result = scan_paths([str(tmp_path)])
    assert any(d.rule_id == "AG000" for d in result.diagnostics)
    assert any(f.rule_id == "AG001" for f in result.findings)


def test_inline_suppression_with_reason():
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      # actionguardian: ignore AG007 -- title is allowlisted upstream
      - run: |
          echo "${{ github.event.pull_request.title }}"
"""
    result = scan_text(text, path="t.yml")
    assert [f for f in result.findings if f.rule_id == "AG007"] == []
    assert len(result.suppressed) == 1
    assert "allowlisted upstream" in result.suppressed[0].suppression_reason


def test_inline_suppression_without_reason_does_not_suppress():
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      # actionguardian: ignore AG007
      - run: |
          echo "${{ github.event.pull_request.title }}"
"""
    result = scan_text(text, path="t.yml")
    assert any(f.rule_id == "AG007" for f in result.findings)
    assert any("no reason" in d.message for d in result.diagnostics)


def test_config_severity_override_and_disable(tmp_path):
    cfg_path = tmp_path / "actionguardian.yml"
    cfg_path.write_text("version: 1\nseverity:\n  AG001: low\ndisable:\n  - AG007\n", encoding="utf-8")
    cfg = load_config_file(str(cfg_path), known_rule_ids={"AG001", "AG007"})
    assert cfg.severity["AG001"] == "low"
    assert "AG007" in cfg.disable
    result = scan_paths([str(FIXTURES / "ag007_vuln.yml")], config=cfg)
    assert not [f for f in result.findings if f.rule_id == "AG007"]


def test_config_unknown_key_is_error(tmp_path):
    cfg_path = tmp_path / "actionguardian.yml"
    cfg_path.write_text("version: 1\nbogus_key: 1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown key"):
        load_config_file(str(cfg_path))


def test_config_suppression_requires_fingerprint(tmp_path):
    # An unbound config suppression NEVER suppresses (ARCH §4.4).
    from conftest import fixture_text
    text = fixture_text("ag007_vuln.yml")
    result = scan_text(text, path="t.yml")
    fp = [f for f in result.findings if f.rule_id == "AG007"][0].fingerprint
    cfg = Config(suppressions=())
    # No fingerprint binding available via the frozen Config in this test's
    # scope without a Suppression object; build one with an empty fingerprint.
    from actionguardian.config import Suppression
    import datetime as dt
    unbound = Config(suppressions=(Suppression(
        rule="AG007", path="t.yml", reason="reviewed", expires=dt.date(2027, 1, 1),
        fingerprint=""),))
    result2 = scan_text(text, path="t.yml", config=unbound)
    assert any(f.rule_id == "AG007" for f in result2.findings)
    bound = Config(suppressions=(Suppression(
        rule="AG007", path="t.yml", reason="reviewed", expires=dt.date(2027, 1, 1),
        fingerprint=fp),))
    result3 = scan_text(text, path="t.yml", config=bound)
    assert not [f for f in result3.findings if f.rule_id == "AG007"]
    assert [f for f in result3.suppressed if f.rule_id == "AG007"]


def test_config_suppression_expired_does_not_suppress():
    from conftest import fixture_text
    from actionguardian.config import Suppression
    import datetime as dt
    text = fixture_text("ag007_vuln.yml")
    result = scan_text(text, path="t.yml")
    fp = [f for f in result.findings if f.rule_id == "AG007"][0].fingerprint
    expired = Config(suppressions=(Suppression(
        rule="AG007", path="t.yml", reason="old", expires=dt.date(2020, 1, 1),
        fingerprint=fp),))
    result2 = scan_text(text, path="t.yml", config=expired)
    assert any(f.rule_id == "AG007" for f in result2.findings)


def test_baseline_new_unchanged_resolved_unverified(tmp_path):
    from actionguardian.baseline import Baseline
    # Baseline from a scan of the vulnerable example.
    first = scan_paths(["examples/vulnerable.yml"])
    report = json.loads(render_json_report(first, tool_version="0.1.0"))
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(report), encoding="utf-8")
    # Same input again: all unchanged.
    second = scan_paths(["examples/vulnerable.yml"], baseline_path=str(baseline_path))
    assert all(f.baseline_status == "unchanged" for f in second.findings)
    assert second.baseline_info["unchanged"] == len(second.findings)
    # Scan a different file: baseline findings are unresolved vs unverified.
    baseline = Baseline.load(str(baseline_path))
    statuses = baseline.resolved_and_unverified(set(), {"examples/clean.yml"})
    assert statuses and all(s == "unverified" for s in statuses.values())
    statuses2 = baseline.resolved_and_unverified(set(), {"examples/vulnerable.yml"})
    assert statuses2 and all(s == "resolved" for s in statuses2.values())


def test_enable_allowlist_mode():
    cfg = Config(enable=("AG001",))
    result = scan_paths(["examples/vulnerable.yml"], config=cfg)
    assert {f.rule_id for f in result.findings} == {"AG001"}


def test_scan_result_stats():
    result = scan_paths(["examples/vulnerable.yml"])
    assert result.stats.files_scanned == 1
    assert result.stats.rules_run == 18
    assert result.stats.findings == len(result.findings)
