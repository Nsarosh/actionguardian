"""S3 tests: CLI wiring, config validation, reporters, autofix.

These tests drive the S3 surface without the engine: findings are
lightweight stand-ins with the documented Finding shape (ARCH §3), so the
reporters are tested against the contract, not against S2's internals.
Engine-dependent paths (scan exit codes) are skipped while the engine is
absent and run once S2 lands it.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from actionguardian.cli import EXIT_INTERNAL, EXIT_OK, EXIT_USAGE, main
from actionguardian.config import (
    ConfigError,
    load_config_file,
    parse_config_dict,
)
from actionguardian.fix import apply_fixes, plan_fixes
from actionguardian.reporters import (
    build_json_report,
    build_sarif,
    render_terminal,
)

ENGINE_PRESENT = importlib.util.find_spec("actionguardian.engine") is not None


def _loc(path="w.yml", line=1, column=1, end_line=1, snippet=""):
    return SimpleNamespace(
        path=path, line=line, column=column, end_line=end_line, snippet=snippet)


def _finding(**over):
    base = dict(
        rule_id="AG007",
        rule_name="script-injection",
        title="Untrusted PR title interpolated into run block",
        severity="critical",
        confidence="high",
        path="w.yml",
        location=_loc(line=8, column=11, end_line=8),
        evidence=(
            SimpleNamespace(kind="expression",
                            text="${{ github.event.issue.title }}",
                            location=_loc(line=8), note=""),
        ),
        explanation="The PR title is attacker-controlled and lands in a shell.",
        why_it_matters="An attacker can open a PR and run code.",
        remediation="Move the value to env: and reference $VAR.",
        secure_example="env:\n  TITLE: ${{ github.event.pull_request.title }}\nrun: echo \"$TITLE\"",
        references=("https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions",),
        fingerprint="a" * 64,
        assumptions=(),
        fixable=False,
        suggested_fix="",
        baseline_status="new",
        suppression_reason="",
        logical_location="jobs.build.steps[0].run",
    )
    base.update(over)
    return SimpleNamespace(**base)


def _result(findings=(), suppressed=(), diagnostics=()):
    return SimpleNamespace(
        findings=tuple(findings),
        suppressed=tuple(suppressed),
        diagnostics=tuple(diagnostics),
        stats=SimpleNamespace(files_scanned=2, files_skipped=0, rules_run=18,
                              duration_ms=12),
    )


# ---------------------------------------------------------------------------
# version / init (work without the engine)
# ---------------------------------------------------------------------------

def test_version_terminal(capsys):
    assert main(["version"]) == EXIT_OK
    out = capsys.readouterr().out
    assert out.startswith("actionguardian 0.1.0\n")
    assert "Python" in out
    assert "Rules:" in out


def test_version_json(capsys):
    assert main(["version", "--format", "json"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "actionguardian"
    assert data["version"] == "0.1.0"
    assert data["python"].startswith("3.")


def test_init_writes_starter(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == EXIT_OK
    written = (tmp_path / "actionguardian.yml").read_text()
    assert "fail_on: high" in written
    # Refuses to overwrite without --force.
    assert main(["init"]) == EXIT_USAGE
    assert "already exists" in capsys.readouterr().err
    # --force overwrites.
    assert main(["init", "--force"]) == EXIT_OK


# ---------------------------------------------------------------------------
# config validation (ARCH §4.3: strict — unknown keys are errors)
# ---------------------------------------------------------------------------

def test_config_rejects_unknown_key():
    with pytest.raises(ConfigError, match="unknown key"):
        parse_config_dict({"bogus": 1}, "test.yml")


def test_config_rejects_bad_severity():
    with pytest.raises(ConfigError, match="fail_on"):
        parse_config_dict({"fail_on": "extreme"}, "test.yml")


def test_config_rejects_bad_rule_id_shape():
    with pytest.raises(ConfigError, match="invalid rule ID"):
        parse_config_dict({"disable": ["WS009"]}, "test.yml")


def test_config_rejects_unknown_rule_id_when_registry_known():
    with pytest.raises(ConfigError, match="unknown rule ID"):
        parse_config_dict({"disable": ["AG999"]}, "test.yml",
                          known_rule_ids={"AG001", "AG007"})


def test_config_suppression_requires_reason_and_expiry():
    with pytest.raises(ConfigError, match="reason"):
        parse_config_dict(
            {"suppressions": [{"rule": "AG005", "path": "w.yml",
                              "expires": "2027-01-01"}]}, "test.yml")


def test_example_config_loads():
    repo = Path(__file__).resolve().parent.parent
    config = load_config_file(repo / "examples" / "actionguardian.yml")
    assert config.fail_on == "high"
    assert config.severity == {"AG003": "medium"}


# ---------------------------------------------------------------------------
# reporters (ARCH §7)
# ---------------------------------------------------------------------------

def test_terminal_groups_by_file_and_severity(capsys):
    f1 = _finding(rule_id="AG018", severity="low", path="b.yml",
                  location=_loc(path="b.yml", line=3))
    f2 = _finding(path="a.yml", location=_loc(path="a.yml", line=8))
    text = render_terminal(_result([f1, f2]), fail_on="high")
    assert text.index("a.yml") < text.index("b.yml")
    assert "[CRITICAL] AG007" in text
    assert "[LOW] AG018" in text
    assert "Fail-on threshold: high" in text


def test_terminal_quiet_is_one_line():
    text = render_terminal(_result([_finding()]), quiet=True, fail_on="high")
    assert text.count("\n") == 1
    assert "1 finding(s)" in text


def test_terminal_no_color_by_default():
    text = render_terminal(_result([_finding()]), color=False)
    assert "\x1b[" not in text


def test_json_report_schema():
    report = build_json_report(_result([_finding()]), tool_version="0.1.0",
                               config_echo={"fail_on": "high"})
    assert report["schema_version"] == 1
    assert report["tool"] == "actionguardian"
    assert report["tool_version"] == "0.1.0"
    finding = report["findings"][0]
    assert finding["rule_id"] == "AG007"
    assert finding["severity"] == "critical"
    assert finding["fingerprint"] == "a" * 64
    assert finding["evidence"][0]["kind"] == "expression"
    assert report["config"]["fail_on"] == "high"
    assert report["stats"]["files_scanned"] == 2


def test_sarif_structure_and_taint_codeflow():
    taint = _finding(
        rule_id="AG008", rule_name="cross-step-taint", severity="critical",
        evidence=(
            SimpleNamespace(kind="taint-source",
                            text="${{ github.event.issue.title }}",
                            location=_loc(line=4), note="source"),
            SimpleNamespace(kind="taint-hop", text="env.TITLE",
                            location=_loc(line=6), note="via env"),
            SimpleNamespace(kind="taint-sink", text="run: echo $TITLE",
                            location=_loc(line=8), note="sink"),
        ),
    )
    doc = build_sarif(_result([taint]), tool_version="0.1.0")
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "ActionGuardian"
    assert run["tool"]["driver"]["rules"][0]["id"] == "AG008"
    result = run["results"][0]
    assert result["level"] == "error"
    assert result["partialFingerprints"]["actionguardian"] == "a" * 64
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 8
    # Taint chain surfaces as a codeFlow with one location per hop.
    assert len(result["codeFlows"][0]["threadFlows"][0]["locations"]) == 3


def test_sarif_level_mapping():
    doc = build_sarif(_result([
        _finding(rule_id="AG018", severity="low"),
        _finding(rule_id="AG005", severity="medium"),
    ]), tool_version="0.1.0")
    levels = {r["ruleId"]: r["level"] for r in doc["runs"][0]["results"]}
    assert levels == {"AG018": "note", "AG005": "warning"}


# ---------------------------------------------------------------------------
# autofix (ARCH §9) — allowlist (a) only
# ---------------------------------------------------------------------------

_WORKFLOW = """\
name: t
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: greet
        run: echo "${{ github.event.issue.title }}"
"""

_WORKFLOW_WITH_ENV = """\
name: t
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: greet
        env:
          FOO: bar
        run: echo "${{ github.event.issue.title }}"
"""


def _write(tmp_path, text, name="w.yml"):
    p = tmp_path / name
    p.write_text(text)
    return p


def _ag007_fixable(line):
    """A fixable AG007 finding whose evidence matches _WORKFLOW's expression."""
    loc = _loc(line=line, column=11, end_line=line)
    ev = SimpleNamespace(kind="expression",
                         text="${{ github.event.issue.title }}",
                         location=loc, note="")
    return _finding(path="w.yml", rule_id="AG007", fixable=True,
                    location=loc, evidence=(ev,))


def test_fix_single_expression(tmp_path):
    _write(tmp_path, _WORKFLOW)
    finding = _ag007_fixable(8)
    plans = plan_fixes([finding], tmp_path)
    assert len(plans) == 1
    assert plans[0].fixed_rules == ["AG007"]
    assert "TITLE: ${{ github.event.issue.title }}" in plans[0].diff()
    assert 'echo "$TITLE"' in plans[0].diff()
    apply_fixes(plans, tmp_path)
    fixed = yaml.safe_load((tmp_path / "w.yml").read_text())
    step = fixed["jobs"]["build"]["steps"][0]
    assert step["env"]["TITLE"] == "${{ github.event.issue.title }}"
    assert "$TITLE" in step["run"] and "${{" not in step["run"]
    # Idempotent: planning again over the fixed file finds nothing to fix.
    plans2 = plan_fixes([finding], tmp_path)
    assert plans2[0].new_lines == plans2[0].old_lines
    assert plans2[0].skipped  # line no longer has an expression


def test_fix_block_scalar_run(tmp_path):
    # Regression: the engine reports AG007 at the `run: |` key line, while
    # the expression lives on a later line inside the block.
    text = """\
name: t
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: greet
        run: |
          echo "${{ github.event.issue.title }}"
"""
    _write(tmp_path, text)
    finding = _ag007_fixable(8)
    plans = plan_fixes([finding], tmp_path)
    assert plans[0].fixed_rules == ["AG007"]
    apply_fixes(plans, tmp_path)
    fixed = yaml.safe_load((tmp_path / "w.yml").read_text())
    step = fixed["jobs"]["build"]["steps"][0]
    assert step["env"]["TITLE"] == "${{ github.event.issue.title }}"
    assert "$TITLE" in step["run"] and "${{" not in step["run"]


def test_fix_appends_to_existing_env(tmp_path):
    _write(tmp_path, _WORKFLOW_WITH_ENV)
    finding = _ag007_fixable(9)
    plans = plan_fixes([finding], tmp_path)
    assert plans[0].fixed_rules == ["AG007"]
    apply_fixes(plans, tmp_path)
    fixed = yaml.safe_load((tmp_path / "w.yml").read_text())
    step = fixed["jobs"]["build"]["steps"][0]
    assert step["env"] == {"FOO": "bar", "TITLE": "${{ github.event.issue.title }}"}
    assert "$TITLE" in step["run"]


def test_fix_refuses_multi_expression_line(tmp_path):
    text = _WORKFLOW.replace(
        'echo "${{ github.event.issue.title }}"',
        'echo "${{ github.event.issue.title }} ${{ github.event.issue.number }}"')
    _write(tmp_path, text)
    finding = _ag007_fixable(8)
    plans = plan_fixes([finding], tmp_path)
    assert plans[0].fixed_rules == []
    assert plans[0].new_lines == plans[0].old_lines
    assert "2 expressions" in plans[0].skipped[0].reason


def test_fix_refuses_pinning(tmp_path):
    _write(tmp_path, _WORKFLOW)
    finding = _finding(path="w.yml", rule_id="AG001", fixable=False,
                       location=_loc(line=7, column=11, end_line=7))
    plans = plan_fixes([finding], tmp_path)
    assert plans[0].fixed_rules == []
    assert "pinact" in plans[0].skipped[0].reason


# ---------------------------------------------------------------------------
# Integration with the real engine (skipped until S2 lands it)
# ---------------------------------------------------------------------------

REPO = Path(__file__).resolve().parent.parent


@pytest.mark.skipif(not ENGINE_PRESENT, reason="engine not landed yet")
def test_scan_vulnerable_exits_1(capsys):
    assert main(["scan", str(REPO / "examples" / "vulnerable.yml")]) == 1
    out = capsys.readouterr().out
    assert "AG007" in out
    assert "AG012" in out
    assert "Fail-on threshold: high" in out


@pytest.mark.skipif(not ENGINE_PRESENT, reason="engine not landed yet")
def test_scan_clean_exits_0(capsys):
    assert main(["scan", str(REPO / "examples" / "clean.yml")]) == EXIT_OK
    assert "No findings" in capsys.readouterr().out


@pytest.mark.skipif(not ENGINE_PRESENT, reason="engine not landed yet")
def test_scan_vulnerable_json(capsys):
    assert main(["scan", str(REPO / "examples" / "vulnerable.yml"),
                 "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["schema_version"] == 1
    assert report["findings"]
    assert {f["rule_id"] for f in report["findings"]} >= {"AG001", "AG007"}


@pytest.mark.skipif(not ENGINE_PRESENT, reason="engine not landed yet")
def test_rules_lists_18(capsys):
    assert main(["rules"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "18 rule(s)" in out
    assert "AG001" in out and "AG018" in out


@pytest.mark.skipif(not ENGINE_PRESENT, reason="engine not landed yet")
def test_baseline_new_only(tmp_path):
    base = tmp_path / "baseline.json"
    vuln = str(REPO / "examples" / "vulnerable.yml")
    assert main(["scan", vuln, "--format", "json", "--output", str(base)]) == 1
    assert base.exists()
    # Nothing new vs. the baseline just taken: --new-only passes.
    assert main(["scan", vuln, "--baseline", str(base), "--new-only"]) == EXIT_OK


# ---------------------------------------------------------------------------
# CLI wiring without the engine
# ---------------------------------------------------------------------------

def test_scan_without_engine_exits_3(tmp_path, capsys):
    if ENGINE_PRESENT:
        pytest.skip("engine is present; this test covers the no-engine state")
    wf = tmp_path / "w.yml"
    wf.write_text(_WORKFLOW)
    assert main(["scan", str(wf)]) == EXIT_INTERNAL
    assert "engine" in capsys.readouterr().err


def test_rules_without_engine_exits_3(capsys):
    if ENGINE_PRESENT:
        pytest.skip("engine is present; this test covers the no-engine state")
    assert main(["rules"]) == EXIT_INTERNAL


def test_bad_flag_exits_2():
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--fail-on", "bogus"])
    assert exc.value.code == 2


def test_module_entry_point():
    import runpy
    import actionguardian
    assert actionguardian.__version__ == "0.1.0"
    assert runpy.run_module("actionguardian", run_name="__not_main__") is not None


def test_python_m_actionguardian(capsys):
    # `python -m actionguardian version` must work (ARCH §8).
    import subprocess
    proc = subprocess.run(
        [sys.executable, "-m", "actionguardian", "version"],
        capture_output=True, text=True, cwd=str(Path.cwd()),
    )
    assert proc.returncode == 0
    assert proc.stdout.startswith("actionguardian 0.1.0\n")
