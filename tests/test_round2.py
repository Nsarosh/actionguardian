"""Round 2 tests (TEST SERGEANT, 2026-12-04).

Covers the three S3-observed engine fixes (with regressions), the taint
job-scoping fix found while expanding coverage, and the thin areas: taint
chains across steps/jobs, suppression expiry/boundaries, baseline states,
autofix refusals, config validation errors, CLI exit codes, YAML parse
failures, determinism, offline behavior, per-rule false-positive edges,
secure-example hygiene, and SARIF schema validation.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import subprocess
import sys

import pytest
import yaml
from conftest import FIXTURES, fixture_text, rule_findings, scan_fixture

from actionguardian.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main
from actionguardian.config import (
    Config,
    ConfigError,
    Suppression,
    discover_config,
    load_config_file,
    parse_config_dict,
)
from actionguardian.engine import scan_paths, scan_text
from actionguardian.findings import Severity
from actionguardian.fix import apply_fixes, plan_fixes
from actionguardian.model import effective_permissions
from actionguardian.parser import parse_workflow_text
from actionguardian.reporters.json_report import render_json_report
from actionguardian.reporters.sarif import build_sarif
from actionguardian.reporters.terminal import render_terminal
from actionguardian.rules import REGISTRY

SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"
SARIF_SCHEMA = FIXTURES.parent / "sarif-2.1.0.json"


def _wf(body: str, on: str = "pull_request") -> str:
    return (f"name: t\non: {on}\npermissions: {{contents: read}}\n"
            f"jobs:\n  b:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n{body}")


# ---------------------------------------------------------------------------
# Fix (a): AG013 leg (b) uses each job's EFFECTIVE permissions.
# GitHub semantics: job-level permissions REPLACE workflow-level ones.
# ---------------------------------------------------------------------------

def test_ag013_job_narrowed_to_read_has_no_write_leg():
    # Fixture: pull_request_target + workflow contents:write, but the only
    # job narrows to contents:read. Leg (b) must not fire for that job.
    result = scan_fixture("ag013_narrowed.yml")
    assert rule_findings(result, "AG013") == []
    assert not result.findings


def test_ag013_write_all_workflow_job_narrows_to_read():
    text = """name: t
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: {contents: read}
    steps:
      - uses: actions/checkout@""" + SHA + """ # v4.2.2
      - run: echo hi
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG013") == []


def test_ag013_still_fires_when_the_job_itself_writes():
    # Same shape, but the job keeps the write scope: legs (a)+(b) => fires.
    text = """name: t
on: pull_request_target
permissions: {contents: read}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: {contents: write}
    steps:
      - uses: actions/checkout@""" + SHA + """ # v4.2.2
      - run: echo hi
"""
    found = rule_findings(scan_text(text, path="t.yml"), "AG013")
    assert len(found) == 1
    assert "write token" in found[0].title


def test_ag013_no_job_permissions_inherits_workflow_write():
    # No job-level block at all: the workflow-level write DOES govern.
    text = """name: t
on: pull_request_target
permissions: {contents: write}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@""" + SHA + """ # v4.2.2
      - run: echo hi
"""
    assert len(rule_findings(scan_text(text, path="t.yml"), "AG013")) == 1


def test_effective_permissions_helper():
    from actionguardian.parser import parse_workflow_text as _parse
    text = """name: t
on: push
permissions: {contents: write}
jobs:
  narrowed:
    runs-on: ubuntu-latest
    permissions: {contents: read}
    steps: []
  inherited:
    runs-on: ubuntu-latest
    steps: []
  writeall:
    runs-on: ubuntu-latest
    permissions: write-all
    steps: []
"""
    wf, _ = _parse(text, "t.yml")
    assert wf is not None
    assert effective_permissions(wf, wf.jobs["narrowed"]).scope_level("contents") == "read"
    assert not effective_permissions(wf, wf.jobs["narrowed"]).has_any_write()
    assert effective_permissions(wf, wf.jobs["inherited"]).scope_level("contents") == "write"
    assert effective_permissions(wf, wf.jobs["inherited"]).has_any_write()
    assert effective_permissions(wf, wf.jobs["writeall"]).is_write_all
    assert effective_permissions(wf, None).scope_level("contents") == "write"


def test_job_is_privileged_uses_effective_permissions():
    # Tainted cross-job flow into a downstream job that narrows to read:
    # High, not Critical — the workflow-level write does not privilege it.
    text = """name: t
on: pull_request
permissions: {contents: write}
jobs:
  up:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    outputs:
      title: ${{ steps.pass.outputs.out }}
    steps:
      - id: pass
        run: echo "out=${{ github.event.issue.title }}" >> "$GITHUB_OUTPUT"
  down:
    needs: up
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: {contents: read}
    steps:
      - run: echo "${{ needs.up.outputs.title }}"
"""
    found = rule_findings(scan_text(text, path="t.yml"), "AG008")
    assert len(found) == 1
    assert found[0].severity.value == "high"
    # Same flow, but the sink job itself holds the write scope: Critical.
    text2 = text.replace("    permissions: {contents: read}",
                         "    permissions: {contents: write}")
    found2 = rule_findings(scan_text(text2, path="t.yml"), "AG008")
    assert len(found2) == 1
    assert found2[0].severity.value == "critical"


# ---------------------------------------------------------------------------
# Fix (b): AG006(a) removed — the least-privilege pattern scans clean.
# ---------------------------------------------------------------------------

LEAST_PRIVILEGE = f"""name: t
on: pull_request
permissions: {{contents: read}}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: {{contents: read}}
    steps:
      - uses: actions/checkout@{SHA} # v4.2.2
      - run: echo hi
  release:
    runs-on: ubuntu-latest
    needs: build
    timeout-minutes: 5
    permissions: {{contents: write}}
    steps:
      - run: echo releasing
"""


def test_ag006_least_privilege_pattern_scans_clean():
    # A PR checkout plus a legitimate write scope in one job: zero findings.
    # (Before the fix, AG006(a) flagged the release job and its remediation
    # told the user to widen the workflow-level block — the AG013 shape.)
    result = scan_text(LEAST_PRIVILEGE, path="t.yml")
    assert not result.findings, [(f.rule_id, f.title) for f in result.findings]


def test_ag006_secrets_inherit_still_fires():
    result = scan_fixture("ag006_vuln.yml")
    found = rule_findings(result, "AG006")
    assert len(found) == 1
    assert found[0].severity.value == "medium"
    assert "secrets: inherit" in found[0].title


def test_ag006_named_secrets_do_not_fire():
    assert rule_findings(scan_fixture("ag006_clean.yml"), "AG006") == []


def test_ag006_metadata_matches_new_scope():
    meta = REGISTRY["AG006"].metadata
    assert "inherit" in meta.description
    assert "denies" not in meta.description


# ---------------------------------------------------------------------------
# Fix (c): AG001 accepts major-only `# v4` version comments.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("comment", ["# v4", "# v4.2", "# v4.2.2", "# 4.2.2", "# v10"])
def test_ag001_version_comment_forms_accepted(comment):
    text = f"""name: t
on: push
permissions: {{contents: read}}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@{SHA} {comment}
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG001") == []


def test_ag001_bare_sha_still_gets_low_note():
    text = f"""name: t
on: push
permissions: {{contents: read}}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@{SHA}
"""
    found = rule_findings(scan_text(text, path="t.yml"), "AG001")
    assert len(found) == 1
    assert found[0].severity.value == "low"


def test_ag001_major_only_comment_on_reusable_workflow_call():
    text = f"""name: t
on: push
permissions: {{contents: read}}
jobs:
  call:
    uses: owner/repo/.github/workflows/called.yml@{SHA} # v1
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG001") == []

# ---------------------------------------------------------------------------
# Taint: chains across steps/jobs, and job-scoped resolution.
# ARCH §6.2: "a job cannot receive taint from a job it does not need."
# ---------------------------------------------------------------------------

CROSS_JOB_UP = """  up:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    outputs:
      title: ${{ steps.pass.outputs.out }}
    steps:
      - id: pass
        run: echo "out=${{ github.event.issue.title }}" >> "$GITHUB_OUTPUT"
"""


def test_taint_no_flow_without_needs():
    # Downstream job reads needs.up.outputs.title but declares no needs: —
    # the flow must NOT form (the workflow is invalid on GitHub anyway).
    text = f"""name: t
on: pull_request
permissions: {{contents: read}}
jobs:
{CROSS_JOB_UP}  down:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "${{{{ needs.up.outputs.title }}}}"
"""
    result = scan_text(text, path="t.yml")
    assert rule_findings(result, "AG008") == []
    # The direct interpolation on the GITHUB_OUTPUT write line is still AG007.
    assert len(rule_findings(result, "AG007")) == 1


def test_taint_no_flow_when_needs_names_another_job():
    text = f"""name: t
on: pull_request
permissions: {{contents: read}}
jobs:
{CROSS_JOB_UP}  other:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo hi
  down:
    needs: other
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "${{{{ needs.up.outputs.title }}}}"
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG008") == []


def test_taint_step_output_id_collision_across_jobs():
    # Two jobs each have a step id `pass`; only job A's output is tainted.
    # Job B reading its OWN steps.pass.outputs.out must not inherit A's taint.
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - id: pass
        run: echo "out=${{ github.event.issue.title }}" >> "$GITHUB_OUTPUT"
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - id: pass
        run: echo "out=clean" >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.pass.outputs.out }}"
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG008") == []


def test_taint_env_var_scoped_to_its_job():
    # Job A's step env TITLE is tainted; job B reading ${{ env.TITLE }}
    # must not see it (env does not cross job boundaries).
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "got $TITLE"
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "${{ env.TITLE }}"
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG008") == []


def test_taint_three_hop_chain_end_to_end():
    # env -> GITHUB_OUTPUT -> job output -> needs -> downstream run.
    # The AG008 finding must carry the whole chain as evidence.
    text = """name: t
on: pull_request_target
permissions: {contents: write}
jobs:
  up:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    outputs:
      title: ${{ steps.pass.outputs.out }}
    steps:
      - id: pass
        env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "out=$TITLE" >> "$GITHUB_OUTPUT"
  down:
    needs: up
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "${{ needs.up.outputs.title }}"
"""
    result = scan_text(text, path="t.yml")
    found = rule_findings(result, "AG008")
    assert len(found) == 1
    f = found[0]
    assert f.severity.value == "critical"  # pull_request_target + write token
    kinds = [e.kind for e in f.evidence]
    assert kinds[0] == "taint-source" and kinds[-1] == "taint-sink"
    assert kinds.count("taint-hop") >= 3
    assert f.evidence[0].text == "${{ github.event.issue.title }}"
    assert "needs.up.outputs.title" in f.evidence[-1].text


def test_github_env_dollar_read_is_the_safe_pattern():
    # GITHUB_ENV write (direct interpolation => AG007 on that line) plus a
    # later step reading $TITLE: env indirection, NOT an AG008 flow — but
    # the data taint itself must still be recorded in the graph for the
    # LATER step (a GITHUB_ENV var persists to subsequent steps of the job).
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "TITLE=${{ github.event.issue.title }}" >> "$GITHUB_ENV"
      - run: echo "$TITLE"
"""
    result = scan_text(text, path="t.yml")
    assert len(rule_findings(result, "AG007")) == 1
    assert rule_findings(result, "AG008") == []
    from actionguardian.parser import parse_workflow_text as _parse
    from actionguardian.taint import build_taint_graph as _graph
    wf, _ = _parse(text, "t.yml")
    graph = _graph(wf)
    assert graph.tainted_env[("b", 1)].get("TITLE") is not None
    # ... but NOT for the writing step itself (GitHub only applies
    # GITHUB_ENV to subsequent steps).
    assert graph.tainted_env[("b", 0)].get("TITLE") is None


def test_github_env_to_github_output_chain():
    # The documented multi-step shape: step 0 writes tainted data to
    # GITHUB_ENV, step 1 copies it to GITHUB_OUTPUT, step 2 expands it —
    # AG008 must fire with the full chain.
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "TITLE=${{ github.event.issue.title }}" >> "$GITHUB_ENV"
      - id: s1
        run: echo "out=$TITLE" >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.s1.outputs.out }}"
"""
    result = scan_text(text, path="t.yml")
    found = rule_findings(result, "AG008")
    assert len(found) == 1
    kinds = [e.kind for e in found[0].evidence]
    assert kinds[0] == "taint-source" and kinds[-1] == "taint-sink"
    assert "taint-hop" in kinds


def test_github_env_same_step_use_is_not_a_flow():
    # $TITLE read in the SAME step that writes it to GITHUB_ENV: GitHub
    # only applies GITHUB_ENV to subsequent steps, so the value is empty
    # in this shell and no AG008 flow forms.
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - id: s1
        run: |
          echo "TITLE=${{ github.event.issue.title }}" >> "$GITHUB_ENV"
          echo "out=$TITLE" >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.s1.outputs.out }}"
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG008") == []


def test_secret_persists_through_github_env():
    # A secret written to GITHUB_ENV and printed by a later step is AG010.
    text = """name: t
on: push
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "TOKEN=${{ secrets.MY_TOKEN }}" >> "$GITHUB_ENV"
      - run: echo "$TOKEN"
"""
    found = rule_findings(scan_text(text, path="t.yml"), "AG010")
    # Two real exposures: (a) the secret interpolated into the write line
    # itself, and (b) the later step printing $TOKEN — (b) is the one that
    # proves GITHUB_ENV secret persistence (it needs secret_env for step 1).
    assert len(found) == 2
    assert any("$TOKEN" in f.title for f in found)
    assert any(f.location.line == 10 for f in found)


def test_allowlist_check_sanitizes_chained_flow():
    # An allowlist if: on the downstream job sanitizes the AG008 flow.
    text = f"""name: t
on: pull_request
permissions: {{contents: read}}
jobs:
{CROSS_JOB_UP}  down:
    needs: up
    runs-on: ubuntu-latest
    timeout-minutes: 5
    if: ${{{{ contains(fromJSON('["a", "b"]'), needs.up.outputs.title) }}}}
    steps:
      - run: echo "${{{{ needs.up.outputs.title }}}}"
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG008") == []


def test_taint_flow_does_not_cross_into_action_opaquely():
    # A tainted value passed as an action input is recorded as an
    # into-action edge, not a shell flow: no AG007/AG008 on the step.
    text = f"""name: t
on: pull_request
permissions: {{contents: read}}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/github-script@{SHA} # v7
        with:
          script: |
            console.log("title is fixed text")
"""
    result = scan_text(text, path="t.yml")
    assert rule_findings(result, "AG008") == []
    assert rule_findings(result, "AG009") == []

# ---------------------------------------------------------------------------
# Suppressions: boundaries, expiry, binding.
# ---------------------------------------------------------------------------

def test_inline_suppression_too_far_above_does_not_apply():
    # The comment sits 5 lines above the finding line (limit is 3).
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      # actionguardian: ignore AG007 -- title is allowlisted upstream
      - name: greet
        run: |
          echo "hello"
          echo "${{ github.event.pull_request.title }}"
"""
    result = scan_text(text, path="t.yml")
    assert len(rule_findings(result, "AG007")) == 1
    assert result.suppressed == ()


def test_inline_suppression_wrong_rule_does_not_apply():
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      # actionguardian: ignore AG010 -- wrong rule id
      - run: echo "${{ github.event.pull_request.title }}"
"""
    result = scan_text(text, path="t.yml")
    assert len(rule_findings(result, "AG007")) == 1
    assert result.suppressed == ()


def test_inline_suppression_multi_rule():
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      # actionguardian: ignore AG007, AG010 -- reviewed, both known
      - run: echo "${{ github.event.pull_request.title }} ${{ secrets.MY_TOKEN }}"
"""
    result = scan_text(text, path="t.yml")
    assert rule_findings(result, "AG007") == []
    assert rule_findings(result, "AG010") == []
    assert len(result.suppressed) == 2


def test_inline_suppression_trailing_on_same_line():
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "${{ github.event.pull_request.title }}" # actionguardian: ignore AG007 -- reviewed
"""
    result = scan_text(text, path="t.yml")
    assert rule_findings(result, "AG007") == []
    assert len(result.suppressed) == 1


def _ag007_fingerprint_and_text():
    text = fixture_text("ag007_vuln.yml")
    fp = next(f.fingerprint for f in scan_text(text, path="t.yml").findings
              if f.rule_id == "AG007")
    return text, fp


def test_config_suppression_expiry_today_suppresses():
    text, fp = _ag007_fingerprint_and_text()
    cfg = Config(suppressions=(Suppression(
        rule="AG007", path="t.yml", reason="r", expires=dt.date.today(),
        fingerprint=fp),))
    assert rule_findings(scan_text(text, path="t.yml", config=cfg), "AG007") == []


def test_config_suppression_wrong_fingerprint_never_suppresses():
    text, _fp = _ag007_fingerprint_and_text()
    cfg = Config(suppressions=(Suppression(
        rule="AG007", path="t.yml", reason="r", expires=dt.date(2027, 1, 1),
        fingerprint="0" * 64),))
    assert len(rule_findings(scan_text(text, path="t.yml", config=cfg), "AG007")) == 1


def test_config_suppression_wrong_path_never_suppresses():
    text, fp = _ag007_fingerprint_and_text()
    cfg = Config(suppressions=(Suppression(
        rule="AG007", path="other.yml", reason="r", expires=dt.date(2027, 1, 1),
        fingerprint=fp),))
    assert len(rule_findings(scan_text(text, path="t.yml", config=cfg), "AG007")) == 1


# ---------------------------------------------------------------------------
# Baselines: new / unchanged / resolved / unverified.
# ---------------------------------------------------------------------------

def test_baseline_new_finding_after_change(tmp_path):
    # Same relative path for both scans: fingerprints embed the path, so a
    # renamed file would make every finding "new".
    target = tmp_path / "vuln.yml"
    target.write_text(pathlib.Path("examples/vulnerable.yml").read_text(encoding="utf-8"),
                      encoding="utf-8")
    first = scan_paths([str(target)])
    report = json.loads(render_json_report(first, tool_version="0.1.0"))
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(report), encoding="utf-8")
    # Add one more finding: a second unpinned action, APPENDED after the
    # last step so no existing step index changes (fingerprints embed step
    # indices, so inserting a step mid-list renumbers later findings —
    # see test_baseline_step_insertion_renumbers).
    target.write_text(
        target.read_text(encoding="utf-8")
        + "      - uses: actions/setup-python@v5\n",
        encoding="utf-8")
    second = scan_paths([str(target)], baseline_path=str(baseline_path))
    assert second.baseline_info["new"] == 1
    assert second.baseline_info["unchanged"] == len(first.findings)
    assert all(f.baseline_status in ("new", "unchanged") for f in second.findings)
    assert len([f for f in second.findings if f.baseline_status == "new"]) == 1


def test_baseline_step_insertion_renumbers():
    # Documented behavior (ARCH §3.4 logical locations embed step indices):
    # inserting a step above existing findings renumbers them, so their
    # fingerprints change and the baseline reports them as new. Line moves
    # (comments) do NOT change fingerprints — see test_fingerprint_survives_line_move.
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        target = pathlib.Path(td) / "vuln.yml"
        target.write_text(pathlib.Path("examples/vulnerable.yml").read_text(encoding="utf-8"),
                          encoding="utf-8")
        first = scan_paths([str(target)])
        report = json.loads(render_json_report(first, tool_version="0.1.0"))
        baseline_path = pathlib.Path(td) / "baseline.json"
        baseline_path.write_text(json.dumps(report), encoding="utf-8")
        target.write_text(
            target.read_text(encoding="utf-8").replace(
                "      - uses: actions/setup-node@main",
                "      - uses: actions/setup-node@main\n"
                "      - uses: actions/setup-python@v5"),
            encoding="utf-8")
        second = scan_paths([str(target)], baseline_path=str(baseline_path))
        # The 4 findings before the insertion point are unchanged; the 7
        # after it (plus the 1 genuinely new AG001) are reported new.
        assert second.baseline_info["unchanged"] == 4
        assert second.baseline_info["new"] == 8


def test_baseline_invalid_json_is_diagnostic_not_crash(tmp_path):
    bad = tmp_path / "baseline.json"
    bad.write_text("{not json", encoding="utf-8")
    good = tmp_path / "w.yml"
    good.write_text(fixture_text("ag001_vuln.yml"), encoding="utf-8")
    result = scan_paths([str(good)], baseline_path=str(bad))
    assert any("Baseline could not be loaded" in d.message for d in result.diagnostics)
    assert [f.rule_id for f in result.findings] == ["AG001"]


def test_baseline_suppressed_finding_gets_status(tmp_path):
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      # actionguardian: ignore AG007 -- reviewed
      - run: echo "${{ github.event.pull_request.title }}"
"""
    wf = tmp_path / "t.yml"
    wf.write_text(text, encoding="utf-8")
    first = scan_paths([str(wf)])
    assert len(first.suppressed) == 1
    report = json.loads(render_json_report(first, tool_version="0.1.0"))
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(report), encoding="utf-8")
    second = scan_paths([str(wf)], baseline_path=str(baseline_path))
    assert len(second.suppressed) == 1
    assert second.suppressed[0].baseline_status == "unchanged"


# ---------------------------------------------------------------------------
# Autofix refusals (ARCH §9 allowlist boundaries).
# ---------------------------------------------------------------------------

def _fixable_ag007_workflow(tmp_path, run_line: str, extra_step_lines: str = ""):
    wf = tmp_path / "ci.yml"
    wf.write_text(
        "name: t\non: pull_request\npermissions: {contents: read}\njobs:\n"
        "  b:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n"
        f"      - uses: actions/checkout@{SHA} # v4.2.2\n"
        f"      - run: {run_line}\n{extra_step_lines}",
        encoding="utf-8")
    return wf


def test_fix_env_name_collision_renames(tmp_path):
    wf = tmp_path / "ci.yml"
    wf.write_text(
        "name: t\non: pull_request\npermissions: {contents: read}\njobs:\n"
        "  b:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n"
        "      - env:\n          TITLE: existing\n"
        '        run: echo "${{ github.event.issue.title }}"\n',
        encoding="utf-8")
    result = scan_paths([str(wf)])
    plans = plan_fixes(result.findings, root=str(tmp_path))
    assert len(plans) == 1 and plans[0].fixed_rules == ["AG007"]
    apply_fixes(plans, root=str(tmp_path))
    fixed = yaml.safe_load(wf.read_text(encoding="utf-8"))
    step = fixed["jobs"]["b"]["steps"][0]
    assert step["env"] == {"TITLE": "existing",
                           "TITLE_2": "${{ github.event.issue.title }}"}
    assert "$TITLE_2" in step["run"]


def test_fix_ag008_finding_is_not_fixable(tmp_path):
    wf = tmp_path / "ci.yml"
    wf.write_text(
        "name: t\non: pull_request\npermissions: {contents: read}\njobs:\n"
        "  b:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n"
        "      - id: pass\n"
        '        run: echo "out=${{ github.event.issue.title }}" >> "$GITHUB_OUTPUT"\n'
        '      - run: echo "${{ steps.pass.outputs.out }}"\n',
        encoding="utf-8")
    result = scan_paths([str(wf)])
    ag008 = [f for f in result.findings if f.rule_id == "AG008"]
    assert len(ag008) == 1 and not ag008[0].fixable
    plans = plan_fixes(result.findings, root=str(tmp_path))
    assert all("AG008" not in p.fixed_rules for p in plans)


def test_fix_multi_document_file_refused(tmp_path):
    wf = tmp_path / "ci.yml"
    wf.write_text(
        "name: t\non: pull_request\npermissions: {contents: read}\njobs:\n"
        "  b:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n"
        '      - run: echo "${{ github.event.issue.title }}"\n'
        "---\nfoo: bar\n",
        encoding="utf-8")
    result = scan_paths([str(wf)])
    assert any(f.rule_id == "AG007" for f in result.findings)
    before = wf.read_text(encoding="utf-8")
    plans = plan_fixes(result.findings, root=str(tmp_path))
    assert plans and plans[0].fixed_rules == []
    assert any("multi-document" in s.reason for s in plans[0].skipped)
    assert wf.read_text(encoding="utf-8") == before  # file untouched


def test_fix_missing_file_skipped_not_crash(tmp_path):
    # "gone.yml" is never written.
    result = scan_text(
        "name: t\non: pull_request\npermissions: {contents: read}\njobs:\n"
        "  b:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n"
        '      - run: echo "${{ github.event.issue.title }}"\n',
        path="gone.yml")
    ag007 = [f for f in result.findings if f.rule_id == "AG007"]
    assert len(ag007) == 1
    plans = plan_fixes(ag007, root=str(tmp_path))
    assert plans and plans[0].fixed_rules == []
    assert any("cannot read file" in s.reason for s in plans[0].skipped)


def test_fix_preserves_file_permissions(tmp_path):
    wf = _fixable_ag007_workflow(
        tmp_path, 'echo "${{ github.event.issue.title }}"')
    os.chmod(wf, 0o640)
    result = scan_paths([str(wf)])
    plans = plan_fixes(result.findings, root=str(tmp_path))
    apply_fixes(plans, root=str(tmp_path))
    assert plans[0].applied
    assert oct(wf.stat().st_mode & 0o777) == "0o640"

# ---------------------------------------------------------------------------
# Config validation: every error class in ARCH §4.3 fails fast.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("data,match", [
    ({"version": 2}, "unsupported config version"),
    ({"version": "1"}, "unsupported config version"),
    ({"fail_on": "extreme"}, "fail_on"),
    ({"fail_on": 3}, "fail_on"),
    ({"severity": {"AG001": "extreme"}}, "severity.AG001"),
    ({"severity": {"AG001": "low"}, "disable": ["AG001"], "enable": ["AG001"]},
     "both disable and enable"),
    ({"severity": "AG001"}, "severity must be a mapping"),
    ({"disable": "AG001"}, "must be a list of strings"),
    ({"disable": ["AG999"]}, "unknown rule ID"),
    ({"paths": {"bogus": []}}, "unknown paths key"),
    ({"paths": "nope"}, "paths must be a mapping"),
    ({"paths": {"include": "x.yml"}}, "must be a list of strings"),
    ({"suppressions": [{"rule": "AG005", "path": "w.yml", "reason": "r"}]},
     "missing required key 'expires'"),
    ({"suppressions": [{"rule": "AG005", "path": "w.yml", "reason": "r",
                        "expires": "not-a-date"}]}, "expires must be a YYYY-MM-DD"),
    ({"suppressions": [{"rule": "AG005", "path": "w.yml", "reason": "  ",
                        "expires": "2027-01-01"}]}, "reason is required"),
    ({"suppressions": [{"rule": "AG005", "path": "w.yml", "reason": "r",
                        "expires": "2027-01-01", "bogus": 1}]}, "unknown key"),
    ({"suppressions": "nope"}, "suppressions must be a list"),
    ({"baseline": 42}, "baseline must be a string"),
    ({"unknown_top": 1}, "unknown key"),
    (["not", "a", "mapping"], "top level must be a mapping"),
])
def test_config_validation_errors(data, match):
    with pytest.raises(ConfigError, match=match):
        parse_config_dict(data, "test.yml", known_rule_ids=set(REGISTRY))


def test_config_file_not_found(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config_file(tmp_path / "missing.yml")


def test_config_file_invalid_yaml(tmp_path):
    bad = tmp_path / "actionguardian.yml"
    bad.write_text("version: [1,\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config_file(bad)


def test_config_both_files_is_ambiguity_error(tmp_path):
    (tmp_path / "actionguardian.yml").write_text("version: 1\n", encoding="utf-8")
    (tmp_path / ".actionguardian.yml").write_text("version: 1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="both actionguardian.yml"):
        discover_config(tmp_path)


def test_config_discovery_finds_dotted_name(tmp_path):
    (tmp_path / ".actionguardian.yml").write_text("version: 1\nfail_on: low\n",
                                                  encoding="utf-8")
    found = discover_config(tmp_path)
    assert found is not None and found.endswith(".actionguardian.yml")
    assert load_config_file(found).fail_on == "low"


def test_config_discovery_none_when_absent(tmp_path):
    assert discover_config(tmp_path) is None


def test_config_exclude_glob(tmp_path):
    # NOTE: `paths.include` is NOT asserted here: discover_files applies a
    # fallback that keeps any explicitly-scanned .yml/.yaml file even when
    # it does not match include (that fallback is what makes `scan <file>`
    # work with the default .github/workflows/** include). Whether include
    # should restrict walked directories is an open design question for the
    # audit stage — exclude, by contrast, always applies.
    keep = tmp_path / "keep.yml"
    keep.write_text(fixture_text("ag001_vuln.yml"), encoding="utf-8")
    skip = tmp_path / "skip.yml"
    skip.write_text(fixture_text("ag002_vuln.yml"), encoding="utf-8")
    cfg = Config(exclude=("**/skip.yml",))
    result = scan_paths([str(tmp_path)], config=cfg)
    assert {f.rule_id for f in result.findings} == {"AG001"}


def test_config_severity_override_changes_finding(tmp_path):
    cfg = Config(severity={"AG001": "low"})
    result = scan_paths([str(FIXTURES / "ag001_vuln.yml")], config=cfg)
    found = rule_findings(result, "AG001")
    assert len(found) == 1 and found[0].severity.value == "low"
    assert result.config_echo.severity_overrides == {"AG001": "low"}

# ---------------------------------------------------------------------------
# CLI exit codes (ARCH §5.2) and command behavior, via main().
# ---------------------------------------------------------------------------

REPO = pathlib.Path(__file__).resolve().parent.parent
VULN = str(REPO / "examples" / "vulnerable.yml")
CLEAN = str(REPO / "examples" / "clean.yml")


def test_cli_scan_vulnerable_exits_1_clean_exits_0(capsys):
    assert main(["scan", VULN]) == EXIT_FINDINGS
    assert main(["scan", CLEAN]) == EXIT_OK
    assert "No findings" in capsys.readouterr().out


def test_cli_bare_path_defaults_to_scan(capsys):
    assert main([VULN]) == EXIT_FINDINGS
    assert main([CLEAN]) == EXIT_OK


def test_cli_check_matches_scan():
    assert main(["check", VULN]) == EXIT_FINDINGS
    assert main(["check", CLEAN]) == EXIT_OK


def test_cli_missing_path_exits_2(capsys):
    assert main(["scan", "/nonexistent/path.yml"]) == EXIT_USAGE
    assert "no such file" in capsys.readouterr().err


def test_cli_empty_directory_exits_2(tmp_path, capsys):
    assert main(["scan", str(tmp_path)]) == EXIT_USAGE
    assert "no workflow files found" in capsys.readouterr().err


def test_cli_fail_on_never_passes_vulnerable():
    assert main(["scan", VULN, "--fail-on", "never"]) == EXIT_OK


def test_cli_fail_on_low_vs_high(tmp_path):
    # A workflow whose only finding is the AG001 Low note.
    wf = tmp_path / "w.yml"
    wf.write_text(
        "name: t\non: push\npermissions: {contents: read}\njobs:\n"
        "  b:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n"
        f"      - uses: actions/checkout@{SHA}\n",
        encoding="utf-8")
    assert main(["scan", str(wf), "--fail-on", "low"]) == EXIT_FINDINGS
    assert main(["scan", str(wf), "--fail-on", "high"]) == EXIT_OK
    assert main(["scan", str(wf), "--fail-on", "informational"]) == EXIT_FINDINGS


def test_cli_rules_single_unknown_exits_2(capsys):
    assert main(["rules", "--rule", "AG999"]) == EXIT_USAGE
    assert "unknown rule" in capsys.readouterr().err


def test_cli_rules_single_ok(capsys):
    assert main(["rules", "--rule", "AG007"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "AG007" in out and "script-injection" in out


def test_cli_rules_json_lists_18(capsys):
    assert main(["rules", "--format", "json"]) == EXIT_OK
    rules = json.loads(capsys.readouterr().out)
    assert len(rules) == 18
    assert {r["id"] for r in rules} == {f"AG{i:03d}" for i in range(1, 19)}


def test_cli_new_only_without_baseline_exits_2(capsys):
    assert main(["scan", VULN, "--new-only"]) == EXIT_USAGE
    assert "--new-only requires --baseline" in capsys.readouterr().err


def test_cli_yes_without_fix_exits_2(capsys):
    assert main(["scan", VULN, "--yes"]) == EXIT_USAGE
    assert "--yes requires --fix" in capsys.readouterr().err


def test_cli_fix_without_yes_on_non_tty_exits_2(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    wf = _fixable_ag007_workflow(tmp_path, 'echo "${{ github.event.issue.title }}"')
    assert main(["scan", "ci.yml", "--fix"]) == EXIT_USAGE
    assert "--fix without --yes" in capsys.readouterr().err
    assert "${{ github.event.issue.title }}" in wf.read_text(encoding="utf-8")


def test_cli_dry_run_changes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    wf = _fixable_ag007_workflow(tmp_path, 'echo "${{ github.event.issue.title }}"')
    before = wf.read_text(encoding="utf-8")
    assert main(["scan", "ci.yml", "--dry-run"]) == EXIT_FINDINGS
    assert wf.read_text(encoding="utf-8") == before
    assert "Autofix preview" in capsys.readouterr().out


def test_cli_fix_yes_applies_and_rescans_clean(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    wf = _fixable_ag007_workflow(tmp_path, 'echo "${{ github.event.issue.title }}"')
    assert main(["scan", "ci.yml", "--fix", "--yes"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Autofix applied" in out
    assert "1 previous finding(s) gone, 0 new finding(s) appeared" in out
    assert 'echo "$TITLE"' in wf.read_text(encoding="utf-8")


def test_cli_sarif_format_exits_1_and_parses(capsys):
    assert main(["scan", VULN, "--format", "sarif"]) == EXIT_FINDINGS
    doc = json.loads(capsys.readouterr().out)
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) == 11


def test_cli_output_file(tmp_path, capsys):
    out = tmp_path / "report.json"
    assert main(["scan", VULN, "--format", "json", "--output", str(out)]) == EXIT_FINDINGS
    assert json.loads(out.read_text(encoding="utf-8"))["schema_version"] == 1
    assert "Wrote json report" in capsys.readouterr().out


def test_cli_quiet_is_one_line_and_verbose_is_full(capsys):
    assert main(["scan", VULN, "--quiet"]) == EXIT_FINDINGS
    quiet = capsys.readouterr().out
    assert quiet.count("\n") == 1
    assert main(["scan", VULN, "--verbose"]) == EXIT_FINDINGS
    verbose = capsys.readouterr().out
    assert "Evidence:" in verbose and "Secure example:" in verbose
    assert len(verbose) > len(quiet)


def test_cli_bad_config_exits_2(tmp_path, capsys):
    bad = tmp_path / "actionguardian.yml"
    bad.write_text("version: 1\nbogus_key: 1\n", encoding="utf-8")
    assert main(["scan", VULN, "--config", str(bad)]) == EXIT_USAGE
    assert "unknown key" in capsys.readouterr().err


def test_cli_version_json_counts_rules(capsys):
    assert main(["version", "--format", "json"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "actionguardian" and data["rules"] == 18


def test_cli_bad_flag_exits_2():
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--fail-on", "bogus"])
    assert exc.value.code == 2

# ---------------------------------------------------------------------------
# YAML parse failures: diagnostics, never crashes, scan continues.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("label,text,diag_match", [
    ("empty", "", "Empty file"),
    ("comments-only", "# just a comment\n", "Empty file"),
    ("list-top", "- a\n- b\n", "not a mapping"),
    ("tab-indent", "on: push\njobs:\n\tb:\n\t\truns-on: ubuntu-latest\n", "parse error"),
    ("multi-doc", "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n---\nfoo: bar\n",
     "Multi-document"),
    ("not-a-workflow", "foo: bar\nbaz: 1\n", "not a workflow"),
])
def test_parse_failures_are_diagnostics(label, text, diag_match):
    _wf, diags = parse_workflow_text(text, "t.yml")
    assert any(diag_match in d.message for d in diags), (label, diags)
    assert all(d.rule_id == "AG000" for d in diags)


def test_parse_broken_yaml_and_good_file_in_one_scan(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text("on: [push,\n  bad: : :\n", encoding="utf-8")
    good = tmp_path / "good.yml"
    good.write_text(fixture_text("ag001_vuln.yml"), encoding="utf-8")
    result = scan_paths([str(tmp_path)])
    assert any(d.rule_id == "AG000" for d in result.diagnostics)
    assert any(f.rule_id == "AG001" for f in result.findings)
    assert result.stats.files_scanned == 1


def test_workflow_dispatch_inputs_are_untrusted():
    text = """name: t
on: workflow_dispatch
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "${{ inputs.name }}"
"""
    found = rule_findings(scan_text(text, path="t.yml"), "AG007")
    assert len(found) == 1
    assert found[0].severity.value == "high"  # not fork-controllable


# ---------------------------------------------------------------------------
# Determinism: identical bytes across runs, all formats.
# ---------------------------------------------------------------------------

def test_determinism_sarif_and_terminal_bytes():
    a = scan_paths(["examples/vulnerable.yml"])
    b = scan_paths(["examples/vulnerable.yml"])
    sa = build_sarif(a, tool_version="0.1.0", rules=list(REGISTRY.values()))
    sb = build_sarif(b, tool_version="0.1.0", rules=list(REGISTRY.values()))
    import json as _json
    assert _json.dumps(sa, indent=2, sort_keys=True) == _json.dumps(sb, indent=2, sort_keys=True)
    assert render_terminal(a, fail_on="high") == render_terminal(b, fail_on="high")


def test_determinism_fingerprints_stable_across_scans():
    a = scan_paths(["examples/vulnerable.yml"])
    b = scan_paths(["examples/vulnerable.yml"])
    assert [f.fingerprint for f in a.findings] == [f.fingerprint for f in b.findings]
    assert len({f.fingerprint for f in a.findings}) == len(a.findings)


# ---------------------------------------------------------------------------
# Offline: the scan works with networking disabled (unshare -n).
# ---------------------------------------------------------------------------

def test_offline_scan_under_disabled_network():
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([
        os.path.expanduser("~/.local/lib/python3.12/site-packages"), str(REPO / "src")])
    env["PYTHONNOUSERSITE"] = ""
    cmd = ["unshare", "-n", sys.executable, "-m", "actionguardian",
           "scan", "examples/vulnerable.yml", "--format", "json"]
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO),
                          env=env, timeout=60, check=False)
    if proc.returncode != 1 or "findings" not in proc.stdout:
        if "unshare" in proc.stderr and "permitted" in proc.stderr:
            pytest.skip("unshare -n not permitted in this environment")
        pytest.fail(f"offline scan failed: rc={proc.returncode} err={proc.stderr[:300]}")
    report = json.loads(proc.stdout)
    assert len(report["findings"]) == 11


# ---------------------------------------------------------------------------
# Secure examples: every finding's secure_example scans clean under its
# own rule (ARCH §3.1 property), when wrapped as a minimal workflow.
# ---------------------------------------------------------------------------

def _wrap_secure_example(example: str) -> str | None:
    try:
        data = yaml.safe_load(example)
    except yaml.YAMLError:
        return None
    if not isinstance(data, dict):
        return None
    if "jobs" in data or "permissions" in data:
        if "on" not in data and True not in data:  # YAML 1.1: `on` parses as True
            return "on: push\n" + example
        return example
    indented = "\n".join("      " + ln if ln.strip() else ln
                         for ln in example.splitlines())
    return ("on: push\npermissions: {contents: read}\njobs:\n  b:\n"
            "    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n"
            + indented + "\n")


def test_secure_examples_scan_clean_under_own_rule():
    from test_rules import CASES
    checked = 0
    for rule_id, vuln, *_ in CASES:
        result = scan_fixture(vuln)
        for f in rule_findings(result, rule_id):
            wrapped = _wrap_secure_example(f.secure_example)
            assert wrapped is not None, f"{rule_id}: example not wrappable"
            refires = rule_findings(scan_text(wrapped, path="t.yml"), rule_id)
            assert refires == [], (
                f"{rule_id}: secure_example refires: "
                f"{[(x.location.line, x.title) for x in refires]}; "
                f"example={f.secure_example!r}")
            checked += 1
    assert checked >= 18  # at least one per rule


# ---------------------------------------------------------------------------
# SARIF: strict structural validation (always runs) + real-schema
# validation against the vendored SARIF 2.1.0 schema (needs jsonschema).
# ---------------------------------------------------------------------------

def _validate_sarif_structure(doc: dict) -> list[str]:
    problems: list[str] = []
    if doc.get("$schema") != "https://json.schemastore.org/sarif-2.1.0.json":
        problems.append("$schema")
    if doc.get("version") != "2.1.0":
        problems.append("version")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        return problems + ["runs"]
    run = runs[0]
    driver = run.get("tool", {}).get("driver", {})
    if driver.get("name") != "ActionGuardian":
        problems.append("driver.name")
    if not driver.get("version"):
        problems.append("driver.version")
    rules = driver.get("rules", [])
    for r in rules:
        for key in ("id", "name", "shortDescription", "fullDescription",
                    "defaultConfiguration"):
            if key not in r:
                problems.append(f"rule.{r.get('id')}.{key}")
        level = r.get("defaultConfiguration", {}).get("level")
        if level not in ("error", "warning", "note"):
            problems.append(f"rule.{r.get('id')}.level")
    for res in run.get("results", []):
        for key in ("ruleId", "level", "message", "locations",
                    "partialFingerprints"):
            if key not in res:
                problems.append(f"result.{res.get('ruleId')}.{key}")
        if res.get("level") not in ("error", "warning", "note"):
            problems.append(f"result.{res.get('ruleId')}.level")
        loc = res.get("locations", [{}])[0].get("physicalLocation", {})
        if not loc.get("artifactLocation", {}).get("uri"):
            problems.append(f"result.{res.get('ruleId')}.uri")
        region = loc.get("region", {})
        if not isinstance(region.get("startLine"), int) or region["startLine"] < 1:
            problems.append(f"result.{res.get('ruleId')}.startLine")
        if res.get("codeFlows"):
            for flow in res["codeFlows"]:
                for tf in flow.get("threadFlows", []):
                    if not tf.get("locations"):
                        problems.append(f"result.{res.get('ruleId')}.codeFlow.empty")
        if res.get("suppressions") is not None:
            for s in res["suppressions"]:
                if "kind" not in s or "justification" not in s:
                    problems.append(f"result.{res.get('ruleId')}.suppression")
        props = res.get("properties", {})
        for key in ("confidence", "remediation", "secureExample", "references",
                    "suppressed", "baselineStatus", "fingerprint"):
            if key not in props:
                problems.append(f"result.{res.get('ruleId')}.properties.{key}")
    return problems


def test_sarif_structure_strict():
    result = scan_paths(["examples/vulnerable.yml"])
    doc = build_sarif(result, tool_version="0.1.0", rules=list(REGISTRY.values()))
    assert _validate_sarif_structure(doc) == []
    assert len(doc["runs"][0]["tool"]["driver"]["rules"]) == 18
    # Taint findings carry codeFlows; every result has a fingerprint.
    by_rule = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
    assert by_rule["AG007"]["level"] == "error"
    assert by_rule["AG018"]["level"] == "note"


def test_sarif_structure_with_suppressed_and_clean():
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      # actionguardian: ignore AG007 -- reviewed
      - run: echo "${{ github.event.pull_request.title }}"
"""
    result = scan_text(text, path="t.yml")
    doc = build_sarif(result, tool_version="0.1.0", rules=list(REGISTRY.values()))
    assert _validate_sarif_structure(doc) == []
    assert len(doc["runs"][0]["results"]) == 1
    assert doc["runs"][0]["results"][0]["suppressions"][0]["kind"] == "inSource"
    clean = scan_paths(["examples/clean.yml"])
    doc2 = build_sarif(clean, tool_version="0.1.0", rules=list(REGISTRY.values()))
    assert _validate_sarif_structure(doc2) == []
    assert doc2["runs"][0]["results"] == []


def test_sarif_validates_against_real_schema():
    jsonschema = pytest.importorskip("jsonschema", reason="jsonschema not installed")
    schema = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))
    validator = jsonschema.Draft7Validator(schema)
    cases = [
        scan_paths(["examples/vulnerable.yml"]),
        scan_paths(["examples/clean.yml"]),
    ]
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      # actionguardian: ignore AG007 -- reviewed
      - run: echo "${{ github.event.pull_request.title }}"
"""
    cases.append(scan_text(text, path="t.yml"))
    for result in cases:
        doc = build_sarif(result, tool_version="0.1.0", rules=list(REGISTRY.values()))
        errors = list(validator.iter_errors(doc))
        assert errors == [], [f"{list(e.absolute_path)}: {e.message[:160]}"
                              for e in errors[:5]]


# ---------------------------------------------------------------------------
# Per-rule false-positive / edge cases (one clean and one firing shape).
# ---------------------------------------------------------------------------

def test_ag002_no_ref_is_critical():
    text = _wf('    steps:\n      - uses: actions/checkout\n')
    found = rule_findings(scan_text(text, path="t.yml"), "AG002")
    assert len(found) == 1 and found[0].severity.value == "critical"


def test_ag003_docker_digest_and_local_path_are_clean():
    text = _wf('    steps:\n'
               '      - uses: docker://alpine:3.19@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n'
               '      - uses: ./local-action\n')
    assert rule_findings(scan_text(text, path="t.yml"), "AG003") == []


def test_ag004_security_events_write_is_not_flagged():
    text = """name: t
on: push
permissions:
  security-events: write
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo hi
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG004") == []


def test_ag005_job_level_permissions_only_is_clean():
    text = """name: t
on: push
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: {contents: read}
    steps:
      - run: echo hi
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG005") == []


def test_ag007_push_trigger_is_high_not_critical():
    text = _wf('    steps:\n      - run: echo "${{ github.event.issue.title }}"\n',
               on="push")
    found = rule_findings(scan_text(text, path="t.yml"), "AG007")
    assert len(found) == 1 and found[0].severity.value == "high"


def test_ag012_does_not_fire_under_pull_request_only_ag014():
    text = f"""name: t
on: pull_request
permissions: {{contents: read}}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@{SHA} # v4
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
"""
    result = scan_text(text, path="t.yml")
    assert rule_findings(result, "AG012") == []
    assert len(rule_findings(result, "AG014")) == 1


def test_ag014_base_sha_checkout_is_clean():
    text = f"""name: t
on: pull_request_target
permissions: {{contents: read}}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@{SHA} # v4
        with:
          ref: ${{{{ github.event.pull_request.base.sha }}}}
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG014") == []


def test_ag017_cache_key_trusted_vs_untrusted():
    trusted = _wf('    steps:\n'
                  f'      - uses: actions/cache@{SHA} # v4\n'
                  '        with:\n          path: ~/.cache\n'
                  '          key: cache-${{ github.sha }}\n')
    assert rule_findings(scan_text(trusted, path="t.yml"), "AG017") == []
    untrusted = _wf('    steps:\n'
                    f'      - uses: actions/cache@{SHA} # v4\n'
                    '        with:\n          path: ~/.cache\n'
                    '          key: cache-${{ github.event.pull_request.title }}\n')
    assert len(rule_findings(scan_text(untrusted, path="t.yml"), "AG017")) == 1


def test_ag010_secret_via_env_to_command_is_clean():
    text = _wf('    steps:\n'
               '      - env:\n          TOKEN: ${{ secrets.MY_TOKEN }}\n'
               '        run: deploy --token "$TOKEN"\n')
    assert rule_findings(scan_text(text, path="t.yml"), "AG010") == []


def test_ag011_upload_artifact_secret_path_fires():
    # Regression (mypy-found): the artifact-upload branch sat behind the
    # `if not step.run: continue` guard, so it never ran; and even if
    # reached, its _finding call missed the `severity` argument.
    text = _wf(f'    steps:\n'
               f'      - uses: actions/upload-artifact@{SHA} # v4\n'
               '        with:\n'
               '          path: ${{ secrets.MY_TOKEN }}/file.txt\n')
    result = scan_text(text, path="t.yml")
    hits = rule_findings(result, "AG011")
    assert len(hits) == 1
    assert hits[0].severity is Severity.HIGH
    assert hits[0].title == "Secret included in an uploaded artifact path"
    assert hits[0].logical_location == "jobs.b.steps[0].with"
    # The rule must not crash (an AG000 diagnostic would mean it did).
    assert [d for d in result.diagnostics if "AG011" in d.message] == []


def test_ag011_upload_artifact_clean_path_is_clean():
    text = _wf(f'    steps:\n'
               f'      - uses: actions/upload-artifact@{SHA} # v4\n'
               '        with:\n'
               '          path: build/output.txt\n')
    assert rule_findings(scan_text(text, path="t.yml"), "AG011") == []


def test_ag011_curl_without_secret_or_taint_is_clean():
    text = _wf('    steps:\n      - run: curl -fsSL https://example.com/install.sh | bash\n')
    result = scan_text(text, path="t.yml")
    assert rule_findings(result, "AG011") == []
    assert len(rule_findings(result, "AG016")) == 1  # curl|bash is AG016's domain


def test_ag015_download_without_execution_is_clean():
    text = _wf('    steps:\n'
               f'      - uses: actions/download-artifact@{SHA} # v4\n'
               '      - run: cat artifact.json\n',
               on="workflow_run")
    assert rule_findings(scan_text(text, path="t.yml"), "AG015") == []


def test_ag018_container_digest_is_clean():
    text = """name: t
on: push
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    container:
      image: node:20@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789
    steps:
      - run: echo hi
"""
    assert rule_findings(scan_text(text, path="t.yml"), "AG018") == []


def test_ag009_github_script_without_untrusted_data_is_clean():
    text = _wf('    steps:\n'
               f'      - uses: actions/github-script@{SHA} # v7\n'
               '        with:\n          script: |\n'
               '            console.log("title is fixed text")\n')
    assert rule_findings(scan_text(text, path="t.yml"), "AG009") == []
