"""Autofix tests (ARCHITECTURE.md §9) — S3's fix.plan_fixes / apply_fixes API."""
from __future__ import annotations

import pathlib

import pytest

from actionguardian.engine import scan_paths, scan_text
from actionguardian.fix import PINNING_NOT_IMPLEMENTED, apply_fixes, plan_fixes


def _ag007_text():
    return """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: |
          echo "${{ github.event.pull_request.title }}"
"""


def test_env_rewrite_plan_and_apply(tmp_path):
    wf = tmp_path / "ci.yml"
    wf.write_text(_ag007_text(), encoding="utf-8")
    result = scan_paths([str(wf)])
    ag007 = [f for f in result.findings if f.rule_id == "AG007"]
    assert len(ag007) == 1 and ag007[0].fixable
    plans = plan_fixes(result.findings, root=str(tmp_path))
    assert len(plans) == 1
    assert plans[0].fixed_rules == ["AG007"]
    assert "env:" in "".join(plans[0].new_lines)
    assert "$TITLE" in "".join(plans[0].new_lines)
    assert plans[0].diff()
    apply_fixes(plans, root=str(tmp_path))
    assert plans[0].applied
    fixed_text = wf.read_text(encoding="utf-8")
    assert "${{ github.event.pull_request.title }}" in fixed_text  # now in env:
    assert 'echo "$TITLE"' in fixed_text
    # Re-scan: the fixed finding is gone and nothing new appeared.
    again = scan_paths([str(wf)])
    assert not [f for f in again.findings if f.rule_id == "AG007"]
    assert len(again.findings) == 0


def test_fix_is_idempotent(tmp_path):
    wf = tmp_path / "ci.yml"
    wf.write_text(_ag007_text(), encoding="utf-8")
    result = scan_paths([str(wf)])
    plans = plan_fixes(result.findings, root=str(tmp_path))
    apply_fixes(plans, root=str(tmp_path))
    first = wf.read_text(encoding="utf-8")
    again = scan_paths([str(wf)])
    plans2 = plan_fixes(again.findings, root=str(tmp_path))
    apply_fixes(plans2, root=str(tmp_path))
    assert wf.read_text(encoding="utf-8") == first


def test_multi_expression_line_refused(tmp_path):
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: |
          echo "${{ github.event.pull_request.title }} ${{ github.event.issue.title }}"
"""
    wf = tmp_path / "ci.yml"
    wf.write_text(text, encoding="utf-8")
    result = scan_paths([str(wf)])
    ag007 = [f for f in result.findings if f.rule_id == "AG007"]
    assert len(ag007) == 2
    assert not any(f.fixable for f in ag007)
    plans = plan_fixes(result.findings, root=str(tmp_path))
    assert all(p.fixed_rules == [] for p in plans)


def test_sha_pinning_not_autofixed(tmp_path):
    from conftest import FIXTURES
    wf = tmp_path / "ci.yml"
    wf.write_text((FIXTURES / "ag001_vuln.yml").read_text(), encoding="utf-8")
    result = scan_paths([str(wf)])
    plans = plan_fixes(result.findings, root=str(tmp_path))
    assert plans
    assert all("AG001" not in p.fixed_rules for p in plans)
    assert any(PINNING_NOT_IMPLEMENTED.split(":")[0] in s.reason for p in plans for s in p.skipped)


def test_fix_refuses_anchors(tmp_path):
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: &r ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: |
          echo "${{ github.event.pull_request.title }}"
"""
    wf = tmp_path / "ci.yml"
    wf.write_text(text, encoding="utf-8")
    result = scan_paths([str(wf)])
    plans = plan_fixes(result.findings, root=str(tmp_path))
    assert plans and plans[0].fixed_rules == []
    assert any("anchor" in s.reason for s in plans[0].skipped)
