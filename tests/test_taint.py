"""Taint engine tests (ARCHITECTURE.md §6)."""
from __future__ import annotations

from conftest import scan_text
from actionguardian.parser import parse_workflow_text
from actionguardian.taint import build_taint_graph

BASE = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
{steps}
"""


def _graph(steps: str):
    wf, _ = parse_workflow_text(BASE.replace("{steps}", steps), "t.yml")
    assert wf is not None
    return build_taint_graph(wf), wf


def test_env_laundering_flow():
    graph, wf = _graph(
        '      - env:\n          TITLE: ${{ github.event.issue.title }}\n'
        '        run: echo "${{ env.TITLE }}"\n')
    assert len(graph.flows) == 1
    flow = graph.flows[0]
    assert flow.source_expr == "${{ github.event.issue.title }}"
    assert len(flow.hops) >= 1
    assert flow.sink_kind == "run"


def test_env_indirection_shell_read_is_not_a_flow():
    # $TITLE via env: is the documented safe pattern (ARCH §6.4): the value
    # is still tainted in the graph, but the shell read is not a sink flow.
    graph, wf = _graph(
        '      - env:\n          TITLE: ${{ github.event.issue.title }}\n'
        '        run: echo "$TITLE"\n')
    assert graph.flows == []
    info = graph.tainted_env[("b", 0)].get("TITLE")
    assert info is not None  # data taint remains recorded


def test_github_output_to_step_output_flow():
    graph, wf = _graph(
        '      - id: pass\n        run: echo "out=${{ github.event.issue.title }}" >> "$GITHUB_OUTPUT"\n'
        '      - run: echo "${{ steps.pass.outputs.out }}"\n')
    assert len(graph.flows) == 1
    flow = graph.flows[0]
    assert flow.source_expr == "${{ github.event.issue.title }}"
    assert flow.sink_location.line == 11


def test_cross_job_flow_via_needs():
    text = """name: t
on: pull_request
permissions: {contents: read}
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
    steps:
      - run: echo "${{ needs.up.outputs.title }}"
"""
    wf, _ = parse_workflow_text(text, "t.yml")
    graph = build_taint_graph(wf)
    assert len(graph.flows) == 1
    assert graph.flows[0].source_expr == "${{ github.event.issue.title }}"


def test_allowlist_check_sanitizes():
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - if: ${{ contains(fromJSON('["a", "b"]'), github.event.issue.title) }}
        run: echo "${{ github.event.issue.title }}"
"""
    result = scan_text(text, path="t.yml")
    assert [f for f in result.findings if f.rule_id == "AG007"] == []


def test_quoting_does_not_sanitize():
    graph, wf = _graph(
        '      - run: echo "${{ github.event.issue.title }}"\n')
    # Quoted interpolation is still a direct injection for AG007; the taint
    # graph records the source (no hops — AG007's domain, not AG008's).
    result = scan_text(
        BASE.replace("{steps}", '      - run: echo "${{ github.event.issue.title }}"\n'),
        path="t.yml")
    assert any(f.rule_id == "AG007" for f in result.findings)


def test_tojson_does_not_sanitize():
    result = scan_text(
        BASE.replace("{steps}", '      - run: echo "${{ toJSON(github.event.issue.title) }}"\n'),
        path="t.yml")
    assert any(f.rule_id == "AG007" for f in result.findings)


def test_shell_var_within_block_propagates_to_github_env():
    # VAR assigned from a tainted expression, then written to GITHUB_OUTPUT:
    # the output is tainted, and a later ${{ }} read of it is a flow.
    graph, wf = _graph(
        '      - id: s\n        run: |\n          V="${{ github.event.issue.title }}"\n'
        '          echo "out=$V" >> "$GITHUB_OUTPUT"\n'
        '      - run: echo "${{ steps.s.outputs.out }}"\n')
    assert len(graph.flows) == 1


def test_privilege_annotation():
    text = """name: t
on: pull_request_target
permissions: write-all
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - id: pass
        run: echo "out=${{ github.event.issue.title }}" >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.pass.outputs.out }}"
"""
    wf, _ = parse_workflow_text(text, "t.yml")
    graph = build_taint_graph(wf)
    assert len(graph.flows) == 1
    assert graph.flows[0].privileged is True
