"""Reporter tests: JSON schema v1 and SARIF 2.1.0 (ARCHITECTURE.md §7)."""
from __future__ import annotations

from actionguardian.engine import scan_paths, scan_text
from actionguardian.reporters.json_report import build_json_report, render_json_report
from actionguardian.reporters.sarif import build_sarif
from actionguardian.rules import REGISTRY


def test_json_report_schema_v1():
    result = scan_paths(["examples/vulnerable.yml"])
    report = build_json_report(result, tool_version="0.1.0")
    assert report["schema_version"] == 1
    assert report["tool"] == "actionguardian"
    assert report["tool_version"] == "0.1.0"
    assert set(report) >= {"findings", "suppressed", "diagnostics", "stats", "config"}
    for f in report["findings"]:
        assert set(f) >= {"rule_id", "severity", "confidence", "path", "location",
                          "evidence", "explanation", "why_it_matters", "remediation",
                          "secure_example", "references", "fingerprint"}
        assert f["fingerprint"]
    # Sorted deterministically by (path, line, column, rule_id).
    keys = [(f["path"], f["location"]["line"], f["location"]["column"], f["rule_id"])
            for f in report["findings"]]
    assert keys == sorted(keys)
    # Renders to deterministic bytes.
    assert render_json_report(result, tool_version="0.1.0") == render_json_report(result, tool_version="0.1.0")


def test_sarif_structure_and_codeflows():
    result = scan_paths(["examples/vulnerable.yml"])
    sarif = build_sarif(result, tool_version="0.1.0", rules=list(REGISTRY.values()))
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "ActionGuardian"
    assert run["tool"]["driver"]["version"] == "0.1.0"
    assert len(run["tool"]["driver"]["rules"]) == 18
    assert len(run["results"]) == len(result.findings)
    for res in run["results"]:
        assert res["ruleId"] in REGISTRY
        assert res["level"] in ("error", "warning", "note")
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert res["partialFingerprints"]
    # Taint findings carry codeFlows with one location per hop.
    text = """name: t
on: pull_request
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - id: pass
        run: echo "out=${{ github.event.issue.title }}" >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.pass.outputs.out }}"
"""
    result2 = scan_text(text, path="t.yml")
    sarif2 = build_sarif(result2, tool_version="0.1.0", rules=list(REGISTRY.values()))
    taint_results = [r for r in sarif2["runs"][0]["results"] if r["ruleId"] == "AG008"]
    assert len(taint_results) == 1
    flows = taint_results[0]["codeFlows"]
    assert flows
    locations = flows[0]["threadFlows"][0]["locations"]
    assert len(locations) == 3  # source + hop + sink


def test_sarif_levels_map_severity():
    result = scan_paths(["examples/vulnerable.yml"])
    sarif = build_sarif(result, tool_version="0.1.0", rules=list(REGISTRY.values()))
    by_rule = {r["ruleId"]: r for r in sarif["runs"][0]["results"]}
    assert by_rule["AG002"]["level"] == "error"   # Critical
    assert by_rule["AG001"]["level"] == "error"   # High
    assert by_rule["AG018"]["level"] == "note"    # Low


def test_sarif_has_information_uri():
    # Public repository created 2026-12-04 (Nsarosh/actionguardian), so the
    # driver informationUri points at it. It was omitted in the Stage 9
    # audit (2026-12-04) because the repository did not exist yet (404).
    result = scan_paths(["examples/vulnerable.yml"])
    sarif = build_sarif(result, tool_version="0.1.0", rules=list(REGISTRY.values()))
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["informationUri"] == "https://github.com/Nsarosh/actionguardian"
    assert all("helpUri" in r for r in driver["rules"])
