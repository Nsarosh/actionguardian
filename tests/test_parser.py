"""Parser + model tests (ARCHITECTURE.md §2)."""
from __future__ import annotations

from actionguardian.model import Permissions
from actionguardian.parser import MAX_FILE_BYTES, parse_workflow_text


def test_on_string_shape():
    wf, _diags = parse_workflow_text("name: t\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", "t.yml")
    assert wf is not None
    assert wf.triggers.has_trigger("push")
    assert not wf.triggers.is_fork_controllable()


def test_on_list_shape():
    wf, _ = parse_workflow_text("on: [push, pull_request]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", "t.yml")
    assert wf is not None
    assert wf.triggers.names == ["push", "pull_request"]
    assert wf.triggers.is_fork_controllable()


def test_on_mapping_shape_and_trigger_config():
    wf, _ = parse_workflow_text(
        "on:\n  pull_request_target:\n    types: [opened]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", "t.yml")
    assert wf is not None
    assert wf.triggers.has_trigger("pull_request_target")
    assert wf.triggers.trigger_config("pull_request_target") == {"types": ["opened"]}
    assert wf.triggers.is_privileged()


def test_on_key_is_not_bool_true():
    # PyYAML resolves `on` as boolean True (YAML 1.1); the parser must not
    # treat it as a `true:` key.
    wf, _ = parse_workflow_text("on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", "t.yml")
    assert wf is not None and wf.triggers.has_trigger("push")


def test_permissions_string_mapping_absent():
    assert Permissions("write-all").is_write_all
    assert Permissions("read-all").is_read_all
    assert Permissions({"contents": "write"}).scope_level("contents") == "write"
    assert Permissions({"contents": "read"}).scope_level("packages") == "absent"
    assert Permissions(None).is_absent
    assert Permissions({"security-events": "write"}).scope_level("security-events") == "write"


def test_step_run_location_exact():
    text = ("name: t\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: echo hi\n")
    wf, _ = parse_workflow_text(text, "t.yml")
    step = wf.jobs["b"].steps[0]
    assert step.run_source is not None
    assert step.run_source.line == 7
    assert step.run == "echo hi"


def test_reusable_workflow_job():
    wf, _ = parse_workflow_text(
        "on: push\njobs:\n  call:\n    uses: owner/repo/.github/workflows/x.yml@v4\n    secrets: inherit\n", "t.yml")
    assert wf is not None
    job = wf.jobs["call"]
    assert job.uses == "owner/repo/.github/workflows/x.yml@v4"
    assert job.secrets == "inherit"
    assert job.steps == []


def test_duplicate_key_diagnostic():
    wf, diags = parse_workflow_text(
        "on: push\npermissions: {contents: read}\npermissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", "t.yml")
    assert wf is not None
    assert any("Duplicate YAML key 'permissions'" in d.message for d in diags)
    assert wf.permissions == "write-all"  # last wins, per PyYAML


def test_broken_yaml_is_one_ag000_diagnostic():
    wf, diags = parse_workflow_text("on: [push,\n  bad: : :\n", "t.yml")
    assert wf is None
    assert len([d for d in diags if d.rule_id == "AG000"]) == 1


def test_non_workflow_yaml_skipped():
    wf, diags = parse_workflow_text("foo: bar\nbaz: 1\n", "t.yml")
    assert wf is None
    assert any("not a workflow" in d.message for d in diags)


def test_anchors_parse():
    wf, _diags = parse_workflow_text(
        "on: push\njobs:\n  b:\n    runs-on: &r ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n", "t.yml")
    assert wf is not None
    assert wf.jobs["b"].runs_on == "ubuntu-latest"


def test_file_size_cap():
    big = "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo '" + ("x" * (MAX_FILE_BYTES)) + "'\n"
    wf, diags = parse_workflow_text(big, "t.yml")
    assert wf is None
    assert any("exceeds" in d.message for d in diags)


def test_needs_parsing():
    wf, _ = parse_workflow_text(
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps: []\n"
        "  b:\n    needs: a\n    runs-on: ubuntu-latest\n    steps: []\n"
        "  c:\n    needs: [a, b]\n    runs-on: ubuntu-latest\n    steps: []\n", "t.yml")
    assert wf.jobs["b"].needs == ["a"]
    assert wf.jobs["c"].needs == ["a", "b"]


def test_self_hosted_detection():
    import yaml
    for runs_on, expected in [
        ("self-hosted", True),
        (["self-hosted", "linux"], True),
        ("ubuntu-latest", False),
        ({"labels": ["self-hosted"]}, True),
        ({"group": "self-hosted"}, True),
    ]:
        doc = {"on": "push", "jobs": {"b": {"runs-on": runs_on, "steps": []}}}
        wf, _ = parse_workflow_text(yaml.safe_dump(doc), "t.yml")
        assert wf is not None
        assert wf.jobs["b"].is_self_hosted() is expected


# Stage 9 audit (2026-12-04): `permissions:` values GitHub cannot accept were
# silently treated as absent (e.g. `permissions: 42` produced no diagnostic
# and no AG005). They are now AG000 diagnostics.
def test_permissions_non_string_scalar_is_diagnosed():
    wf, diags = parse_workflow_text(
        "on: push\npermissions: 42\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", "t.yml")
    assert wf is not None
    assert wf.permissions is None
    assert any(d.rule_id == "AG000" and "permissions" in d.message for d in diags)


def test_permissions_unknown_string_is_diagnosed():
    wf, diags = parse_workflow_text(
        "on: push\npermissions: banana\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", "t.yml")
    assert wf is not None
    assert wf.permissions is None
    assert any(d.rule_id == "AG000" for d in diags)


def test_permissions_sequence_is_diagnosed():
    wf, diags = parse_workflow_text(
        "on: push\npermissions: [contents]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", "t.yml")
    assert wf is not None
    assert wf.permissions is None
    assert any(d.rule_id == "AG000" for d in diags)


def test_permissions_job_level_non_string_is_diagnosed():
    wf, diags = parse_workflow_text(
        "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    permissions: 42\n    steps: []\n", "t.yml")
    assert wf is not None
    assert wf.jobs["b"].permissions is None
    assert any(d.rule_id == "AG000" and "job `b`" in d.message for d in diags)


def test_permissions_bad_level_is_diagnosed_and_dropped():
    wf, diags = parse_workflow_text(
        "on: push\npermissions:\n  contents: 42\n  actions: read\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", "t.yml")
    assert wf is not None
    assert wf.permissions == {"actions": "read"}
    assert any(d.rule_id == "AG000" and "contents" in d.message for d in diags)


def test_permissions_valid_forms_accepted():
    for text, expected in [
        ("on: push\npermissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", "write-all"),
        ("on: push\npermissions:\n  contents: read\n  actions: write\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", {"contents": "read", "actions": "write"}),
        ("on: push\npermissions: none\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n", "none"),
    ]:
        wf, diags = parse_workflow_text(text, "t.yml")
        assert wf is not None
        assert wf.permissions == expected
        assert not [d for d in diags if d.rule_id == "AG000" and "permissions" in d.message]
