"""Two-layer YAML parsing (ARCHITECTURE.md §2).

Layer 1: ``yaml.compose_all`` node tree — exact line/column for every value.
Layer 2: node tree -> typed model (:mod:`actionguardian.model`), keeping a
mapping from each model object/field to its source node.

Rules never re-parse YAML. Malformed YAML produces one AG000 diagnostic and
the scan continues. Scanned input is untrusted: files are size-capped and the
node tree is count-capped (billion-laughs-style alias chains).
"""
from __future__ import annotations

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from actionguardian.model import Job, ParseDiagnostic, SourceRange, Step, Workflow

MAX_FILE_BYTES = 1_048_576  # 1 MiB per file (ARCHITECTURE.md §2.4)
MAX_NODES = 100_000


def _range(node, path: str, lines: tuple[str, ...]) -> SourceRange:
    line = node.start_mark.line + 1
    end_line = node.end_mark.line + 1
    snippet = lines[line - 1].rstrip("\n") if 1 <= line <= len(lines) else ""
    return SourceRange(path=path, line=line, column=node.start_mark.column + 1,
                       end_line=max(end_line, line), snippet=snippet)


def _scalar_value(node: ScalarNode) -> object:
    tag = node.tag
    value = node.value
    if tag == "tag:yaml.org,2002:null":
        return None
    if tag == "tag:yaml.org,2002:bool":
        return value.lower() in ("true", "yes", "on")
    if tag == "tag:yaml.org,2002:int":
        try:
            return int(value.replace("_", ""), 0) if value.startswith("0x") else int(value.replace("_", ""))
        except ValueError:
            return value
    if tag == "tag:yaml.org,2002:float":
        try:
            return float(value.replace("_", ""))
        except ValueError:
            return value
    return value


def _count_nodes(node, anchors: dict, budget: list[int]) -> None:
    budget[0] += 1
    if budget[0] > MAX_NODES:
        raise ValueError("node count cap exceeded")
    if isinstance(node, MappingNode):
        for k, v in node.value:
            _count_nodes(k, anchors, budget)
            _count_nodes(v, anchors, budget)
    elif isinstance(node, SequenceNode):
        for item in node.value:
            _count_nodes(item, anchors, budget)


def _collect_anchors(node, anchors: dict) -> None:
    if getattr(node, "anchor", None):
        anchors[node.anchor] = node
    if isinstance(node, MappingNode):
        for k, v in node.value:
            _collect_anchors(k, anchors)
            _collect_anchors(v, anchors)
    elif isinstance(node, SequenceNode):
        for item in node.value:
            _collect_anchors(item, anchors)


def _resolve(node, anchors: dict):
    # PyYAML's composer resolves aliases to the anchored node object itself,
    # so there is no AliasNode to handle here; this stays as a no-op hook.
    return node


def _key_name(key_node: ScalarNode, lines: tuple[str, ...]) -> str:
    """Mapping key text. PyYAML resolves ``on`` as boolean True (YAML 1.1),
    so disambiguate via the raw source line."""
    if key_node.tag == "tag:yaml.org,2002:bool":
        line_no = key_node.start_mark.line + 1
        col = key_node.start_mark.column
        if 1 <= line_no <= len(lines):
            token = lines[line_no - 1][col:col + 4].strip().lower()
            if token.startswith("on"):
                return "on"
            if token.startswith("off"):
                return "off"
        return "true" if key_node.value.lower() in ("true", "yes", "on") else "false"
    return str(_scalar_value(key_node))


def _mapping_items(node: MappingNode, anchors: dict, lines: tuple[str, ...],
                   path: str, diagnostics: list[ParseDiagnostic]) -> list[tuple[str, object]]:
    items: list[tuple[str, object]] = []
    seen: dict[str, int] = {}
    for key_node, value_node in node.value:
        name = _key_name(key_node, lines) if isinstance(key_node, ScalarNode) else str(key_node.value)
        if name in seen:
            diagnostics.append(ParseDiagnostic(
                rule_id="AG000", severity="informational", path=path,
                line=key_node.start_mark.line + 1, column=key_node.start_mark.column + 1,
                message=f"Duplicate YAML key '{name}' (line {seen[name]}); last value wins."))
        seen[name] = key_node.start_mark.line + 1
        items.append((name, _resolve(value_node, anchors)))
    return items


def _as_mapping(node, anchors: dict) -> list[tuple[str, object]] | None:
    if isinstance(node, MappingNode):
        return [( _key_name(k, ()) if isinstance(k, ScalarNode) else str(k.value),
                  _resolve(v, anchors)) for k, v in node.value]
    return None


def _node_to_value(node, anchors: dict, lines: tuple[str, ...], path: str,
                   diagnostics: list[ParseDiagnostic]):
    node = _resolve(node, anchors)
    if isinstance(node, ScalarNode):
        return _scalar_value(node)
    if isinstance(node, SequenceNode):
        return [_node_to_value(item, anchors, lines, path, diagnostics) for item in node.value]
    if isinstance(node, MappingNode):
        out = {}
        for name, value in _mapping_items(node, anchors, lines, path, diagnostics):
            out[name] = _node_to_value(value, anchors, lines, path, diagnostics)
        return out
    return None


def _str_value(node, anchors: dict) -> str | None:
    node = _resolve(node, anchors)
    if node is None:
        return None
    if isinstance(node, ScalarNode):
        value = _scalar_value(node)
        return None if value is None else str(value)
    return None


def _str_mapping(node, anchors: dict, lines, path, diagnostics) -> dict[str, str]:
    """A mapping of scalar keys -> raw scalar values (env:/with:/outputs:)."""
    out: dict[str, str] = {}
    if node is None:
        return out
    node = _resolve(node, anchors)
    if not isinstance(node, MappingNode):
        return out
    for name, value in _mapping_items(node, anchors, lines, path, diagnostics):
        value = _resolve(value, anchors)
        if isinstance(value, ScalarNode):
            v = _scalar_value(value)
            out[name] = "" if v is None else str(v)
        elif value is None:
            out[name] = ""
        else:
            # Non-scalar value (list/mapping): keep a compact representation.
            out[name] = str(_node_to_value(value, anchors, lines, path, diagnostics))
    return out


def _str_or_list(node, anchors: dict) -> str | list[str] | dict | None:
    if node is None:
        return None
    node = _resolve(node, anchors)
    if isinstance(node, ScalarNode):
        return str(_scalar_value(node) or "")
    if isinstance(node, SequenceNode):
        return [str(_scalar_value(i)) if isinstance(_resolve(i, anchors), ScalarNode) else str(i)
                for i in node.value]
    if isinstance(node, MappingNode):
        # Convert via _node_to_value so sequences/mappings survive (a bare
        # str(v) on a SequenceNode would be a repr, not the value).
        return _node_to_value(node, anchors, (), "", [])
    return None


_VALID_PERMISSION_STRINGS = ("read-all", "write-all", "none")
_VALID_PERMISSION_LEVELS = ("read", "write", "none")


def _permissions_value(node, anchors: dict, lines, path: str,
                       diagnostics: list[ParseDiagnostic], where: str) -> dict[str, str] | str | None:
    """Parse a ``permissions:`` value; emit an AG000 diagnostic for values GitHub cannot accept.

    GitHub accepts a mapping of scope -> read/write/none, or one of the
    strings read-all / write-all / none. Anything else (a number, a list,
    an unknown string, a garbage level) is silently meaningless if kept, so
    it is diagnosed and dropped instead of being treated as absent.
    """
    node = _resolve(node, anchors)
    if isinstance(node, ScalarNode):
        value = _scalar_value(node)
        if isinstance(value, str) and value.strip().lower() in _VALID_PERMISSION_STRINGS:
            return value.strip().lower()
        diagnostics.append(ParseDiagnostic(
            rule_id="AG000", severity="informational", path=path,
            line=node.start_mark.line + 1, column=node.start_mark.column + 1,
            message=f"Invalid `permissions:` value {value!r} for {where}; expected a mapping or one of read-all/write-all/none."))
        return None
    if isinstance(node, MappingNode):
        mapping = _str_mapping(node, anchors, lines, path, diagnostics)
        valid: dict[str, str] = {}
        for scope, level in mapping.items():
            if level.strip().lower() in _VALID_PERMISSION_LEVELS:
                valid[scope] = level.strip().lower()
            else:
                diagnostics.append(ParseDiagnostic(
                    rule_id="AG000", severity="informational", path=path,
                    line=node.start_mark.line + 1, column=node.start_mark.column + 1,
                    message=f"Invalid permission level {level!r} for scope `{scope}` in {where}; expected read/write/none."))
        return valid
    diagnostics.append(ParseDiagnostic(
        rule_id="AG000", severity="informational", path=path,
        line=node.start_mark.line + 1, column=node.start_mark.column + 1,
        message=f"Invalid `permissions:` value for {where}; expected a mapping or one of read-all/write-all/none."))
    return None


def _parse_step(node, anchors, lines, path, job_id, index, diagnostics) -> Step:
    node = _resolve(node, anchors)
    fields: dict[str, object] = {}
    ranges: dict[str, SourceRange] = {}
    locs: dict[str, str] = {}
    if isinstance(node, MappingNode):
        for name, value in _mapping_items(node, anchors, lines, path, diagnostics):
            fields[name] = value
            rng = _range(value, path, lines)
            ranges[name] = rng
            locs[name] = f"{rng.line}:{rng.column}"
    base = f"jobs.{job_id}.steps[{index}]"
    field_ranges = {f"{base}.{k}": v for k, v in ranges.items()}
    env = _str_mapping(fields.get("env"), anchors, lines, path, diagnostics)
    with_ = _str_mapping(fields.get("with"), anchors, lines, path, diagnostics)
    outputs = _str_mapping(fields.get("outputs"), anchors, lines, path, diagnostics)
    run_node = fields.get("run")
    run_source = None
    if run_node is not None:
        run_source = _range(_resolve(run_node, anchors), path, lines)
    return Step(
        id=_str_value(fields.get("id"), anchors),
        name=_str_value(fields.get("name"), anchors),
        uses=_str_value(fields.get("uses"), anchors),
        run=_str_value(fields.get("run"), anchors),
        shell=_str_value(fields.get("shell"), anchors),
        env=env, with_=with_, outputs=outputs,
        if_=_str_value(fields.get("if"), anchors),
        working_directory=_str_value(fields.get("working-directory"), anchors),
        source=_range(node, path, lines),
        run_source=run_source,
        locations=locs,
        field_ranges=field_ranges,
    )


def _parse_job(job_id, node, anchors, lines, path, diagnostics) -> Job:
    node = _resolve(node, anchors)
    fields: dict[str, object] = {}
    ranges: dict[str, SourceRange] = {}
    if isinstance(node, MappingNode):
        for name, value in _mapping_items(node, anchors, lines, path, diagnostics):
            fields[name] = value
            ranges[name] = _range(_resolve(value, anchors), path, lines)
    base = f"jobs.{job_id}"
    field_ranges = {f"{base}.{k}": v for k, v in ranges.items()}
    steps: list[Step] = []
    steps_node = fields.get("steps")
    if steps_node is not None:
        steps_node = _resolve(steps_node, anchors)
        if isinstance(steps_node, SequenceNode):
            for idx, item in enumerate(steps_node.value):
                steps.append(_parse_step(item, anchors, lines, path, job_id, idx, diagnostics))
    needs_raw = fields.get("needs")
    needs: list[str] = []
    if needs_raw is not None:
        needs_raw = _resolve(needs_raw, anchors)
        if isinstance(needs_raw, ScalarNode):
            needs = [str(_scalar_value(needs_raw))]
        elif isinstance(needs_raw, SequenceNode):
            needs = [str(_scalar_value(_resolve(i, anchors))) for i in needs_raw.value
                     if isinstance(_resolve(i, anchors), ScalarNode)]
    timeout = None
    timeout_node = fields.get("timeout-minutes")
    if timeout_node is not None:
        timeout_node = _resolve(timeout_node, anchors)
        if isinstance(timeout_node, ScalarNode):
            timeout = _scalar_value(timeout_node)
    container = None
    container_node = fields.get("container")
    if container_node is not None:
        container_node = _resolve(container_node, anchors)
        if isinstance(container_node, ScalarNode):
            container = str(_scalar_value(container_node))
        elif isinstance(container_node, MappingNode):
            container = _node_to_value(container_node, anchors, lines, path, diagnostics)
    permissions: dict[str, str] | str | None = None
    perm_node = fields.get("permissions")
    if perm_node is not None:
        permissions = _permissions_value(perm_node, anchors, lines, path, diagnostics, f"job `{job_id}`")
    secrets: dict[str, str] | str | None = None
    secrets_node = fields.get("secrets")
    if secrets_node is not None:
        secrets_node = _resolve(secrets_node, anchors)
        if isinstance(secrets_node, ScalarNode):
            secrets = str(_scalar_value(secrets_node))
        elif isinstance(secrets_node, MappingNode):
            secrets = _str_mapping(secrets_node, anchors, lines, path, diagnostics)
    return Job(
        id=job_id,
        name=_str_value(fields.get("name"), anchors),
        runs_on=_str_or_list(fields.get("runs-on"), anchors),
        needs=needs,
        permissions=permissions,
        env=_str_mapping(fields.get("env"), anchors, lines, path, diagnostics),
        outputs=_str_mapping(fields.get("outputs"), anchors, lines, path, diagnostics),
        steps=steps,
        if_=_str_value(fields.get("if"), anchors),
        uses=_str_value(fields.get("uses"), anchors),
        secrets=secrets,
        container=container,
        services=_node_to_value(fields.get("services"), anchors, lines, path, diagnostics) if fields.get("services") is not None else {},
        source=_range(node, path, lines),
        timeout_minutes=timeout if isinstance(timeout, (int, float)) else None,
        field_ranges=field_ranges,
    )


def parse_workflow_text(text: str, path: str) -> tuple[Workflow | None, list[ParseDiagnostic]]:
    """Parse one workflow's text. Returns (workflow or None, diagnostics)."""
    diagnostics: list[ParseDiagnostic] = []
    lines = tuple(text.splitlines())
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        diagnostics.append(ParseDiagnostic(
            rule_id="AG000", severity="informational", path=path,
            message=f"File exceeds {MAX_FILE_BYTES} bytes; skipped."))
        return None, diagnostics
    try:
        docs = list(yaml.compose_all(text))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        diagnostics.append(ParseDiagnostic(
            rule_id="AG000", severity="informational", path=path,
            line=(mark.line + 1) if mark is not None else 1,
            column=(mark.column + 1) if mark is not None else 1,
            message=f"YAML parse error: {getattr(exc, 'problem', exc)}"))
        return None, diagnostics
    docs = [d for d in docs if d is not None]
    if not docs:
        diagnostics.append(ParseDiagnostic(
            rule_id="AG000", severity="informational", path=path,
            message="Empty file; not a workflow."))
        return None, diagnostics
    if len(docs) > 1:
        diagnostics.append(ParseDiagnostic(
            rule_id="AG000", severity="informational", path=path,
            message=f"Multi-document YAML ({len(docs)} documents); only the first is scanned."))
    root = docs[0]
    anchors: dict = {}
    _collect_anchors(root, anchors)
    try:
        budget = [0]
        _count_nodes(root, anchors, budget)
    except ValueError:
        diagnostics.append(ParseDiagnostic(
            rule_id="AG000", severity="informational", path=path,
            message=f"YAML node count exceeds cap ({MAX_NODES}); skipped."))
        return None, diagnostics
    if not isinstance(root, MappingNode):
        diagnostics.append(ParseDiagnostic(
            rule_id="AG000", severity="informational", path=path,
            message="Top level is not a mapping; not a workflow."))
        return None, diagnostics
    fields: dict[str, object] = {}
    field_ranges: dict[str, SourceRange] = {}
    for name, value in _mapping_items(root, anchors, lines, path, diagnostics):
        fields[name] = value
        field_ranges[name] = _range(_resolve(value, anchors), path, lines)
    if "on" not in fields and "jobs" not in fields:
        diagnostics.append(ParseDiagnostic(
            rule_id="AG000", severity="informational", path=path,
            message="No 'on:' or 'jobs:' key; not a workflow file, skipped."))
        return None, diagnostics
    jobs: dict[str, Job] = {}
    jobs_node = fields.get("jobs")
    if jobs_node is not None:
        jobs_node = _resolve(jobs_node, anchors)
        if isinstance(jobs_node, MappingNode):
            for job_id, job_node in _mapping_items(jobs_node, anchors, lines, path, diagnostics):
                jobs[job_id] = _parse_job(job_id, job_node, anchors, lines, path, diagnostics)
    permissions: dict[str, str] | str | None = None
    perm_node = fields.get("permissions")
    if perm_node is not None:
        permissions = _permissions_value(perm_node, anchors, lines, path, diagnostics, "the workflow")
    on_raw = None
    if "on" in fields:
        on_raw = _node_to_value(fields["on"], anchors, lines, path, diagnostics)
    workflow = Workflow(
        path=path,
        name=_str_value(fields.get("name"), anchors),
        on=on_raw,
        permissions=permissions,
        env=_str_mapping(fields.get("env"), anchors, lines, path, diagnostics),
        concurrency=_node_to_value(fields["concurrency"], anchors, lines, path, diagnostics) if "concurrency" in fields else None,
        jobs=jobs,
        source=_range(root, path, lines),
        parse_diagnostics=list(diagnostics),
        source_text=text,
        lines=lines,
        field_ranges=field_ranges,
    )
    return workflow, diagnostics


def parse_workflow_file(path: str, root: str = ".") -> tuple[Workflow | None, list[ParseDiagnostic]]:
    """Read and parse a file; ``path`` is stored relative to the scan root."""
    import os
    full = os.path.join(root, path) if root not in (".", "") else path
    try:
        with open(full, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        return None, [ParseDiagnostic(rule_id="AG000", severity="informational", path=path,
                                      message=f"Cannot read file: {exc}")]
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        return None, [ParseDiagnostic(rule_id="AG000", severity="informational", path=path,
                                      message=f"File exceeds {MAX_FILE_BYTES} bytes; skipped.")]
    return parse_workflow_text(text, path)
