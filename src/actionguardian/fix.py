"""Autofix (ARCHITECTURE.md §9) — the narrow allowlist, nothing more.

v1 autofix covers **only**:

(a) Interpolation-to-env rewrite (AG007/AG008, single-expression cases only):
    move ``${{ github.event... }}`` from a ``run:`` line into a step ``env:``
    entry and replace it with ``$VAR``. Only when the expression is the *sole*
    ``${{ }}`` span on that line and the env name does not collide.
    Multi-expression lines, expressions inside ``if:``, and expressions in
    ``with:`` are **not** autofixed.

(b) SHA pinning (AG001/AG002) is **not implemented** in v1: resolving a tag
    to a SHA needs the GitHub API, so it is network-gated and off by default.
    See :data:`PINNING_NOT_IMPLEMENTED` — the CLI prints it and points at
    pinact instead. Silently half-implementing it is not acceptable.

Safety rules (absolute): opt-in only (``--fix``); diff first, always; atomic
writes (temp file + rename, permissions preserved); re-scan after fix (done
by the CLI); a fix that fails to apply cleanly aborts that file (no partial
writes); never fix what is not understood — YAML anchors/aliases, merge keys,
and multi-document files refuse the fix with a reason.
"""
from __future__ import annotations

import difflib
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from yaml import nodes as _nodes

# Rules eligible for the (a) interpolation-to-env rewrite.
FIXABLE_RULES = ("AG007", "AG008")

PINNING_NOT_IMPLEMENTED = (
    "SHA-pinning autofix (AG001/AG002) is not implemented in ActionGuardian v1: "
    "resolving a tag to a SHA needs the GitHub API. Use pinact "
    "(https://github.com/suzuki-shunsuke/pinact) or Dependabot/Renovate for "
    "bulk pinning instead."
)

_EXPR_RE = re.compile(r"\$\{\{.*?\}\}")


@dataclass
class SkippedFix:
    rule_id: str
    path: str
    line: int
    reason: str


@dataclass
class FileFix:
    """One file's planned fix: old lines -> new lines, with a unified diff."""

    path: str  # relative to scan root
    old_lines: list[str] = field(default_factory=list)
    new_lines: list[str] = field(default_factory=list)
    applied: bool = False
    fixed_rules: list[str] = field(default_factory=list)
    skipped: list[SkippedFix] = field(default_factory=list)

    def diff(self) -> str:
        return "".join(difflib.unified_diff(
            self.old_lines, self.new_lines,
            fromfile=f"a/{self.path}", tofile=f"b/{self.path}",
        ))


def _iter_nodes(node):
    yield node
    if isinstance(node, _nodes.MappingNode):
        for key, value in node.value:
            yield from _iter_nodes(key)
            yield from _iter_nodes(value)
    elif isinstance(node, (_nodes.SequenceNode, _nodes.CollectionNode)):
        for item in node.value:
            yield from _iter_nodes(item)


_ANCHOR_TEXT_RE = re.compile(
    r"(?m)(?:^|[\s\[{,])&[A-Za-z0-9_-]+|(?:^|[\s\[{,])\*[A-Za-z0-9_-]+|^\s*<<:")
_ANCHOR_TEXT_RE = _ANCHOR_TEXT_RE  # anchor defs (&x), alias uses (*x), merge keys (<<:)


def _has_anchors_or_merge_keys(doc, text: str = "") -> bool:
    # NOTE: yaml.compose() resolves aliases to the anchored node and drops
    # the anchor name (node.anchor is always None), so node inspection alone
    # can NEVER see an anchor. The raw-text check is the real detection;
    # the node check is kept as a belt-and-braces for merge keys.
    for node in _iter_nodes(doc):
        if getattr(node, "anchor", None):
            return True
        if isinstance(node, _nodes.ScalarNode) and node.value == "<<":
            return True
    if text and _ANCHOR_TEXT_RE.search(text):
        return True
    return False


def _mapping_value(mapping: _nodes.MappingNode, key: str):
    for k, v in mapping.value:
        if isinstance(k, _nodes.ScalarNode) and k.value == key:
            return v
    return None


def _mapping_keys(mapping: _nodes.MappingNode) -> list[str]:
    return [
        k.value for k, _ in mapping.value
        if isinstance(k, _nodes.ScalarNode) and isinstance(k.value, str)
    ]


def _env_var_name(expression: str, taken: set[str]) -> str:
    inner = expression[3:-2].strip()
    # Last dotted/indexed segment, e.g. github.event.pull_request.title -> TITLE.
    tail = re.split(r"[.\[\]'\" ]+", inner)
    tail = [t for t in tail if t]
    base = re.sub(r"[^A-Za-z0-9_]", "_", (tail[-1] if tail else "VALUE")).upper() or "VALUE"
    if base[0].isdigit():
        base = "VAR_" + base
    name, i = base, 2
    while name in taken:
        name = f"{base}_{i}"
        i += 1
    return name


def _find_step(doc, line_no: int):
    """Return (step_mapping_node, run_scalar_node) containing 1-based ``line_no``.

    Walks the composed node tree: jobs -> steps. Returns (None, None) when the
    line is not inside any step's run value.
    """
    jobs = _mapping_value(doc, "jobs")
    if not isinstance(jobs, _nodes.MappingNode):
        return None, None
    for _, job in jobs.value:
        if not isinstance(job, _nodes.MappingNode):
            continue
        steps = _mapping_value(job, "steps")
        if not isinstance(steps, _nodes.SequenceNode):
            continue
        for step in steps.value:
            if not isinstance(step, _nodes.MappingNode):
                continue
            run = _mapping_value(step, "run")
            if not isinstance(run, _nodes.ScalarNode):
                continue
            start = step.start_mark.line + 1
            end = step.end_mark.line + 1
            if start <= line_no <= end:
                return step, run
    return None, None


def plan_fixes(findings, root: str | Path) -> list[FileFix]:
    """Plan interpolation-to-env fixes for fixable findings under ``root``.

    Only findings with ``rule_id`` in AG007/AG008 and ``fixable=True`` are
    considered. Everything else is recorded in ``FileFix.skipped`` with a
    reason — never silently dropped.
    """
    root = Path(root)
    by_file: dict[str, list] = {}
    for f in findings or ():
        if getattr(f, "rule_id", "") in FIXABLE_RULES and getattr(f, "fixable", False):
            by_file.setdefault(getattr(f, "path", ""), []).append(f)
        elif getattr(f, "rule_id", "") in ("AG001", "AG002"):
            by_file.setdefault(getattr(f, "path", ""), []).append(f)

    plans: list[FileFix] = []
    for rel_path in sorted(by_file):
        plan = FileFix(path=rel_path)
        full = root / rel_path
        try:
            text = full.read_text(encoding="utf-8")
        except OSError as exc:
            for f in by_file[rel_path]:
                plan.skipped.append(SkippedFix(
                    getattr(f, "rule_id", ""), rel_path,
                    getattr(getattr(f, "location", None), "line", 0) or 0,
                    f"cannot read file: {exc}"))
            plans.append(plan)
            continue
        lines = text.splitlines(keepends=True)
        plan.old_lines = list(lines)
        new_lines = list(lines)

        try:
            docs = list(yaml.compose_all(text))
        except yaml.YAMLError as exc:
            for f in by_file[rel_path]:
                plan.skipped.append(SkippedFix(
                    getattr(f, "rule_id", ""), rel_path,
                    getattr(getattr(f, "location", None), "line", 0) or 0,
                    f"cannot parse YAML for autofix: {exc}"))
            plans.append(plan)
            continue
        if len(docs) != 1 or docs[0] is None:
            for f in by_file[rel_path]:
                plan.skipped.append(SkippedFix(
                    getattr(f, "rule_id", ""), rel_path,
                    getattr(getattr(f, "location", None), "line", 0) or 0,
                    "multi-document or empty file: autofix refused"))
            plans.append(plan)
            continue
        doc = docs[0]
        if _has_anchors_or_merge_keys(doc, text):
            for f in by_file[rel_path]:
                plan.skipped.append(SkippedFix(
                    getattr(f, "rule_id", ""), rel_path,
                    getattr(getattr(f, "location", None), "line", 0) or 0,
                    "YAML anchors/aliases or merge keys present: autofix refused"))
            plans.append(plan)
            continue

        # Apply bottom-up (highest line first) so line numbers stay valid.
        todo = sorted(
            by_file[rel_path],
            key=lambda f: getattr(getattr(f, "location", None), "line", 0) or 0,
            reverse=True,
        )
        for f in todo:
            rule_id = getattr(f, "rule_id", "")
            loc = getattr(f, "location", None)
            line_no = getattr(loc, "line", 0) if loc is not None else 0
            skip = lambda reason: plan.skipped.append(
                SkippedFix(rule_id, rel_path, line_no, reason))  # noqa: E731
            if rule_id in ("AG001", "AG002"):
                skip("SHA pinning is not autofixed in v1 — " + PINNING_NOT_IMPLEMENTED)
                continue
            if not line_no or line_no > len(new_lines):
                skip("finding has no usable line number")
                continue
            step, run = _find_step(doc, line_no)
            if step is None or run is None:
                skip("line is not inside a step run: block")
                continue
            # The finding location may point at the `run:` key line (block
            # scalar `run: |`); the expression itself can be on a later line
            # inside the block. Take the expression from the finding's
            # evidence, then locate its line within the run value's span.
            expression = None
            for ev in getattr(f, "evidence", ()) or ():
                if getattr(ev, "kind", "") == "expression" and getattr(ev, "text", ""):
                    expression = ev.text
                    break
            if expression is None:
                spans = _EXPR_RE.findall(new_lines[line_no - 1])
                if len(spans) == 1:
                    expression = spans[0]
            if expression is None or expression not in (run.value or ""):
                skip("cannot locate the offending expression in the step's run: value")
                continue
            target_line_no = None
            span_end = max(run.end_mark.line, run.start_mark.line + 1)
            for idx in range(run.start_mark.line, min(span_end, len(new_lines))):
                if expression in new_lines[idx]:
                    target_line_no = idx + 1
                    break
            if target_line_no is None:
                skip("expression line not found inside the run: block")
                continue
            line_text = new_lines[target_line_no - 1]
            spans = _EXPR_RE.findall(line_text)
            if len(spans) != 1:
                skip(
                    "line contains "
                    + ("no ${{ }} expression" if not spans else f"{len(spans)} expressions")
                    + "; only single-expression lines are autofixed"
                )
                continue
            expression = spans[0]
            env_node = _mapping_value(step, "env")
            taken: set[str] = set()
            if isinstance(env_node, _nodes.MappingNode):
                taken = set(_mapping_keys(env_node))
            var = _env_var_name(expression, taken)

            if isinstance(env_node, _nodes.MappingNode):
                # Append to the existing env: mapping, just before the next
                # step-level key (env_node.end_mark.line is the 0-based index
                # of that next key's line).
                insert_at = env_node.end_mark.line
                entry_indent = None
                for k, _ in env_node.value:
                    entry_indent = k.start_mark.column
                    break
                if entry_indent is None:
                    key_line = new_lines[env_node.start_mark.line]
                    entry_indent = (len(key_line) - len(key_line.lstrip())) + 2
                new_lines[insert_at:insert_at] = [
                    " " * entry_indent + f"{var}: {expression}\n"
                ]
                shift = 1 if (target_line_no - 1) >= insert_at else 0
            else:
                # Insert a fresh env: block after the run: value — NOT after
                # the step's first line: for a block scalar (`run: |`) the
                # content lines follow the key line, and inserting there
                # would put env: *inside* the script. run.end_mark.line is
                # the 0-based index of the first line after the value.
                insert_at = max(step.start_mark.line + 1, run.end_mark.line)
                first = new_lines[step.start_mark.line]
                dash_indent = len(first) - len(first.lstrip())
                key_indent = dash_indent + 2
                new_lines[insert_at:insert_at] = [
                    " " * key_indent + "env:\n",
                    " " * (key_indent + 2) + f"{var}: {expression}\n",
                ]
                shift = 2 if (target_line_no - 1) >= insert_at else 0
            target = target_line_no - 1 + shift
            new_lines[target] = new_lines[target].replace(expression, f"${var}", 1)
            plan.fixed_rules.append(rule_id)
        plan.new_lines = new_lines
        plans.append(plan)
    return plans


def apply_fixes(plans: list[FileFix], root: str | Path) -> list[FileFix]:
    """Atomically write every plan whose new text differs from the old.

    A file that fails to write is left untouched (no partial writes) and
    reported via ``plan.skipped``.
    """
    root = Path(root)
    for plan in plans:
        if plan.new_lines == plan.old_lines or not plan.fixed_rules:
            continue
        full = root / plan.path
        try:
            mode = full.stat().st_mode
        except OSError:
            mode = 0o644
        fd, tmp_name = tempfile.mkstemp(
            dir=str(full.parent), prefix=f".{full.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.writelines(plan.new_lines)
            os.chmod(tmp_name, mode)
            os.replace(tmp_name, full)
            plan.applied = True
        except OSError as exc:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            plan.applied = False
            plan.skipped.append(SkippedFix(
                plan.fixed_rules[0] if plan.fixed_rules else "",
                plan.path, 0, f"failed to write fixed file: {exc}"))
    return plans
