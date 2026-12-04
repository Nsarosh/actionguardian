"""Shared helpers for rules. Rules use these; they never parse YAML."""
from __future__ import annotations

from actionguardian.expressions import (
    TrustLevel,
    classify_context,
    extract_expressions,
    parse_action_ref,
)
from actionguardian.model import SourceRange, Step, Workflow

HARDENING_DOC = "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions"


def iter_steps(workflow: Workflow):
    """Yield ``(job_id, job, step_index, step)`` in definition order."""
    for job_id, job in workflow.jobs.items():
        for idx, step in enumerate(job.steps):
            yield job_id, job, idx, step


def step_run_location(step: Step, line_offset: int, column: int = 1) -> SourceRange:
    base = step.run_first_content_line()
    line = base + line_offset
    snippet = ""
    if step.run:
        lines = step.run.split("\n")
        if 0 <= line_offset < len(lines):
            snippet = lines[line_offset]
    return SourceRange(path=step.source.path, line=line, column=column,
                       end_line=line, snippet=snippet)


def run_expressions(step: Step):
    """Yield ``(expression, location)`` for every ``${{ }}`` in ``run:``."""
    if not step.run:
        return
    for expr in extract_expressions(step.run):
        yield expr, step_run_location(step, expr.line_offset, expr.column)


def untrusted_run_expressions(step: Step, fork_trigger: bool):
    """Direct untrusted/unknown expressions interpolated into ``run:``."""
    for expr, loc in run_expressions(step):
        for path in expr.paths:
            if classify_context(path, fork_trigger) in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN):
                yield expr, path, loc
                break


def is_checkout_step(step: Step) -> bool:
    if not step.uses:
        return False
    ref = parse_action_ref(step.uses)
    return ref is not None and ref.kind == "action" and ref.owner == "actions" and ref.repo == "checkout"


def is_github_script_step(step: Step) -> bool:
    if not step.uses:
        return False
    ref = parse_action_ref(step.uses)
    return ref is not None and ref.kind == "action" and ref.owner == "actions" and ref.repo == "github-script"


def uses_line_has_version_comment(workflow: Workflow, line: int) -> bool:
    """True if the source line carries a ``# vX`` version comment.

    Accepts every form pinact/Dependabot write: major-only ``# v4``,
    ``# v4.2``, and full ``# v4.2.2``. A bare SHA with no comment at all
    still counts as unannotated (the AG001 Low note).
    """
    import re
    text = workflow.line_text(line)
    return bool(re.search(r"#\s*v?\d+(\.\d+)*", text))


def field_location(workflow: Workflow, step: Step, job_id: str, index: int,
                   field: str) -> SourceRange:
    loc = step.field_ranges.get(f"jobs.{job_id}.steps[{index}].{field}")
    return loc or step.source
