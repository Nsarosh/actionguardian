"""Family D — script injection: AG007, AG008, AG009 (PLAN.md §2).

De-duplication rule: a finding fires under AG007 *or* AG008, never both for
the same sink. If a taint chain exists (≥1 hop), AG008 owns it; AG007 fires
only for direct interpolation with no intermediate hop.
"""
from __future__ import annotations

import re
from typing import Iterable

from actionguardian.expressions import TrustLevel, classify_context, extract_expressions
from actionguardian.findings import Confidence, Finding, Severity
from actionguardian.rules._helpers import (
    HARDENING_DOC, is_github_script_step, iter_steps, run_expressions,
    untrusted_run_expressions,
)
from actionguardian.rules.base import Rule, RuleContext, RuleMetadata
from actionguardian.taint import job_is_privileged

INJECTION_DOC = "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections"
REFS = (INJECTION_DOC, HARDENING_DOC)

SAFE_ENV_EXAMPLE = ("env:\n  TITLE: ${{ github.event.pull_request.title }}\n"
                    "run: echo \"$TITLE\"")


class AG007DirectInjection(Rule):
    metadata = RuleMetadata(
        id="AG007", name="script-injection", title="Direct script injection",
        default_severity=Severity.CRITICAL,
        description="An untrusted expression interpolated directly into a `run:` block.",
        references=REFS, needs_taint=False, categories=("injection",))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        wf = ctx.workflow
        fork = wf.triggers.is_fork_controllable()
        severity = Severity.CRITICAL if fork else Severity.HIGH
        trigger_note = ("trigger can be fork-controlled"
                        if fork else "trigger cannot be fork-controlled")
        for job_id, job, idx, step in iter_steps(wf):
            if not step.run:
                continue
            seen: set[str] = set()
            for expr, path, loc in untrusted_run_expressions(step, fork):
                if expr.raw in seen:
                    continue
                seen.add(expr.raw)
                # Sanitized by an allowlist check on the same value?
                if self._sanitized(ctx, job_id, idx, path):
                    continue
                # Autofix (S3's fix.plan_fixes): only single-expression lines.
                line_text = step.run.split("\n")[expr.line_offset] if step.run else ""
                single_expr = len(extract_expressions(line_text)) == 1
                var_name = path.split(".")[-1].upper()
                var_name = "".join(c if c.isalnum() or c == "_" else "_" for c in var_name) or "VALUE"
                yield ctx.make_finding(
                    self, title=f"Untrusted {path} interpolated into run block",
                    severity=severity, confidence=Confidence.HIGH, location=loc,
                    evidence=[ctx.evidence("expression", expr.raw, loc,
                                            f"Untrusted expression in a shell command ({trigger_note})")],
                    explanation=(f"The expression `{expr.raw}` is interpolated directly into a "
                                 "`run:` block. GitHub Actions expands it before the shell runs, "
                                 "so an attacker who controls the value can inject arbitrary shell commands."),
                    why_it_matters=("Opening a pull request (or issue) with a crafted title or body "
                                    "can execute arbitrary commands in this job, with its token and secrets."),
                    remediation=("Move the value into `env:` and reference `$VAR` in the shell — "
                                 "never interpolate untrusted data into `run:` directly."),
                    secure_example=SAFE_ENV_EXAMPLE,
                    logical_location=f"jobs.{job_id}.steps[{idx}].run",
                    evidence_key=expr.raw,
                    fixable=single_expr,
                    suggested_fix=(f"env:\n  {var_name}: {expr.raw}\nrun: {line_text.replace(expr.raw, '$' + var_name)}"
                                   if single_expr else ""),
                    assumptions=(f"Severity is {severity.value} because the workflow's {trigger_note}.",)
                    if not fork else ())

    def _sanitized(self, ctx: RuleContext, job_id: str, idx: int, path: str) -> bool:
        from actionguardian.taint import _is_allowlist_check
        job = ctx.workflow.jobs[job_id]
        if job.if_ and _is_allowlist_check(job.if_, path):
            return True
        for step in job.steps[:idx + 1]:
            if step.if_ and _is_allowlist_check(step.if_, path):
                return True
        return False


class AG008CrossStepTaint(Rule):
    metadata = RuleMetadata(
        id="AG008", name="cross-step-taint", title="Cross-step taint to shell sink",
        default_severity=Severity.CRITICAL,
        description="Untrusted data reaches a `run:` sink through env vars, outputs, or GITHUB_ENV/GITHUB_OUTPUT.",
        references=REFS, needs_taint=True, categories=("injection", "taint"))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        if ctx.taint is None:
            return
        seen: set[tuple[str, int, str]] = set()
        for flow in ctx.taint.flows:
            key = (flow.sink_job_id, flow.sink_location.line, flow.source_expr)
            if key in seen:
                continue
            seen.add(key)
            severity = Severity.CRITICAL if flow.privileged else Severity.HIGH
            confidence = Confidence.HIGH if not flow.assumptions else Confidence.MEDIUM
            hop_text = " → ".join(h.label for h in flow.hops) or "(direct)"
            yield ctx.make_finding(
                self,
                title=f"Untrusted data reaches a shell sink via {len(flow.hops)} hop(s)",
                severity=severity, confidence=confidence, location=flow.sink_location,
                evidence=list(flow.evidence_chain(ctx.workflow.path)),
                explanation=(f"Untrusted data `{flow.source_expr}` flows to a shell command: "
                             f"{hop_text}. The value is laundered through intermediate steps, "
                             "so a per-expression check would miss it — only the full chain shows the risk."),
                why_it_matters=("An attacker who controls the source value can inject arbitrary "
                                "shell commands into this job, with its token and secrets."),
                remediation=("Validate or allowlist the value at the trust boundary (the first step "
                             "that receives it), or keep it out of the shell entirely. Env indirection "
                             "alone does not clean the data — it only stops direct shell interpolation."),
                secure_example=SAFE_ENV_EXAMPLE,
                logical_location=f"jobs.{flow.sink_job_id}.steps.run",
                evidence_key=f"{flow.source_expr}|{flow.sink_text}",
                assumptions=flow.assumptions)


class AG009GithubScript(Rule):
    metadata = RuleMetadata(
        id="AG009", name="github-script-injection", title="Script injection via github-script / evaluated expression",
        default_severity=Severity.HIGH,
        description="Untrusted data inside `actions/github-script` `script:` input, or an evaluated code expression.",
        references=REFS, needs_taint=False, categories=("injection",))

    _EVAL_RE = re.compile(r"\b(node|python3?|ruby|pwsh|powershell)\b\s+(-e|-c)\b")

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        wf = ctx.workflow
        fork = wf.triggers.is_fork_controllable()
        for job_id, job, idx, step in iter_steps(wf):
            if is_github_script_step(step):
                script = step.with_.get("script", "")
                loc = step.field_ranges.get(f"jobs.{job_id}.steps[{idx}].with") or step.source
                for expr in extract_expressions(script):
                    for path in expr.paths:
                        if classify_context(path, fork) in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN):
                            yield ctx.make_finding(
                                self, title="Untrusted data interpolated into github-script",
                                severity=None, confidence=Confidence.HIGH, location=loc,
                                evidence=[ctx.evidence("expression", expr.raw, loc,
                                                        "Untrusted expression inside script: — it is evaluated as code")],
                                explanation=(f"`{expr.raw}` is interpolated into the `script:` input of "
                                             "`actions/github-script`. The script is evaluated as JavaScript, "
                                             "so attacker-controlled text becomes code."),
                                why_it_matters="A crafted PR title or body can execute arbitrary JavaScript in the job, with its token and secrets.",
                                remediation="Pass values via `env:` or action inputs and read them from `process.env` / `context` — never interpolate untrusted data into `script:`.",
                                secure_example=("uses: actions/github-script@<sha>  # v7\n"
                                                "with:\n  script: |\n    const title = process.env.TITLE\n"
                                                "env:\n  TITLE: ${{ github.event.pull_request.title }}"),
                                logical_location=f"jobs.{job_id}.steps[{idx}].with",
                                evidence_key=expr.raw)
                            break
            if step.run and self._EVAL_RE.search(step.run):
                for expr, loc in run_expressions(step):
                    for path in expr.paths:
                        if classify_context(path, fork) in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN):
                            yield ctx.make_finding(
                                self, title=f"Untrusted data evaluated as code ({path})",
                                severity=None, confidence=Confidence.HIGH, location=loc,
                                evidence=[ctx.evidence("expression", expr.raw, loc,
                                                        "Untrusted expression inside an evaluated command")],
                                explanation=(f"`{expr.raw}` is interpolated into a command that evaluates "
                                             "its argument as code (`node -e` / `python -c` / ...). "
                                             "Attacker-controlled text becomes code."),
                                why_it_matters="A crafted PR title or body can execute arbitrary code in the job, with its token and secrets.",
                                remediation="Write the value to a file or pass it via `env:` and read it from the program — never interpolate untrusted data into an evaluated command.",
                                secure_example="env:\n  TITLE: ${{ github.event.pull_request.title }}\nrun: python3 -c \"import os; print(os.environ['TITLE'])\"",
                                logical_location=f"jobs.{job_id}.steps[{idx}].run",
                                evidence_key=expr.raw)
                            break
