"""Family C — secrets: AG010, AG011 (PLAN.md §2)."""
from __future__ import annotations

import re
from collections.abc import Iterable

from actionguardian.expressions import (
    TrustLevel,
    classify_context,
    extract_expressions,
)
from actionguardian.findings import Confidence, Finding, Severity
from actionguardian.rules._helpers import HARDENING_DOC, iter_steps, run_expressions
from actionguardian.rules.base import Rule, RuleContext, RuleMetadata
from actionguardian.taint import _DOLLAR_VAR_RE, job_is_privileged

REFS = (HARDENING_DOC,
        "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-secrets-in-a-workflow")

_EXTERNAL_RE = re.compile(r"\b(curl|wget)\b[^#\n]*|^\s*gh\s+api\b|^\s*git\s+push\b", re.MULTILINE)
_PRINT_RE = re.compile(r"\b(echo|printf|printenv|print|env|set)\b")


def _secret_exprs(text: str | None):
    if not text:
        return
    for expr in extract_expressions(text):
        if any(classify_context(p) is TrustLevel.SECRET for p in expr.paths):
            yield expr


class AG010SecretExposed(Rule):
    metadata = RuleMetadata(
        id="AG010", name="secret-exposed", title="Secret exposed in logs / output",
        default_severity=Severity.HIGH,
        description="A secret is interpolated into a `run:` block, printed, written to an output, or included in an artifact path.",
        references=REFS, categories=("secrets",))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        wf = ctx.workflow
        for job_id, job, idx, step in iter_steps(wf):
            # (a) direct ${{ secrets.* }} in run:
            if step.run:
                for expr, loc in run_expressions(step):
                    if any(classify_context(p) is TrustLevel.SECRET for p in expr.paths):
                        yield self._finding(ctx, job_id, idx, step, loc, expr.raw,
                                            "Secret interpolated directly into a run block")
            # (b) $VAR holding a secret printed with echo/printf/printenv
            secret_vars = (ctx.taint.secret_env.get((job_id, idx), set()) if ctx.taint else set())
            if step.run and secret_vars:
                for offset, line in enumerate(step.run.split("\n")):
                    if not _PRINT_RE.search(line):
                        continue
                    for m in _DOLLAR_VAR_RE.finditer(line):
                        if m.group(1) in secret_vars:
                            from actionguardian.rules._helpers import step_run_location
                            loc = step_run_location(step, offset)
                            yield self._finding(ctx, job_id, idx, step, loc, line.strip(),
                                                f"Secret env var ${m.group(1)} printed to logs")
                            break
            # (c) secret in a step/job output value
            for out_name, value in step.outputs.items():
                for expr in _secret_exprs(value):
                    loc = step.field_ranges.get(f"jobs.{job_id}.steps[{idx}].outputs") or step.source
                    yield self._finding(ctx, job_id, idx, step, loc, expr.raw,
                                        f"Secret written to step output `{out_name}`")
        for job_id, job in wf.jobs.items():
            for out_name, value in job.outputs.items():
                for expr in _secret_exprs(value):
                    loc = job.field_ranges.get(f"jobs.{job_id}.outputs") or job.source
                    yield self._finding(ctx, job_id, 0, None,
                                        loc, expr.raw, f"Secret written to job output `{out_name}`",
                                        logical=f"jobs.{job_id}.outputs")

    def _finding(self, ctx, job_id, idx, step, loc, text, title, job=None,
                     logical=None):
        return ctx.make_finding(
            self, title=title, severity=None, confidence=Confidence.HIGH, location=loc,
            evidence=[ctx.evidence("expression", text, loc, "Secret value reaches logs, outputs, or artifacts")],
            explanation=(f"A secret value ({text}) reaches a place where it can be recorded: "
                         "logs, step/job outputs, or artifact contents. Secrets printed to logs "
                         "stay visible to anyone who can read the run's logs."),
            why_it_matters="A leaked secret can be reused by anyone who reads the logs — including fork authors, if the run is on a pull request.",
            remediation=("Never print secrets. Pass them via `env:` to the command that needs them, "
                         "and use `::add-mask::` if a value might appear in output. Do not put secrets in outputs or artifact paths."),
            secure_example="env:\n  MY_TOKEN: ${{ secrets.MY_TOKEN }}\nrun: echo \"$MY_TOKEN\" | docker login -u myuser --password-stdin",
            logical_location=logical or f"jobs.{job_id}.steps[{idx}].run",
            evidence_key=text)


class AG011Exfiltration(Rule):
    metadata = RuleMetadata(
        id="AG011", name="exfiltration", title="Secret or tainted data exfiltrated",
        default_severity=Severity.HIGH,
        description="A secret (or tainted value) is sent to an external destination — curl/wget URL or header, `gh api`, `git push`, or an uploaded artifact.",
        references=REFS, needs_taint=True, categories=("secrets", "exfiltration"))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        wf = ctx.workflow
        fork = wf.triggers.is_fork_controllable()
        for job_id, job, idx, step in iter_steps(wf):
            # Artifact upload carrying a secret path. This branch must run
            # before the `run:` guard below: upload-artifact steps have no
            # `run:` block, so the guard would skip them entirely.
            if step.uses and step.uses.startswith("actions/upload-artifact@"):
                path_value = step.with_.get("path", "")
                for expr in _secret_exprs(path_value):
                    loc = step.field_ranges.get(f"jobs.{job_id}.steps[{idx}].with") or step.source
                    yield self._finding(ctx, job_id, idx, loc, path_value, expr.raw,
                                        "Secret included in an uploaded artifact path",
                                        Severity.HIGH,
                                        logical_location=f"jobs.{job_id}.steps[{idx}].with")
            if not step.run:
                continue
            privileged, _ = job_is_privileged(wf, job_id)
            secret_vars = (ctx.taint.secret_env.get((job_id, idx), set()) if ctx.taint else set())
            for offset, line in enumerate(step.run.split("\n")):
                if not _EXTERNAL_RE.search(line):
                    continue
                from actionguardian.rules._helpers import step_run_location
                loc = step_run_location(step, offset)
                secret_hit = None
                for expr in extract_expressions(line):
                    if any(classify_context(p) is TrustLevel.SECRET for p in expr.paths):
                        secret_hit = expr.raw
                for m in _DOLLAR_VAR_RE.finditer(line):
                    if m.group(1) in secret_vars:
                        secret_hit = f"${m.group(1)}"
                tainted_hit = None
                for expr in extract_expressions(line):
                    if any(classify_context(p, fork) in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN) for p in expr.paths):
                        tainted_hit = expr.raw
                if secret_hit:
                    yield self._finding(ctx, job_id, idx, loc, line.strip(), secret_hit,
                                        "Secret sent to an external destination", Severity.HIGH)
                elif tainted_hit:
                    sev = Severity.HIGH if privileged else Severity.MEDIUM
                    yield self._finding(ctx, job_id, idx, loc, line.strip(), tainted_hit,
                                        "Tainted data sent to an external destination", sev)

    def _finding(self, ctx, job_id, idx, loc, text, hit, title, severity,
                 logical_location: str | None = None):
        return ctx.make_finding(
            self, title=title, severity=severity, confidence=Confidence.HIGH, location=loc,
            evidence=[ctx.evidence("expression", hit, loc,
                                    "Secret/tainted value is an argument to an external call")],
            explanation=(f"`{hit}` is passed to an external call (`{text[:80]}`). "
                         "Data sent to a third party leaves the repository's control — and if "
                         "the destination is attacker-influenced, the data goes to the attacker."),
            why_it_matters="Secrets sent to an external server can be harvested; tainted data sent out can leak internal values or confirm an injection path.",
            remediation="Do not send secrets or untrusted data to third parties. Pin the destination, review exactly what is transmitted, and keep secrets out of URLs and artifact contents.",
            secure_example="run: curl --fail https://example.com/health",
            logical_location=logical_location or f"jobs.{job_id}.steps[{idx}].run",
            evidence_key=hit)
