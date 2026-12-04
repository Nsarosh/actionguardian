"""Family E — events & trust boundaries: AG012, AG013, AG014, AG015 (PLAN.md §2).

AG012/AG013/AG014 overlap by design (three views of the same attack surface).
AG013 skips a job already flagged by AG012 on the same job — it must not
de-duplicate AG014 away (AG014 is independent).
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from actionguardian.expressions import TrustLevel, classify_context, extract_expressions
from actionguardian.findings import Confidence, Finding, Severity
from actionguardian.model import Job
from actionguardian.rules._helpers import HARDENING_DOC, is_checkout_step, iter_steps
from actionguardian.rules.base import Rule, RuleContext, RuleMetadata
from actionguardian.taint import job_is_privileged

PWN_DOC = "https://securitylab.github.com/research/github-actions-preventing-pwn-requests/"
REFS = (HARDENING_DOC, PWN_DOC)

_PR_HEAD_PATHS = ("github.event.pull_request.head.sha", "github.event.pull_request.head.ref",
                  "github.head_ref")
_GIT_PR_RE = re.compile(r"\bgit\s+(fetch|checkout)\b[^\n]*(pull_request\.head|head_ref|refs/pull/)")
_FORK_TRIGGERS_AG013 = ("pull_request_target", "workflow_run", "issue_comment")


def _checkout_pr_head(step, fork_trigger: bool) -> str | None:
    """Return the offending ref expression if a checkout step checks out PR head."""
    if not is_checkout_step(step):
        return None
    ref_value = step.with_.get("ref", "") or ""
    for expr in extract_expressions(ref_value):
        for path in expr.paths:
            if path in _PR_HEAD_PATHS or path.startswith("github.event.pull_request.head."):
                return expr.raw
            if classify_context(path, fork_trigger) in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN):
                return expr.raw
    repo_value = step.with_.get("repository", "") or ""
    for expr in extract_expressions(repo_value):
        for path in expr.paths:
            if classify_context(path, fork_trigger) in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN):
                return expr.raw
    return None


def _job_has_ag012(wf, job: Job) -> bool:
    if not (wf.triggers.has_trigger("pull_request_target") or wf.triggers.has_trigger("workflow_run")):
        return False
    fork = wf.triggers.is_fork_controllable()
    for step in job.steps:
        if _checkout_pr_head(step, fork):
            return True
        if step.run and _GIT_PR_RE.search(step.run):
            return True
    return False


class AG012PullRequestTargetCheckout(Rule):
    metadata = RuleMetadata(
        id="AG012", name="pull-request-target-checkout", title="`pull_request_target` checks out PR code",
        default_severity=Severity.CRITICAL,
        description="A `pull_request_target` (or `workflow_run`) workflow checks out the PR head — the pwn-request pattern.",
        references=REFS, categories=("events", "pwn-request"))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        wf = ctx.workflow
        if not (wf.triggers.has_trigger("pull_request_target") or wf.triggers.has_trigger("workflow_run")):
            return
        fork = wf.triggers.is_fork_controllable()
        for job_id, job, idx, step in iter_steps(wf):
            hit = _checkout_pr_head(step, fork)
            if hit:
                loc = step.field_ranges.get(f"jobs.{job_id}.steps[{idx}].with") or step.source
                yield ctx.make_finding(
                    self, title="Privileged workflow checks out attacker-controlled PR code",
                    severity=None, confidence=Confidence.HIGH, location=loc,
                    evidence=[ctx.evidence("expression", hit, loc,
                                            "Checkout ref comes from the pull request head")],
                    explanation=(f"This workflow runs on `pull_request_target` (or `workflow_run`) with a "
                                 f"privileged token, and step `{step.name or step.id or idx}` checks out "
                                 f"the PR head (`{hit}`). The checked-out code is attacker-controlled and "
                                 "runs with the privileged token and secrets."),
                    why_it_matters="This is the pwn-request pattern: anyone who opens a pull request gets arbitrary code execution with write access and secrets, no review required.",
                    remediation="Use `pull_request` for building untrusted code. Keep `pull_request_target` only for labeling/commenting, without checking out the PR head — check out the base ref instead.",
                    secure_example="on: pull_request_target\njobs:\n  label:\n    steps:\n      - uses: actions/checkout@<sha>  # v4\n        with:\n          ref: ${{ github.event.pull_request.base.sha }}",
                    logical_location=f"jobs.{job_id}.steps[{idx}].with",
                    evidence_key=hit)
            elif step.run and _GIT_PR_RE.search(step.run):
                from actionguardian.rules._helpers import step_run_location
                offset = next(i for i, line in enumerate(step.run.split("\n")) if _GIT_PR_RE.search(line))
                loc = step_run_location(step, offset)
                yield ctx.make_finding(
                    self, title="Privileged workflow manually checks out PR code",
                    severity=None, confidence=Confidence.HIGH, location=loc,
                    evidence=[ctx.evidence("expression", step.run.split("\n")[offset].strip(), loc,
                                            "Manual git fetch/checkout of the PR ref")],
                    explanation="This workflow runs on a privileged trigger and manually fetches/checks out PR code with git. The checked-out code is attacker-controlled and runs with the privileged token.",
                    why_it_matters="This is the pwn-request pattern: anyone who opens a pull request gets arbitrary code execution with write access and secrets.",
                    remediation="Do not check out PR code in a privileged workflow. Use `pull_request` for building untrusted code.",
                    secure_example="on: pull_request\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@<sha>  # v4",
                    logical_location=f"jobs.{job_id}.steps[{idx}].run",
                    evidence_key=step.run.split("\n")[offset].strip())


class AG013RiskyCombo(Rule):
    metadata = RuleMetadata(
        id="AG013", name="risky-event-permission-execution-combo", title="Risky event + permission + execution combination",
        default_severity=Severity.HIGH,
        description="A workflow combines two of: a fork-controllable trigger, a write token / `secrets: inherit`, execution of untrusted code.",
        references=REFS, categories=("events",))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        wf = ctx.workflow
        fork = wf.triggers.is_fork_controllable()
        for job_id, job in wf.jobs.items():
            if _job_has_ag012(wf, job):
                continue  # AG012 already owns this job
            legs: list[str] = []
            if any(wf.triggers.has_trigger(t) for t in _FORK_TRIGGERS_AG013):
                legs.append("fork-controllable trigger")
            # Leg (b) is a WRITE token or secrets: inherit — not merely a
            # privileged trigger (workflow_run runs with secrets but may
            # still hold a read-only token) and not a self-hosted runner.
            # The token is judged by the job's EFFECTIVE permissions:
            # job-level permissions replace workflow-level ones, so a job
            # that narrows to `contents: read` does not hold a write token
            # even when the workflow-level block grants write.
            from actionguardian.model import effective_permissions
            write_token = (effective_permissions(wf, job).has_any_write()
                           or job.secrets == "inherit")
            if write_token:
                legs.append("write token / secrets: inherit")
            # Leg (c): execution of untrusted code — checkout of PR code
            # (a PR-head ref, or the merge commit under `pull_request`), or
            # a run: block interpolating untrusted event data. A plain
            # checkout of the base ref under pull_request_target is NOT
            # untrusted-code execution.
            untrusted_exec = False
            for step in job.steps:
                if _checkout_pr_head(step, fork) or is_checkout_step(step) and wf.triggers.has_trigger("pull_request"):
                    untrusted_exec = True
                if step.run:
                    for expr in extract_expressions(step.run):
                        if any(classify_context(p, fork) in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN) for p in expr.paths):
                            untrusted_exec = True
            if untrusted_exec:
                legs.append("execution of untrusted code")
            if len(legs) >= 2:
                yield ctx.make_finding(
                    self, title=f"Job `{job_id}` combines {len(legs)} risky factors: {'; '.join(legs)}",
                    severity=None, confidence=Confidence.MEDIUM, location=job.source,
                    evidence=[ctx.evidence("config-value", "; ".join(legs), job.source,
                                            "Two legs of the exploit triangle are present")],
                    explanation=(f"Job `{job_id}` combines {len(legs)} of the three risky factors — "
                                 f"{'; '.join(legs)}. Any two legs are enough for a privilege-escalation "
                                 "path if the third appears or is assumed."),
                    why_it_matters="A fork-controllable trigger plus a write token plus untrusted code execution is the shape of a pwn request; this job is two thirds of the way there.",
                    remediation="Break one leg of the triangle: narrow the trigger, apply least-privilege permissions, or stop executing untrusted code in this job.",
                    secure_example=f"jobs:\n  {job_id}:\n    permissions:\n      contents: read",
                    logical_location=f"jobs.{job_id}",
                    evidence_key=";".join(sorted(legs)),
                    assumptions=("The combination is risky as configured; exploitation needs the third factor.",))


class AG014UntrustedCheckout(Rule):
    metadata = RuleMetadata(
        id="AG014", name="untrusted-checkout", title="Untrusted checkout (attacker-controlled ref)",
        default_severity=Severity.HIGH,
        description="`actions/checkout` with a `ref:` (or `repository:`) taken from untrusted event data.",
        references=REFS, categories=("events",))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        wf = ctx.workflow
        fork = wf.triggers.is_fork_controllable()
        for job_id, job, idx, step in iter_steps(wf):
            if not is_checkout_step(step):
                continue
            for field in ("ref", "repository"):
                value = step.with_.get(field, "") or ""
                for expr in extract_expressions(value):
                    for path in expr.paths:
                        if classify_context(path, fork) in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN):
                            loc = step.field_ranges.get(f"jobs.{job_id}.steps[{idx}].with") or step.source
                            yield ctx.make_finding(
                                self, title=f"Checkout uses an attacker-controlled {field}",
                                severity=None, confidence=Confidence.HIGH, location=loc,
                                evidence=[ctx.evidence("expression", expr.raw, loc,
                                                        f"Checkout {field} comes from untrusted event data")],
                                explanation=(f"`actions/checkout` is given `{field}: {expr.raw}`, whose "
                                             "value is attacker-controlled. The workflow checks out whatever "
                                             "ref the attacker names."),
                                why_it_matters="An attacker can point the checkout at a malicious ref and have its code run in this job.",
                                remediation="Check out the merge commit or the base ref, or validate the ref against an allowlist before checking it out.",
                                secure_example="uses: actions/checkout@<sha>  # v4\nwith:\n  ref: ${{ github.event.pull_request.base.sha }}",
                                logical_location=f"jobs.{job_id}.steps[{idx}].with",
                                evidence_key=expr.raw)
                            break


_EXEC_RE = re.compile(r"(^|\s)(\./|bash\s|sh\s|python3?\s|node\s|chmod\s+\+x|tar\s|unzip\s)")


class AG015WorkflowRunArtifact(Rule):
    metadata = RuleMetadata(
        id="AG015", name="workflow-run-artifact-trust", title="Workflow-run / artifact trust-boundary review",
        default_severity=Severity.MEDIUM,
        description="A `workflow_run`-triggered workflow downloads artifacts and then runs them or uses them with a privileged token, without validation.",
        references=REFS, categories=("events", "artifacts"))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        wf = ctx.workflow
        if not wf.triggers.has_trigger("workflow_run"):
            return
        for job_id, job in wf.jobs.items():
            download_idx = None
            download_step = None
            for idx, step in enumerate(job.steps):
                if step.uses and step.uses.startswith("actions/download-artifact@"):
                    download_idx, download_step = idx, step
                    break
            if download_step is None:
                continue
            # download_idx is set in the same assignment as download_step.
            if download_idx is None:
                continue
            _privileged, _reasons = job_is_privileged(wf, job_id)
            for idx, step in enumerate(job.steps):
                if idx <= download_idx or not step.run:
                    continue
                if _EXEC_RE.search(step.run):
                    from actionguardian.rules._helpers import step_run_location
                    offset = next(i for i, line in enumerate(step.run.split("\n")) if _EXEC_RE.search(line))
                    loc = step_run_location(step, offset)
                    yield ctx.make_finding(
                        self, title="Artifact from a less-trusted run is executed without validation",
                        severity=None, confidence=Confidence.MEDIUM, location=loc,
                        evidence=[
                            ctx.evidence("reference", download_step.uses or "actions/download-artifact", download_step.source,
                                         "Artifact downloaded from the triggering workflow"),
                            ctx.evidence("expression", step.run.split("\n")[offset].strip(), loc,
                                         "Downloaded content is executed here")],
                        explanation=("This `workflow_run`-triggered workflow downloads an artifact produced by a "
                                     "less-trusted run and then executes its contents. Artifacts are data, not "
                                     "code — a poisoned artifact runs with this job's privileged token."),
                        why_it_matters="If the triggering run was attacker-influenced, its artifact can carry a payload that executes here with write access and secrets.",
                        remediation="Validate artifact contents as bounded data before use (checksum, schema check, allowlist). Never execute artifact contents directly.",
                        secure_example="run: |\n  sha256sum -c artifact.sha256\n  python3 validate.py artifact.json",
                        logical_location=f"jobs.{job_id}.steps[{idx}].run",
                        evidence_key=f"{download_step.uses}|{step.run.split(chr(10))[offset].strip()}",
                        assumptions=("The downloaded artifact is assumed to be the one executed here; validation state cannot be determined statically.",))
                    break
