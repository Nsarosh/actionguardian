"""Family F — execution & supply chain: AG016, AG017, AG018 (PLAN.md §2)."""
from __future__ import annotations

import re
from typing import Iterable

from actionguardian.expressions import TrustLevel, classify_context, extract_expressions
from actionguardian.findings import Confidence, Finding, Severity
from actionguardian.rules._helpers import HARDENING_DOC, iter_steps, step_run_location
from actionguardian.rules.base import Rule, RuleContext, RuleMetadata
from actionguardian.taint import job_is_privileged

REFS = (HARDENING_DOC,
        "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions")

_PIPE_RE = re.compile(
    r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(bash|sh|python3?|pwsh|powershell)\b")
_PROC_SUB_RE = re.compile(r"\b(bash|sh|python3?)\s+<\s*\(\s*(curl|wget)\b")


class AG016CurlPipeShell(Rule):
    metadata = RuleMetadata(
        id="AG016", name="curl-pipe-shell", title="Remote script piped into an interpreter",
        default_severity=Severity.HIGH,
        description="`run:` contains `curl … | bash|sh|python|pwsh` (or `wget … | …`, or `bash <(curl …)`).",
        references=REFS, categories=("execution", "supply-chain"))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for job_id, job, idx, step in iter_steps(ctx.workflow):
            if not step.run:
                continue
            seen: set[int] = set()
            for offset, line in enumerate(step.run.split("\n")):
                if offset in seen:
                    continue
                m = _PIPE_RE.search(line) or _PROC_SUB_RE.search(line)
                if m:
                    seen.add(offset)
                    loc = step_run_location(step, offset)
                    yield ctx.make_finding(
                        self, title="Remote script piped into an interpreter",
                        severity=None, confidence=Confidence.HIGH, location=loc,
                        evidence=[ctx.evidence("expression", line.strip(), loc,
                                                "A downloaded script is executed without verification")],
                        explanation=(f"`{line.strip()}` downloads a remote script and pipes it straight "
                                     "into an interpreter. Whatever the server returns at run time is "
                                     "executed — there is no checksum, signature, or review step."),
                        why_it_matters="If the server is compromised (or the connection is tampered with), arbitrary code runs in this job with its token and secrets.",
                        remediation="Download the script, verify its checksum or signature, then execute the verified file — or use a pinned action/package instead.",
                        secure_example="run: |\n  curl --fail -o install.sh https://example.com/install.sh\n  echo \"<sha256>  install.sh\" | sha256sum -c -\n  bash install.sh",
                        logical_location=f"jobs.{job_id}.steps[{idx}].run",
                        evidence_key=line.strip())


class AG017SelfHostedCache(Rule):
    metadata = RuleMetadata(
        id="AG017", name="self-hosted-cache-poisoning", title="Self-hosted runner on untrusted triggers / cache poisoning",
        default_severity=Severity.MEDIUM,
        description="Self-hosted runners on fork-controllable triggers, or cache keys containing untrusted event data.",
        references=REFS, categories=("execution", "runners", "cache"))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        wf = ctx.workflow
        fork = wf.triggers.is_fork_controllable()
        for job_id, job in wf.jobs.items():
            if job.is_self_hosted() and fork:
                yield ctx.make_finding(
                    self, title=f"Job `{job_id}` runs on a self-hosted runner with a fork-controllable trigger",
                    severity=None, confidence=Confidence.MEDIUM, location=job.source,
                    evidence=[ctx.evidence("config-value", str(job.runs_on), job.source,
                                            "Persistent runner keeps state and secrets between runs")],
                    explanation=(f"Job `{job_id}` runs on a self-hosted runner and the workflow has a "
                                 "fork-controllable trigger. Self-hosted runners are persistent: state, "
                                 "credentials, and files survive between runs, so untrusted code can "
                                 "persist and steal secrets from later runs."),
                    why_it_matters="A malicious pull request can compromise the runner itself and exfiltrate secrets from subsequent, trusted runs on the same machine.",
                    remediation="Use GitHub-hosted runners for PR-triggered jobs. If self-hosted runners are required, isolate them per trust level and never share one between untrusted and trusted runs.",
                    secure_example=f"jobs:\n  {job_id}:\n    runs-on: ubuntu-latest",
                    logical_location=f"jobs.{job_id}",
                    evidence_key=f"{job_id}:self-hosted",
                    assumptions=("The trigger is fork-controllable; the runner is persistent.",))
            for idx, step in enumerate(job.steps):
                if step.uses and step.uses.startswith("actions/cache@"):
                    key = step.with_.get("key", "") or ""
                    loc = step.field_ranges.get(f"jobs.{job_id}.steps[{idx}].with") or step.source
                    for expr in extract_expressions(key):
                        for path in expr.paths:
                            if classify_context(path, fork) in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN):
                                yield ctx.make_finding(
                                    self, title="Cache key contains untrusted event data",
                                    severity=None, confidence=Confidence.MEDIUM, location=loc,
                                    evidence=[ctx.evidence("expression", expr.raw, loc,
                                                            "Attacker-influenced cache key")],
                                    explanation=(f"The cache key `{key}` contains untrusted event data "
                                                 f"(`{expr.raw}`). An attacker can craft a cache key that "
                                                 "collides with a trusted run's cache and poison it."),
                                    why_it_matters="A poisoned cache is restored by later, trusted runs — the attacker plants code or data that a privileged job then uses.",
                                    remediation="Scope cache keys to trusted values (branch, lockfile hash). Treat caches as untrusted input and validate restored contents.",
                                    secure_example="uses: actions/cache@<sha>  # v4\nwith:\n  key: ${{ runner.os }}-deps-${{ hashFiles('**/package-lock.json') }}",
                                    logical_location=f"jobs.{job_id}.steps[{idx}].with",
                                    evidence_key=expr.raw)
                                break
                    if wf.triggers.has_trigger("pull_request_target"):
                        yield ctx.make_finding(
                            self, title="Cache restore in a `pull_request_target` job",
                            severity=None, confidence=Confidence.MEDIUM, location=step.source,
                            evidence=[ctx.evidence("reference", step.uses or "actions/cache", step.source,
                                                    "Cache restored across the trust boundary")],
                            explanation="This job restores a cache while running under `pull_request_target`. Caches written by less-trusted runs can be restored here, across the trust boundary.",
                            why_it_matters="A poisoned cache entry can inject code or data into this privileged job.",
                            remediation="Do not restore caches in privileged jobs, or scope the key so untrusted runs cannot write the entries this job reads.",
                            secure_example="uses: actions/cache@<sha>  # v4\nwith:\n  key: ${{ runner.os }}-trusted-${{ hashFiles('**/package-lock.json') }}",
                            logical_location=f"jobs.{job_id}.steps[{idx}].uses",
                            evidence_key=f"{job_id}:{idx}:cache-pr-target",
                            assumptions=("The cache may have been written by a less-trusted run.",))


class AG018MissingTimeout(Rule):
    metadata = RuleMetadata(
        id="AG018", name="missing-timeout-container-digest", title="Missing `timeout-minutes` / container not digest-pinned",
        default_severity=Severity.LOW,
        description="A job without `timeout-minutes`, or a `container:` image without a digest.",
        references=REFS, categories=("execution", "hygiene"))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for job_id, job in ctx.workflow.jobs.items():
            if job.steps and job.timeout_minutes is None:
                yield ctx.make_finding(
                    self, title=f"Job `{job_id}` has no `timeout-minutes`",
                    severity=None, confidence=Confidence.HIGH, location=job.source,
                    evidence=[ctx.evidence("config-value", "(no timeout-minutes)", job.source,
                                            "A hung job can hold a token for hours")],
                    explanation=f"Job `{job_id}` has no `timeout-minutes`. A hung job burns runner time and can hold its token for hours.",
                    why_it_matters="Long-lived tokens widen the window for any other flaw in the job to be exploited.",
                    remediation="Add `timeout-minutes: <N>` to every job (e.g. 10–30 for most jobs).",
                    secure_example=f"jobs:\n  {job_id}:\n    timeout-minutes: 10",
                    logical_location=f"jobs.{job_id}",
                    evidence_key=f"{job_id}:no-timeout")
            container = job.container
            image = None
            if isinstance(container, str):
                image = container
            elif isinstance(container, dict):
                image = container.get("image")
            if image and "@sha256:" not in str(image):
                loc = job.field_ranges.get(f"jobs.{job_id}.container") or job.source
                yield ctx.make_finding(
                    self, title=f"Job `{job_id}` container image is not digest-pinned",
                    severity=None, confidence=Confidence.HIGH, location=loc,
                    evidence=[ctx.evidence("reference", str(image), loc,
                                            "Container image pinned by tag only")],
                    explanation=(f"Job `{job_id}` runs in container `{image}`, pinned by tag only. "
                                 "Tags are mutable, so the image can change without any workflow change."),
                    why_it_matters="A repointed image tag runs attacker-controlled code inside the job.",
                    remediation="Pin the container image by digest, e.g. `image: node:20@sha256:<digest>`.",
                    secure_example=f"jobs:\n  {job_id}:\n    container:\n      image: node:20@sha256:<digest>",
                    logical_location=f"jobs.{job_id}.container",
                    evidence_key=f"{job_id}:{image}")
