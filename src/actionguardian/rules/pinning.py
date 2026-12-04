"""Family A — dependency pinning: AG001, AG002, AG003 (PLAN.md §2).

AG001 (High): mutable tag. AG002 (Critical): branch / no ref. A bare SHA
without a version comment is a Low note under AG001's implementation.
AG003 (High): expression in `uses:`, Docker action without a digest, local
path escaping the repo.
"""
from __future__ import annotations

from typing import Iterable

from actionguardian.expressions import parse_action_ref, ref_kind
from actionguardian.findings import Confidence, Finding, Severity
from actionguardian.rules._helpers import HARDENING_DOC, iter_steps, uses_line_has_version_comment
from actionguardian.rules.base import Rule, RuleContext, RuleMetadata

REFS = (HARDENING_DOC,
        "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions")


def _sha_ref(owner: str, repo: str, ref: str) -> str:
    return f"{owner}/{repo}@{ref}" if owner else f"{repo}@{ref}"


class _PinningRule(Rule):
    """Shared `uses:` iteration for AG001/AG002."""

    def _each_uses(self, ctx: RuleContext):
        for job_id, job, idx, step in iter_steps(ctx.workflow):
            if step.uses:
                loc = step.field_ranges.get(f"jobs.{job_id}.steps[{idx}].uses") or step.source
                yield step.uses, loc, f"jobs.{job_id}.steps[{idx}].uses"
        for job_id, job in ctx.workflow.jobs.items():
            if job.uses:
                loc = job.field_ranges.get(f"jobs.{job_id}.uses") or job.source
                yield job.uses, loc, f"jobs.{job_id}.uses"

    def _finding(self, ctx, raw_uses, location, logical, *, title, explanation,
                 why, remediation, example, severity, evidence_key, note):
        return ctx.make_finding(
            self, title=title, severity=severity, confidence=Confidence.HIGH,
            location=location,
            evidence=[ctx.evidence("reference", raw_uses, location, note)],
            explanation=explanation, why_it_matters=why, remediation=remediation,
            secure_example=example, logical_location=logical, evidence_key=evidence_key)


class AG001UnpinnedTag(_PinningRule):
    metadata = RuleMetadata(
        id="AG001", name="unpinned-action-tag", title="Unpinned action (mutable tag)",
        default_severity=Severity.HIGH,
        description="A `uses:` reference pins an action to a mutable tag instead of a full commit SHA.",
        references=REFS, categories=("pinning", "supply-chain"))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for raw_uses, loc, logical in self._each_uses(ctx):
            ref = parse_action_ref(raw_uses)
            if ref is None or ref.kind not in ("action", "reusable-workflow"):
                continue
            kind = ref_kind(ref.ref)
            if kind == "tag":
                yield self._finding(
                    ctx, raw_uses, loc, logical,
                    title=f"Action pinned to mutable tag @{ref.ref}",
                    explanation=(f"`{raw_uses}` pins the action to the tag `{ref.ref}`. "
                                 "Tags are mutable: the upstream maintainer (or an attacker who "
                                 "compromises the tag) can repoint the tag at different code, and "
                                 "the workflow will silently run it."),
                    why=("A compromised or repointed tag turns a trusted workflow into "
                         "arbitrary code execution with the workflow's token and secrets."),
                    remediation=("Pin the action to a full 40-hex commit SHA and keep the version "
                                 "as a trailing comment so Dependabot/Renovate can update it. "
                                 "Use pinact or Dependabot to manage pins."),
                    example=f"uses: {_sha_ref(ref.owner, ref.repo, '<full-40-hex-sha>')}  # {ref.ref}",
                    severity=None, evidence_key=raw_uses,
                    note="A tag can be moved to different code")
            elif kind == "sha" and not uses_line_has_version_comment(ctx.workflow, loc.line):
                yield self._finding(
                    ctx, raw_uses, loc, logical,
                    title="SHA pin without a version comment",
                    explanation=("This action is pinned to a full commit SHA, which is the safe "
                                 "form — but there is no trailing version comment (e.g. `# v4`), "
                                 "so automated updaters cannot tell which release the SHA belongs to."),
                    why=("Without a version comment, pins rot: nobody updates them, and the "
                         "workflow silently stays on an old, possibly vulnerable version."),
                    remediation="Add a trailing version comment, e.g. `uses: owner/repo@<sha> # v4.2.2`.",
                    example=f"uses: {_sha_ref(ref.owner, ref.repo, ref.ref)}  # vX.Y.Z",
                    severity=Severity.LOW, evidence_key=raw_uses + "#no-comment",
                    note="SHA pin is safe, but no version comment for Dependabot/Renovate")


class AG002UnpinnedBranch(_PinningRule):
    metadata = RuleMetadata(
        id="AG002", name="unpinned-action-branch", title="Unpinned action (branch / no ref)",
        default_severity=Severity.CRITICAL,
        description="A `uses:` reference uses a branch ref (or no ref), which moves on every push.",
        references=REFS, categories=("pinning", "supply-chain"))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for raw_uses, loc, logical in self._each_uses(ctx):
            ref = parse_action_ref(raw_uses)
            if ref is None or ref.kind not in ("action", "reusable-workflow"):
                continue
            kind = ref_kind(ref.ref)
            if kind in ("branch", "none"):
                label = f"@{ref.ref}" if ref.ref else "(no ref)"
                yield self._finding(
                    ctx, raw_uses, loc, logical,
                    title=f"Action pinned to branch or no ref {label}",
                    explanation=(f"`{raw_uses}` uses {label}. A branch ref can move on every "
                                 "push, so the workflow runs whatever code is at the tip at run "
                                 "time — there is no stable, reviewable version."),
                    why=("Any push to that branch — including a compromised maintainer "
                         "account — immediately changes what runs in this workflow, with "
                         "its token and secrets."),
                    remediation=("Pin the action to a full 40-hex commit SHA and keep the version "
                                 "as a trailing comment, e.g. "
                                 "`uses: owner/repo@<full-sha> # vX.Y.Z`."),
                    example=f"uses: {_sha_ref(ref.owner, ref.repo, '<full-40-hex-sha>')}  # vX.Y.Z",
                    severity=None, evidence_key=raw_uses,
                    note="A branch moves on every push; no ref defaults to the default branch")


class AG003SuspiciousRef(_PinningRule):
    metadata = RuleMetadata(
        id="AG003", name="suspicious-action-ref", title="Suspicious or tainted action reference",
        default_severity=Severity.HIGH,
        description="A `uses:` value contains an expression, a Docker action without a digest, or a local path escaping the repo.",
        references=REFS, categories=("pinning", "supply-chain"))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        for raw_uses, loc, logical in self._each_uses(ctx):
            ref = parse_action_ref(raw_uses)
            if ref is None:
                continue
            if ref.kind == "expression":
                yield self._finding(
                    ctx, raw_uses, loc, logical,
                    title="Action reference contains an expression",
                    explanation=(f"`{raw_uses}` selects the action or its ref from an expression. "
                                 "If any part of that expression is attacker-influenced, the workflow "
                                 "can be made to run an attacker-chosen action."),
                    why="An attacker who controls the ref can substitute arbitrary code that runs with the workflow's token and secrets.",
                    remediation="Use a literal `owner/repo@<sha>` reference only. If the ref must vary, validate it against an allowlist in an earlier step and fail closed.",
                    example="uses: actions/checkout@<full-40-hex-sha>  # v4",
                    severity=None, evidence_key=raw_uses,
                    note="The action (or its ref) is chosen by an expression at run time")
            elif ref.kind == "docker" and not ref.digest:
                yield self._finding(
                    ctx, raw_uses, loc, logical,
                    title="Docker action without a digest",
                    explanation=(f"`{raw_uses}` runs a Docker action pinned by tag only. "
                                 "Tags are mutable, so the image can change without any workflow change."),
                    why="A repointed image tag runs attacker-controlled code inside the job.",
                    remediation="Pin the image by digest, e.g. `docker://image:tag@sha256:<digest>`.",
                    example="uses: docker://alpine:3.19@sha256:<digest>",
                    severity=None, evidence_key=raw_uses,
                    note="Docker image pinned by tag only")
            elif ref.kind == "local" and ref.path.startswith("../"):
                yield self._finding(
                    ctx, raw_uses, loc, logical,
                    title="Local action path escapes the repository",
                    explanation=(f"`{raw_uses}` references a local action outside the repository. "
                                 "Its contents are not versioned with this workflow and may not exist on the runner."),
                    why="Code outside the repo boundary is not reviewed with the workflow and can differ between runners.",
                    remediation="Keep local actions inside the repository and reference them with `./path/to/action`.",
                    example="uses: ./local-action",
                    severity=None, evidence_key=raw_uses,
                    note="Local action path leaves the repo")
