"""Family B — permissions: AG004, AG005, AG006 (PLAN.md §2).

AG004 never flags ``security-events: write`` (required for SARIF upload).
AG005 fires only when no permissions block exists anywhere.

AG006 — Round 2 decision (2026-12-04): the PLAN's leg (a) — "a job grants
a write scope the workflow-level block denies or omits" — is REMOVED.
GitHub semantics are that job-level ``permissions:`` *replace* the
workflow-level block for that job, so a restrictive workflow-level block
plus a per-job write grant is the documented least-privilege pattern, not
an inconsistency: the effective permission is exactly the job-level value.
Flagging it contradicted AG004's own remediation ("move write scopes to
the specific jobs that need them") and its suggested fix ("make the
workflow-level block match") widened the workflow-level block — the exact
shape AG013 then flags. AG006 now covers only (b) ``secrets: inherit``.
The rule ID, slug, and default severity are unchanged.
"""
from __future__ import annotations

from collections.abc import Iterable

from actionguardian.findings import Confidence, Finding, Severity
from actionguardian.model import Permissions
from actionguardian.rules._helpers import HARDENING_DOC
from actionguardian.rules.base import Rule, RuleContext, RuleMetadata

REFS = (HARDENING_DOC,
        "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-the-built-in-github_token-permissions")
WRITE_SCOPES = ("contents", "packages", "actions", "id-token")


class AG004ExcessivePermissions(Rule):
    metadata = RuleMetadata(
        id="AG004", name="excessive-permissions", title="Excessive token permissions",
        default_severity=Severity.HIGH,
        description="`permissions: write-all`, or a broad write scope at workflow level when no job narrows it.",
        references=REFS, categories=("permissions",))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        wf = ctx.workflow
        wf_perms = Permissions(wf.permissions)
        if wf_perms.is_write_all:
            loc = wf.field_ranges.get("permissions") or wf.source
            yield ctx.make_finding(
                self, title="Workflow grants `permissions: write-all`",
                severity=None, confidence=Confidence.HIGH, location=loc,
                evidence=[ctx.evidence("config-value", "permissions: write-all", loc,
                                        "The GITHUB_TOKEN can write to everything")],
                explanation="The workflow grants the GITHUB_TOKEN write access to every scope. Any flaw in any job — an injection, a compromised action — becomes full repository write access.",
                why_it_matters="With write-all, a single script injection can push code, open releases, or rewrite the repository.",
                remediation="Set top-level `permissions: {}` (or `contents: read`) and grant only the scopes each job needs, per job.",
                secure_example="permissions:\n  contents: read\njobs:\n  build:\n    permissions:\n      contents: write",
                logical_location="permissions", evidence_key="write-all")
            return
        write_scopes = [s for s in WRITE_SCOPES if wf_perms.scope_level(s) == "write"]
        if write_scopes:
            jobs_narrow = wf.jobs and all(Permissions(j.permissions).raw is not None for j in wf.jobs.values())
            if not jobs_narrow:
                loc = wf.field_ranges.get("permissions") or wf.source
                yield ctx.make_finding(
                    self, title=f"Workflow grants broad write permissions ({', '.join(write_scopes)})",
                    severity=None, confidence=Confidence.HIGH, location=loc,
                    evidence=[ctx.evidence("config-value", f"permissions: {', '.join(write_scopes)}: write", loc,
                                            "Broad write scopes at workflow level, not narrowed per job")],
                    explanation=(f"The workflow grants write access to {', '.join(write_scopes)} to every job, "
                                 "and not every job narrows its own permissions. Jobs that only need to read inherit write access."),
                    why_it_matters="A flaw in any job inherits these write scopes, turning a read-only job into a privilege-escalation path.",
                    remediation="Move write scopes to the specific jobs that need them; keep the top level at `permissions: {}` or `contents: read`.",
                    secure_example="permissions:\n  contents: read\njobs:\n  release:\n    permissions:\n      contents: write",
                    logical_location="permissions", evidence_key=",".join(write_scopes))
        for job_id, job in wf.jobs.items():
            if Permissions(job.permissions).is_write_all:
                loc = job.field_ranges.get(f"jobs.{job_id}.permissions") or job.source
                yield ctx.make_finding(
                    self, title=f"Job `{job_id}` grants `permissions: write-all`",
                    severity=None, confidence=Confidence.HIGH, location=loc,
                    evidence=[ctx.evidence("config-value", "permissions: write-all", loc,
                                            "The job's GITHUB_TOKEN can write to everything")],
                    explanation=f"Job `{job_id}` grants the GITHUB_TOKEN write access to every scope. Any flaw in this job becomes full repository write access.",
                    why_it_matters="With write-all, a single script injection in this job can push code, open releases, or rewrite the repository.",
                    remediation="Grant only the scopes this job needs, e.g. `permissions: {contents: read}` plus the specific write scope it uses.",
                    secure_example=f"jobs:\n  {job_id}:\n    permissions:\n      contents: read",
                    logical_location=f"jobs.{job_id}.permissions", evidence_key="write-all")


class AG005MissingPermissions(Rule):
    metadata = RuleMetadata(
        id="AG005", name="missing-permissions", title="Missing permissions block",
        default_severity=Severity.MEDIUM,
        description="No `permissions:` at workflow level and no job-level `permissions:` anywhere — the token inherits the repository default.",
        references=REFS, categories=("permissions",))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        wf = ctx.workflow
        if wf.permissions is not None:
            return
        if any(job.permissions is not None for job in wf.jobs.values()):
            return
        yield ctx.make_finding(
            self, title="No explicit `permissions:` block anywhere",
            severity=None, confidence=Confidence.HIGH, location=wf.source,
            evidence=[ctx.evidence("config-value", "(no permissions block)", wf.source,
                                    "The token inherits the repository default, which may be read-write")],
            explanation="Neither the workflow nor any job declares `permissions:`. The GITHUB_TOKEN then inherits the repository's default permissions, which may be read-write — and which can change without any workflow change.",
            why_it_matters="A repository default of read-write silently grants every job write access, so any other flaw escalates further than the workflow author intended.",
            remediation="Add an explicit top-level `permissions:` block (start with `{}` or `contents: read`) and grant per-job scopes only where needed.",
            secure_example="permissions:\n  contents: read",
            logical_location="permissions", evidence_key="absent")


class AG006PermissionInconsistency(Rule):
    metadata = RuleMetadata(
        id="AG006", name="permission-inconsistency", title="`secrets: inherit` passes all secrets",
        default_severity=Severity.MEDIUM,
        description="A reusable-workflow call uses `secrets: inherit`, passing every secret to the called workflow.",
        references=REFS, categories=("permissions",))

    def check(self, ctx: RuleContext) -> Iterable[Finding]:
        # NOTE (Round 2): the former leg (a) — a job granting a write scope
        # the workflow-level block does not grant — was removed. Job-level
        # permissions REPLACE workflow-level ones, so that shape is the
        # documented least-privilege pattern (restrictive top level +
        # per-job grants), not a defect. See the module docstring.
        wf = ctx.workflow
        for job_id, job in wf.jobs.items():
            if job.secrets == "inherit":
                loc = job.field_ranges.get(f"jobs.{job_id}.secrets") or job.source
                yield ctx.make_finding(
                    self, title=f"Job `{job_id}` passes all secrets with `secrets: inherit`",
                    severity=None, confidence=Confidence.HIGH, location=loc,
                    evidence=[ctx.evidence("config-value", "secrets: inherit", loc,
                                            "Every secret is passed to the called workflow")],
                    explanation=f"Job `{job_id}` calls a reusable workflow with `secrets: inherit`, passing *all* secrets to the called workflow — including ones it does not need.",
                    why_it_matters="A compromised or overly broad called workflow can exfiltrate secrets it never needed, and the blast radius of a secret leak grows to every secret in the repo.",
                    remediation="Pass named secrets explicitly, e.g. `secrets: {MY_TOKEN: ${{ secrets.MY_TOKEN }}}`, instead of `inherit`.",
                    secure_example=f"jobs:\n  {job_id}:\n    uses: owner/repo/.github/workflows/called.yml@<sha>\n    secrets:\n      MY_TOKEN: ${{{{ secrets.MY_TOKEN }}}}",
                    logical_location=f"jobs.{job_id}.secrets", evidence_key="inherit")
