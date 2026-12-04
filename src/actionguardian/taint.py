"""Cross-step taint analysis (ARCHITECTURE.md §6) — the headline feature.

Builds one per-workflow data-flow graph: untrusted event data is seeded as
tainted, then propagated through ``env:``, ``GITHUB_ENV``/``GITHUB_OUTPUT``
writes, step outputs, job outputs, ``needs:``, and shell variables inside a
single ``run:`` block. Rules ask "does tainted data reach this sink, and by
which path?" and turn the returned path into the finding's evidence chain.

Key subtlety (ARCHITECTURE.md §6.4), implemented exactly: env indirection
sanitizes the *shell* rule (AG007) but NOT the data taint — a value moved
into ``env:`` is still tainted in this graph. Quoting and ``toJSON()`` never
sanitize. Allowlist checks sanitize.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from actionguardian.expressions import (
    TrustLevel,
    classify_context,
    extract_expressions,
)
from actionguardian.findings import Evidence
from actionguardian.model import SourceRange, Step, Workflow

# ---------------------------------------------------------------------------
# Graph representation (ARCHITECTURE.md §6.5)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TaintNode:
    id: str  # e.g. "job.build.step.2.env.TITLE"
    kind: str  # "source" | "env" | "output" | "sink" | "opaque-action" | "shell-var"
    location: SourceRange
    label: str


@dataclass(frozen=True)
class TaintEdge:
    from_id: str
    to_id: str
    kind: str  # "assign" | "env-write" | "output" | "needs" | "shell-var" | "into-action"
    location: SourceRange
    sanitized_by: str | None = None


@dataclass(frozen=True)
class TaintHop:
    kind: str  # human-readable hop kind
    label: str
    location: SourceRange
    path: str | None = None  # expression path this hop read, if any (sanitizer matching)


@dataclass
class TaintInfo:
    """One tainted value: where it came from and the hops it took."""
    source_expr: str  # the exact untrusted expression text, e.g. ${{ github.event.issue.title }}
    source_location: SourceRange
    hops: list[TaintHop] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)

    def with_hop(self, kind: str, label: str, location: SourceRange,
                 path: str | None = None) -> TaintInfo:
        return TaintInfo(self.source_expr, self.source_location,
                         self.hops + [TaintHop(kind, label, location, path)],
                         list(self.assumptions))


@dataclass(frozen=True)
class TaintFlow:
    """A complete source -> ... -> sink path (one AG008 finding)."""
    source_expr: str
    source_location: SourceRange
    hops: tuple[TaintHop, ...]
    sink_step: Step
    sink_job_id: str
    sink_location: SourceRange
    sink_text: str  # the sink line
    sink_kind: str  # "run" | "env" | "output" | "with"
    privileged: bool
    assumptions: tuple[str, ...] = ()

    def evidence_chain(self, workflow_path: str) -> tuple[Evidence, ...]:
        chain = [Evidence(kind="taint-source", text=self.source_expr,
                          location=self.source_location,
                          note="Untrusted source: attacker-controlled event data")]
        for hop in self.hops:
            chain.append(Evidence(kind="taint-hop", text=hop.label,
                                  location=hop.location, note=hop.kind))
        chain.append(Evidence(kind="taint-sink", text=self.sink_text,
                              location=self.sink_location,
                              note=f"Tainted data reaches a {self.sink_kind} sink here"))
        return tuple(chain)


@dataclass
class TaintGraph:
    workflow: Workflow
    nodes: dict[str, TaintNode] = field(default_factory=dict)
    edges: list[TaintEdge] = field(default_factory=list)
    flows: list[TaintFlow] = field(default_factory=list)  # multi-hop flows only (AG008)
    # Per-step bookkeeping rules reuse:
    # (job_id, step_index) -> {var: TaintInfo} for env vars holding tainted data
    tainted_env: dict[tuple[str, int], dict[str, TaintInfo]] = field(default_factory=dict)
    secret_env: dict[tuple[str, int], set[str]] = field(default_factory=dict)
    step_outputs_taint: dict[tuple[str, str, str], TaintInfo] = field(default_factory=dict)
    job_outputs_taint: dict[tuple[str, str], TaintInfo] = field(default_factory=dict)
    sanitizers: list[tuple[str, SourceRange]] = field(default_factory=list)

    def is_tainted_env(self, job_id: str, step_index: int, var: str) -> TaintInfo | None:
        return self.tainted_env.get((job_id, step_index), {}).get(var)

    def flows_to_sink(self, source_expr: str) -> list[TaintFlow]:
        return [f for f in self.flows if f.source_expr == source_expr]


# ---------------------------------------------------------------------------
# Privilege
# ---------------------------------------------------------------------------

def job_is_privileged(workflow: Workflow, job_id: str) -> tuple[bool, list[str]]:
    """A sink is privileged when its job holds a write token, ``secrets:
    inherit``, runs on a self-hosted runner, or the trigger itself runs with
    secrets (``pull_request_target`` / ``workflow_run``). The write token is
    judged by the job's EFFECTIVE permissions (job-level replaces
    workflow-level — see ``model.effective_permissions``): a job that
    narrows to ``contents: read`` is not privileged by a workflow-level
    write grant."""
    from actionguardian.model import effective_permissions
    reasons: list[str] = []
    job = workflow.jobs.get(job_id)
    eff = effective_permissions(workflow, job)
    if eff.has_any_write():
        source = "job" if job is not None and job.permissions is not None else "workflow"
        reasons.append(f"{source} permissions grant write ({', '.join(eff.write_scopes())})")
    if job is not None:
        if job.secrets == "inherit":
            reasons.append("job uses `secrets: inherit`")
        if job.is_self_hosted():
            reasons.append("job runs on a self-hosted runner")
    if workflow.triggers.is_privileged():
        reasons.append(f"trigger {sorted(workflow.triggers.names)} runs with secrets")
    return bool(reasons), reasons


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_GITHUB_ENV_RE = re.compile(
    r"""(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=(.*?)[ \t]*>>[ \t]*"?\$GITHUB_(ENV|OUTPUT)"?[ \t]*$""")
_ECHO_ENV_RE = re.compile(
    r"""(?m)echo[ \t]+["']?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=(.*?)["']?[ \t]*>>[ \t]*"?\$GITHUB_(ENV|OUTPUT)"?""")
_SHELL_ASSIGN_RE = re.compile(r"""(?m)^[ \t]*(?:export[ \t]+|local[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=([^\n]*)""")
_DOLLAR_VAR_RE = re.compile(r"\$(?:\{)?([A-Za-z_][A-Za-z0-9_]*)(?:\})?")
_ALLOWLIST_FROMJSON_RE = re.compile(r"contains\s*\(\s*fromJSON\s*\(", re.IGNORECASE)


def _expr_trust(expr, fork_trigger: bool) -> tuple[TrustLevel, str | None]:
    """Trust of an expression: the worst (least trusted) path it reads."""
    worst = TrustLevel.TRUSTED
    worst_path = None
    for path in expr.paths:
        level = classify_context(path, fork_trigger)
        rank = {TrustLevel.TRUSTED: 0, TrustLevel.TAINTED: 1,
                TrustLevel.UNKNOWN: 2, TrustLevel.UNTRUSTED: 3, TrustLevel.SECRET: 4}[level]
        cur = {TrustLevel.TRUSTED: 0, TrustLevel.TAINTED: 1,
               TrustLevel.UNKNOWN: 2, TrustLevel.UNTRUSTED: 3, TrustLevel.SECRET: 4}[worst]
        if rank > cur:
            worst, worst_path = level, path
    return worst, worst_path


def _value_taint(value: str | None, location: SourceRange, ctx: _BuildCtx,
                 job_id: str | None = None, step_index: int | None = None) -> TaintInfo | None:
    """Taint carried by a raw value string (env:/with:/output value)."""
    if not value:
        return None
    for expr in extract_expressions(value):
        level, _ = _expr_trust(expr, ctx.fork_trigger)
        if level in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN):
            return TaintInfo(source_expr=expr.raw, source_location=location,
                             assumptions=["unknown event data treated as untrusted (fail closed)"]
                             if level is TrustLevel.UNKNOWN else [])
        if level is TrustLevel.TAINTED:
            for path in expr.paths:
                info = ctx.resolve_tainted_ref(path, job_id, step_index)
                if info is not None:
                    return info.with_hop("expression-read", f"reads tainted {path}", location, path=path)
    # NOTE: a literal ``$VAR`` in a YAML value (env:/with:/outputs:) is just
    # text — GitHub does not shell-expand there — so it does not propagate
    # taint. Shell ``$VAR`` expansion is handled separately, inside run:
    # blocks, where it is also safe (env indirection, ARCH §6.4).
    return None


def _value_has_secret(value: str | None, ctx: _BuildCtx,
                      job_id: str | None = None, step_index: int | None = None) -> bool:
    """True if a raw value carries a secret: a ``${{ secrets.* }}``
    expression, or a ``$VAR`` that itself holds a secret."""
    if not value:
        return False
    if any(classify_context(p) is TrustLevel.SECRET
           for e in extract_expressions(value) for p in e.paths):
        return True
    return any(ctx.env_var_is_secret(vm.group(1), job_id, step_index)
               for vm in _DOLLAR_VAR_RE.finditer(value))


def _is_allowlist_check(condition: str | None, source_path: str) -> bool:
    """Recognize an allowlist sanitizer for ``source_path`` in an ``if:``.

    Only equality/allowlist matches against literals count. A substring
    ``contains(value, 'x')`` check is NOT a sanitizer.
    """
    if not condition or not source_path:
        return False
    base = source_path.split(".")[0:4]
    # The check must mention the same event path (or its first segments).
    candidates = [".".join(base[:k]) for k in (4, 3, 2)]
    if not any(c in condition for c in candidates):
        return False
    if _ALLOWLIST_FROMJSON_RE.search(condition) and "contains" in condition:
        return True
    # Equality against a literal:  github.event... == 'literal'
    return bool(
        re.search(r"==\s*['\"][^'\"]+['\"]", condition)
        or re.search(r"['\"][^'\"]+['\"]\s*==", condition)
    )


class _BuildCtx:
    """Mutable build state shared while walking one workflow."""

    def __init__(self, workflow: Workflow):
        self.workflow = workflow
        self.fork_trigger = workflow.triggers.is_fork_controllable()
        self.graph = TaintGraph(workflow=workflow)
        # (scope, var) -> TaintInfo; scope "workflow" / "job:<id>" / "step:<job>:<idx>"
        self.env_taint: dict[tuple[str, str], TaintInfo] = {}
        self.env_secret: dict[tuple[str, str], bool] = {}
        self.step_outputs: dict[tuple[str, str, str], TaintInfo] = {}
        self.job_outputs: dict[tuple[str, str], TaintInfo] = {}
        self.sanitized_sources: set[str] = set()  # expression paths sanitized by allowlist
        # GITHUB_ENV persistence: (job_id, var) -> (writer step index, info).
        # A GITHUB_ENV write is visible to LATER steps in the same job only
        # (GitHub semantics) — never to the writing step itself, and never
        # to another job. YAML step `env:` stays step-scoped (see
        # lookup_env_var); only GITHUB_ENV crosses steps within a job.
        self.github_env: dict[tuple[str, str], tuple[int, TaintInfo]] = {}
        self.github_env_secret: dict[tuple[str, str], int] = {}

    # -- env lookup ------------------------------------------------------
    def lookup_env_var(self, name: str, job_id: str | None = None,
                       step_index: int | None = None) -> TaintInfo | None:
        # Precedence: the reading step's own YAML env, then GITHUB_ENV vars
        # written by earlier steps of the same job (they override job-level
        # YAML env for later steps), then job env, then workflow env.
        if job_id is not None and step_index is not None:
            scope = (f"step:{job_id}:{step_index}", name)
            if scope in self.env_taint:
                return self.env_taint[scope]
        if job_id is not None:
            written = self.github_env.get((job_id, name))
            if written is not None and (step_index is None or written[0] < step_index):
                return written[1]
            scope = (f"job:{job_id}", name)
            if scope in self.env_taint:
                return self.env_taint[scope]
        return self.env_taint.get(("workflow", name))

    def resolve_tainted_ref(self, path: str, job_id: str | None = None,
                            step_index: int | None = None) -> TaintInfo | None:
        """Resolve ``env.X`` / ``steps.<id>.outputs.<n>`` / ``needs.<j>.outputs.<n>``
        as visible from the reading job (``job_id`` / ``step_index``).

        Resolution is job-scoped — a value from another job is only visible
        through a declared ``needs:`` edge (ARCH §6.2: "a job cannot receive
        taint from a job it does not need"), a step output only belongs to
        its own job, and an env var resolves step → job → workflow scopes
        of the reading job. Without a reading job (workflow-level env) only
        workflow scope resolves; ``steps.*`` / ``needs.*`` never do.
        """
        parts = path.split(".")
        if parts[0] == "env" and len(parts) >= 2:
            return self.lookup_env_var(parts[1], job_id, step_index)
        if parts[0] == "steps" and len(parts) >= 4 and parts[2] == "outputs":
            if job_id is None:
                return None
            step_id, out = parts[1], ".".join(parts[3:])
            return self.step_outputs.get((job_id, step_id, out))
        if parts[0] == "needs" and len(parts) >= 4 and parts[2] == "outputs":
            if job_id is None:
                return None
            upstream, out = parts[1], ".".join(parts[3:])
            job = self.workflow.jobs.get(job_id)
            if job is None or upstream not in (job.needs or []):
                return None  # no declared needs: edge — no taint flows
            return self.job_outputs.get((upstream, out))
        return None

    def env_var_is_secret(self, name: str, job_id: str | None = None,
                          step_index: int | None = None) -> bool:
        scopes: list[tuple[str, str]] = []
        if job_id is not None and step_index is not None:
            scopes.append((f"step:{job_id}:{step_index}", name))
        if job_id is not None:
            scopes.append((f"job:{job_id}", name))
        scopes.append(("workflow", name))
        if any(self.env_secret.get(s, False) for s in scopes):
            return True
        # A secret written to $GITHUB_ENV by an earlier step of the same job
        # is visible to later steps (same persistence rule as taint).
        if job_id is not None:
            written = self.github_env_secret.get((job_id, name))
            if written is not None and (step_index is None or written < step_index):
                return True
        return False


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

def build_taint_graph(workflow: Workflow) -> TaintGraph:
    ctx = _BuildCtx(workflow)
    graph = ctx.graph

    # --- Workflow-level env ---------------------------------------------
    for name, value in workflow.env.items():
        loc = workflow.field_ranges.get("env") or workflow.source
        info = _value_taint(value, loc, ctx)
        if info is not None:
            ctx.env_taint[("workflow", name)] = info
        if any(classify_context(p) is TrustLevel.SECRET
               for e in extract_expressions(value) for p in e.paths):
            ctx.env_secret[("workflow", name)] = True

    # --- Jobs in needs order --------------------------------------------
    ordered = _order_jobs(workflow)
    for job_id in ordered:
        job = workflow.jobs[job_id]
        _build_job(ctx, job_id, job)
    # Copy accumulated state onto the graph for rules.
    graph.step_outputs_taint = dict(ctx.step_outputs)
    graph.job_outputs_taint = dict(ctx.job_outputs)
    return graph


def _order_jobs(workflow: Workflow) -> list[str]:
    order: list[str] = []
    seen: set[str] = set()

    def visit(job_id: str) -> None:
        if job_id in seen or job_id not in workflow.jobs:
            return
        seen.add(job_id)
        for dep in workflow.jobs[job_id].needs:
            visit(dep)
        order.append(job_id)

    for job_id in workflow.jobs:
        visit(job_id)
    return order


def _build_job(ctx: _BuildCtx, job_id: str, job) -> None:
    graph = ctx.graph
    job_loc = job.source
    # Job-level env
    for name, value in job.env.items():
        info = _value_taint(value, job_loc, ctx, job_id)
        if info is not None:
            ctx.env_taint[(f"job:{job_id}", name)] = info
        if any(classify_context(p) is TrustLevel.SECRET
               for e in extract_expressions(value) for p in e.paths):
            ctx.env_secret[(f"job:{job_id}", name)] = True
    # Job if: allowlist sanitizers
    if job.if_:
        for expr in extract_expressions(job.if_):
            for path in expr.paths:
                if _is_allowlist_check(job.if_, path):
                    ctx.sanitized_sources.add(path)
                    graph.sanitizers.append((path, job_loc))

    for step_index, step in enumerate(job.steps):
        _build_step(ctx, job_id, job, step_index, step)

    # Job outputs: jobs.<id>.outputs referencing steps/needs outputs.
    for out_name, value in job.outputs.items():
        loc = job.field_ranges.get(f"jobs.{job_id}.outputs") or job_loc
        info = _value_taint(value, loc, ctx, job_id)
        if info is None:
            for expr in extract_expressions(value):
                for path in expr.paths:
                    resolved = ctx.resolve_tainted_ref(path, job_id)
                    if resolved is not None:
                        info = resolved.with_hop(
                            "job-output", f"job output {out_name} from {path}", loc, path=path)
                        break
                if info is not None:
                    break
        if info is not None:
            ctx.job_outputs[(job_id, out_name)] = info
            graph.nodes[f"job.{job_id}.outputs.{out_name}"] = TaintNode(
                id=f"job.{job_id}.outputs.{out_name}", kind="output",
                location=loc, label=f"job output {out_name}")


def _step_env_taint(ctx: _BuildCtx, job_id: str, step_index: int, step: Step) -> None:
    graph = ctx.graph
    for name, value in step.env.items():
        loc = step.field_ranges.get(f"jobs.{job_id}.steps[{step_index}].env") or step.source
        info = _value_taint(value, loc, ctx, job_id, step_index)
        if info is not None:
            key = (f"step:{job_id}:{step_index}", name)
            ctx.env_taint[key] = info
            graph.nodes[f"job.{job_id}.step.{step_index}.env.{name}"] = TaintNode(
                id=f"job.{job_id}.step.{step_index}.env.{name}", kind="env",
                location=loc, label=f"env.{name} in step {step_index}")
            graph.edges.append(TaintEdge(
                from_id=f"source:{info.source_expr}", to_id=f"job.{job_id}.step.{step_index}.env.{name}",
                kind="assign", location=loc))
        if any(classify_context(p) is TrustLevel.SECRET
               for e in extract_expressions(value) for p in e.paths):
            ctx.env_secret[(f"step:{job_id}:{step_index}", name)] = True
    # Per-step bookkeeping: YAML env (own step / job / workflow scopes) plus
    # $GITHUB_ENV vars written by EARLIER steps of this job (they persist
    # for later steps; the writing step itself never sees them).
    tainted_here = {
        name: info for (scope, name), info in ctx.env_taint.items()
        if scope == f"step:{job_id}:{step_index}" or scope == f"job:{job_id}"
        or scope == "workflow"}
    for (j, name), (writer_idx, info) in ctx.github_env.items():
        if j == job_id and writer_idx < step_index:
            tainted_here.setdefault(name, info)
    graph.tainted_env[(job_id, step_index)] = tainted_here
    secret_here = {
        name for (scope, name), is_secret in ctx.env_secret.items()
        if is_secret and scope in (f"step:{job_id}:{step_index}", f"job:{job_id}", "workflow")}
    for (j, name), writer_idx in ctx.github_env_secret.items():
        if j == job_id and writer_idx < step_index:
            secret_here.add(name)
    graph.secret_env[(job_id, step_index)] = secret_here


def _build_step(ctx: _BuildCtx, job_id: str, job, step_index: int, step: Step) -> None:
    graph = ctx.graph
    _step_env_taint(ctx, job_id, step_index, step)

    # Step if: allowlist sanitizers
    if step.if_:
        for expr in extract_expressions(step.if_):
            for path in expr.paths:
                if _is_allowlist_check(step.if_, path):
                    ctx.sanitized_sources.add(path)
                    graph.sanitizers.append((path, step.source))

    # with: inputs — tainted values flow into the action (opaque edge).
    for key, value in step.with_.items():
        loc = step.field_ranges.get(f"jobs.{job_id}.steps[{step_index}].with") or step.source
        info = _value_taint(value, loc, ctx, job_id, step_index)
        if info is not None:
            graph.nodes[f"job.{job_id}.step.{step_index}.with.{key}"] = TaintNode(
                id=f"job.{job_id}.step.{step_index}.with.{key}", kind="opaque-action",
                location=loc, label=f"with.{key} into action {step.uses or '?'}")
            graph.edges.append(TaintEdge(
                from_id=f"source:{info.source_expr}",
                to_id=f"job.{job_id}.step.{step_index}.with.{key}",
                kind="into-action", location=loc))

    run = step.run
    if run:
        _build_run_block(ctx, job_id, job, step_index, step, run)

    # Step outputs: declared outputs: mapping + GITHUB_OUTPUT handled in run.
    for out_name, value in step.outputs.items():
        loc = step.field_ranges.get(f"jobs.{job_id}.steps[{step_index}].outputs") or step.source
        info = _value_taint(value, loc, ctx, job_id, step_index)
        if info is not None and step.id:
            ctx.step_outputs[(job_id, step.id, out_name)] = info


def _run_line_range(step: Step, line_offset: int, path: str) -> SourceRange:
    base_line = step.run_first_content_line()
    line = base_line + line_offset
    snippet = step.run.split("\n")[line_offset] if step.run and line_offset < len(step.run.split("\n")) else ""
    return SourceRange(path=path, line=line, column=1, end_line=line, snippet=snippet)


def _build_run_block(ctx: _BuildCtx, job_id: str, job, step_index: int, step: Step, run: str) -> None:
    graph = ctx.graph
    wf = ctx.workflow
    path = wf.path
    privileged, _ = job_is_privileged(wf, job_id)
    shell_vars: dict[str, TaintInfo] = {}
    lines = run.split("\n")

    def line_loc(offset: int) -> SourceRange:
        return _run_line_range(step, offset, path)

    # --- Pass 1: GITHUB_ENV / GITHUB_OUTPUT writes + shell assignments ---
    for offset, line in enumerate(lines):
        m = _GITHUB_ENV_RE.match(line) or _ECHO_ENV_RE.search(line)
        if m:
            name, value, target = m.group(1), m.group(2), m.group(3)
            info = _value_taint(value, line_loc(offset), ctx, job_id, step_index)
            if info is None:
                # Value built from a tainted $VAR / shell var?
                for vm in _DOLLAR_VAR_RE.finditer(value):
                    info = ctx.lookup_env_var(vm.group(1), job_id, step_index) or shell_vars.get(vm.group(1))
                    if info is not None:
                        info = info.with_hop("env-write", f"writes tainted value to {target} {name}", line_loc(offset))
                        break
                if info is None:
                    for expr in extract_expressions(value):
                        for p in expr.paths:
                            resolved = ctx.resolve_tainted_ref(p, job_id, step_index)
                            if resolved is not None:
                                info = resolved.with_hop("env-write", f"writes tainted value to {target} {name}", line_loc(offset))
                                break
            if info is not None:
                if target == "ENV":
                    # $GITHUB_ENV persists to LATER steps of this job (see
                    # _BuildCtx.github_env); it is NOT visible to the
                    # writing step itself, so it is not stored step-scoped.
                    ctx.github_env[(job_id, name)] = (step_index, info)
                elif step.id:
                    ctx.step_outputs[(job_id, step.id, name)] = info
                graph.nodes[f"job.{job_id}.step.{step_index}.{target.lower()}.{name}"] = TaintNode(
                    id=f"job.{job_id}.step.{step_index}.{target.lower()}.{name}",
                    kind="env" if target == "ENV" else "output",
                    location=line_loc(offset), label=f"{target} {name}")
            # Secrets persist through $GITHUB_ENV too, independent of taint:
            # a direct ${{ secrets.* }} value yields no TaintInfo, and a
            # $VAR holding a secret must propagate as secret.
            if target == "ENV" and _value_has_secret(value, ctx, job_id, step_index):
                ctx.github_env_secret[(job_id, name)] = step_index
        # Shell variable assignment (line-scoped, within this run: block only).
        am = _SHELL_ASSIGN_RE.match(line)
        if am and ">>" not in line:
            var, rhs = am.group(1), am.group(2)
            info = None
            for expr in extract_expressions(rhs):
                level, _ = _expr_trust(expr, ctx.fork_trigger)
                if level in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN):
                    info = TaintInfo(source_expr=expr.raw, source_location=line_loc(offset))
                    break
                if level is TrustLevel.TAINTED:
                    for p in expr.paths:
                        info = ctx.resolve_tainted_ref(p, job_id, step_index)
                        if info is not None:
                            break
            if info is None:
                for vm in _DOLLAR_VAR_RE.finditer(rhs):
                    info = ctx.lookup_env_var(vm.group(1), job_id, step_index) or shell_vars.get(vm.group(1))
                    if info is not None:
                        break
            if info is not None:
                shell_vars[var] = info.with_hop("shell-var", f"shell variable ${var} assigned tainted value", line_loc(offset))

    # --- Pass 2: sinks — tainted reads in run: lines ----------------------
    for offset, line in enumerate(lines):
        if not line.strip() or line.strip().startswith("#"):
            continue
        loc = line_loc(offset)
        sink_infos: list[TaintInfo] = []
        # Direct untrusted expressions are AG007's domain, not AG008's.
        direct_exprs = [e for e in extract_expressions(line)
                        if _expr_trust(e, ctx.fork_trigger)[0] in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN)]
        # Tainted reads with at least one hop:
        for expr in extract_expressions(line):
            for p in expr.paths:
                if classify_context(p, ctx.fork_trigger) is TrustLevel.TAINTED:
                    info = ctx.resolve_tainted_ref(p, job_id, step_index)
                    if info is not None:
                        sink_infos.append(info.with_hop(
                            "expression-read", f"reads tainted {p}", loc, path=p))
        # NOTE (ARCH §6.4): a ``$VAR`` / ``${VAR}`` shell read of a tainted
        # env/shell variable is env indirection — the value arrives via the
        # environment and the shell never re-parses it, so it is NOT a shell
        # injection sink and creates no AG008 flow. Only a ``${{ }}``
        # re-expansion (steps/needs/env outputs) is re-parsed by GitHub into
        # the run: text and can inject. The data taint itself remains
        # recorded (env_taint / step_outputs) for data-sensitive rules.
        for info in sink_infos:
            # Sanitized? An allowlist check on the source value or on any
            # intermediate value of this flow suppresses the finding
            # (ARCH §6.4). Sanitizers are recorded as expression paths,
            # so compare paths — the old check compared the raw source
            # expression text against paths and could never match.
            flow_paths = {p for e in extract_expressions(info.source_expr)
                          for p in e.paths}
            flow_paths.update(h.path for h in info.hops if h.path)
            if flow_paths & ctx.sanitized_sources:
                continue
            # Skip if this line's taint is ONLY the direct expression itself
            # (that is AG007, not a cross-step flow).
            if not info.hops:
                continue
            flow = TaintFlow(
                source_expr=info.source_expr, source_location=info.source_location,
                hops=tuple(info.hops), sink_step=step, sink_job_id=job_id,
                sink_location=loc, sink_text=line.strip(), sink_kind="run",
                privileged=privileged,
                assumptions=tuple(info.assumptions))
            graph.flows.append(flow)
            graph.nodes[f"job.{job_id}.step.{step_index}.sink"] = TaintNode(
                id=f"job.{job_id}.step.{step_index}.sink", kind="sink",
                location=loc, label=f"run: sink in step {step_index}")
        _ = direct_exprs
