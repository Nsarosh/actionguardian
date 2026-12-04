"""Typed workflow model (ARCHITECTURE.md §2.2).

Rules never re-parse YAML; they receive these objects, which already know
their source locations. ``locations`` maps a logical field path
(e.g. ``jobs.build.steps[2].run``) to its :class:`SourceRange`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# Triggers on which an outside actor (e.g. a fork author) can supply input.
FORK_CONTROLLABLE_TRIGGERS = frozenset({
    "pull_request", "pull_request_target", "issue_comment",
    "pull_request_review", "pull_request_review_comment",
    "workflow_run", "discussion", "discussion_comment",
})
# Triggers that run with a privileged token / secrets in the checked-out repo.
PRIVILEGED_TRIGGERS = frozenset({"pull_request_target", "workflow_run"})


@dataclass(frozen=True)
class SourceRange:
    path: str  # relative to scan root
    line: int  # 1-based
    column: int  # 1-based
    end_line: int  # 1-based, inclusive
    snippet: str = ""  # exact source line(s); never a secret value


@dataclass(frozen=True)
class ParseDiagnostic:
    rule_id: str  # AG000 for parse problems
    message: str
    path: str
    line: int = 1
    column: int = 1
    severity: str = "informational"


@dataclass(frozen=True)
class Step:
    id: str | None
    name: str | None
    uses: str | None
    run: str | None
    shell: str | None
    env: dict[str, str]
    with_: dict[str, str]
    outputs: dict[str, str]
    if_: str | None
    working_directory: str | None
    source: SourceRange
    run_source: SourceRange | None = None
    locations: dict[str, str] = field(default_factory=dict)  # logical field -> "line:col" (debug aid)
    field_ranges: dict[str, SourceRange] = field(default_factory=dict)

    def field_range(self, field_name: str) -> SourceRange | None:
        return self.field_ranges.get(field_name)

    def run_first_content_line(self) -> int:
        """1-based line of the first line of the ``run:`` value's content.

        For a block scalar (``run: |`` / ``run: >``) the value node starts on
        the ``run:`` key line but its content starts on the next line; for a
        flow/plain scalar the content starts on the key line itself.
        """
        base = self.run_source.line if self.run_source else self.source.line
        if self.run_source and re.search(r":\s*[|>][-+]?\s*$", self.run_source.snippet):
            return base + 1
        return base


@dataclass(frozen=True)
class Job:
    id: str
    name: str | None
    runs_on: str | list[str] | dict | None
    needs: list[str]
    permissions: dict[str, str] | str | None
    env: dict[str, str]
    outputs: dict[str, str]
    steps: list[Step]
    if_: str | None
    uses: str | None  # reusable-workflow call
    secrets: str | dict | None
    container: str | dict | None
    services: dict
    source: SourceRange
    timeout_minutes: int | float | None = None
    field_ranges: dict[str, SourceRange] = field(default_factory=dict)

    def field_range(self, field_name: str) -> SourceRange | None:
        return self.field_ranges.get(field_name)

    def is_self_hosted(self) -> bool:
        runs = self.runs_on
        if isinstance(runs, str):
            return runs.strip().lower() == "self-hosted"
        if isinstance(runs, list):
            return any(isinstance(x, str) and x.strip().lower() == "self-hosted" for x in runs)
        if isinstance(runs, dict):
            labels = runs.get("labels")
            if isinstance(labels, list):
                return any(isinstance(x, str) and x.strip().lower() == "self-hosted" for x in labels)
            if isinstance(labels, str):
                return labels.strip().lower() == "self-hosted"
            group = runs.get("group")
            if isinstance(group, str) and group.strip().lower() == "self-hosted":
                return True
        return False


class Triggers:
    """Normalized view over the raw ``on:`` value (string / list / mapping)."""

    def __init__(self, raw: dict | str | list | None):
        self.raw = raw
        self.names: list[str] = []
        self.configs: dict[str, object] = {}
        if isinstance(raw, str):
            self.names = [raw]
        elif isinstance(raw, list):
            self.names = [str(x) for x in raw]
        elif isinstance(raw, dict):
            for key in raw:
                name = str(key)
                self.names.append(name)
                self.configs[name] = raw[key]

    def has_trigger(self, name: str) -> bool:
        return name in self.names

    def trigger_config(self, name: str) -> object:
        return self.configs.get(name)

    def is_fork_controllable(self) -> bool:
        return any(n in FORK_CONTROLLABLE_TRIGGERS for n in self.names)

    def is_privileged(self) -> bool:
        return any(n in PRIVILEGED_TRIGGERS for n in self.names)


class Permissions:
    """Normalized view over ``permissions:`` (mapping / string / absent)."""

    def __init__(self, raw: dict[str, str] | str | None):
        self.raw = raw
        self.mapping: dict[str, str] = {}
        self.string: str | None = None
        if isinstance(raw, str):
            self.string = raw.strip().lower()
        elif isinstance(raw, dict):
            self.mapping = {str(k).lower(): str(v).lower() for k, v in raw.items()}

    @property
    def is_write_all(self) -> bool:
        return self.string == "write-all"

    @property
    def is_read_all(self) -> bool:
        return self.string == "read-all"

    @property
    def is_absent(self) -> bool:
        return self.raw is None

    def scope_level(self, scope: str) -> str:
        """'read' | 'write' | 'none' | 'absent'."""
        scope = scope.lower()
        if self.is_write_all:
            return "write"
        if self.is_read_all:
            return "read"
        if scope in self.mapping:
            level = self.mapping[scope]
            if level in ("write", "read", "none"):
                return level
        return "absent"

    def has_any_write(self) -> bool:
        if self.is_write_all:
            return True
        return any(v == "write" for v in self.mapping.values())

    def write_scopes(self) -> list[str]:
        if self.is_write_all:
            return ["*"]
        return sorted(s for s, v in self.mapping.items() if v == "write")


def effective_permissions(workflow: Workflow, job: Job | None) -> Permissions:
    """The permissions that actually govern ``job``'s ``GITHUB_TOKEN``.

    GitHub semantics: a job-level ``permissions:`` block *replaces* the
    workflow-level block for that job; it does not merge with it. A job
    that narrows to ``contents: read`` holds a read-only token even when
    the workflow-level block grants ``contents: write``. When the job
    declares no permissions, the workflow-level block applies.

    Rules must use this — never ``Permissions(workflow.permissions)`` on
    its own — when judging what a *job* can do (AG013 leg (b),
    ``taint.job_is_privileged``). Counting workflow-level write scopes
    for every job is a false positive for narrowed jobs.
    """
    if job is not None and job.permissions is not None:
        return Permissions(job.permissions)
    return Permissions(workflow.permissions)


@dataclass(frozen=True)
class Workflow:
    path: str  # relative to scan root
    name: str | None
    on: dict | str | list | None
    permissions: dict[str, str] | str | None
    env: dict[str, str]
    concurrency: str | dict | None
    jobs: dict[str, Job]
    source: SourceRange
    parse_diagnostics: list[ParseDiagnostic] = field(default_factory=list)
    source_text: str = ""
    lines: tuple[str, ...] = ()
    field_ranges: dict[str, SourceRange] = field(default_factory=dict)
    inline_suppressions: tuple = ()  # parsed InlineSuppression objects (suppressions.py)

    def __post_init__(self) -> None:
        object.__setattr__(self, "triggers", Triggers(self.on))
        object.__setattr__(self, "perms", Permissions(self.permissions))

    # Populated in __post_init__ (frozen dataclass: set via object.__setattr__).
    triggers: Triggers = field(default=None, init=False)  # type: ignore[assignment]
    perms: Permissions = field(default=None, init=False)  # type: ignore[assignment]

    def field_range(self, field_name: str) -> SourceRange | None:
        return self.field_ranges.get(field_name)

    def line_text(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1]
        return ""
