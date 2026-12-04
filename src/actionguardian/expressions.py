"""Expression extraction, parsing, context classification, action refs.

Implements ARCHITECTURE.md §2.3 and the trust table of §6.1. ActionGuardian
never evaluates an expression — it only classifies which contexts it reads.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

EXPR_OPEN = "${{"
EXPR_CLOSE = "}}"


class TrustLevel(str, Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"
    UNKNOWN = "unknown"  # fail closed: treated as untrusted for sink purposes
    SECRET = "secret"  # secrets.* — not attacker-controlled, never disclosable
    TAINTED = "tainted"  # env.* / steps.* / needs.* — resolved by the taint engine


@dataclass(frozen=True)
class Expression:
    inner: str  # text between ${{ and }}
    raw: str  # full ${{ ... }} span
    start: int  # offset in the source string
    end: int
    line_offset: int  # 0-based line offset inside a multi-line source string
    column: int  # 1-based column within its line
    uncertain: bool = False
    paths: tuple[str, ...] = ()  # normalized dotted paths referenced


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------

def extract_expressions(text: str | None) -> list[Expression]:
    """Find every ``${{ ... }}`` span in ``text``.

    Nested ``{{`` inside string literals is handled conservatively: brace
    depth is tracked, and if no unambiguous closing ``}}`` is found the whole
    remainder is one expression marked ``uncertain=True``.
    """
    if not text:
        return []
    out: list[Expression] = []
    i = 0
    n = len(text)
    while True:
        start = text.find(EXPR_OPEN, i)
        if start == -1:
            break
        depth = 1
        j = start + 3
        in_single = in_double = False
        uncertain = False
        while j < n:
            ch = text[j]
            if in_single:
                if ch == "'":
                    in_single = False
                j += 1
                continue
            if in_double:
                if ch == '"':
                    in_double = False
                j += 1
                continue
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif text.startswith("{{", j):
                depth += 1
                j += 2
                continue
            elif text.startswith("}}", j):
                depth -= 1
                if depth == 0:
                    break
                j += 2
                continue
            j += 1
        if j >= n:
            # No closing braces: consume the remainder, mark uncertain.
            end = n
            uncertain = True
        else:
            end = j + 2
        inner = text[start + 3: end - 2] if end - 2 >= start + 3 else text[start + 3:]
        line_offset = text.count("\n", 0, start)
        last_nl = text.rfind("\n", 0, start)
        column = start - last_nl
        out.append(Expression(
            inner=inner, raw=text[start:end], start=start, end=end,
            line_offset=line_offset, column=column, uncertain=uncertain,
            paths=tuple(parse_expression_paths(inner)),
        ))
        i = end
    return out


# ---------------------------------------------------------------------------
# Expression sub-parser (subset): dotted paths, index access, string literals,
# function calls. String literals are recognized so quoted text is never
# mistaken for a reference.
# ---------------------------------------------------------------------------

_STRING_RE = re.compile(r"'([^']*)'|\"([^\"]*)\"")
_INDEX_RE = re.compile(r"\[\s*(?:'([^']*)'|\"([^\"]*)\"|(\d+))\s*\]")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")
_PATH_RE = re.compile(
    r"\b(github|secrets|vars|env|inputs|steps|needs|jobs|matrix|runner|strategy)\b"
    r"((?:\s*\.\s*[A-Za-z_][A-Za-z0-9_-]*|\s*\[\s*(?:'[^']*'|\"[^\"]*\"|\d+|\*)\s*\])*)"
)


def parse_expression_paths(inner: str) -> list[str]:
    """Return the normalized dotted paths an expression reads.

    ``github.event['pull_request'].title`` normalizes to
    ``github.event.pull_request.title``; ``commits[0].message`` becomes
    ``github.event.commits.message`` (numeric indices are dropped for
    classification — the parent collection is what matters).
    """
    # First rewrite bracket-quoted indices to dot segments, so they survive
    # the string-literal blanking below (which must still blank quoted
    # *arguments* such as 'github.event.fake' inside contains()).
    inner = re.sub(r"\[\s*'([^']*)'\s*\]", r".\1", inner)
    inner = re.sub(r'\[\s*"([^"]*)"\s*\]', r".\1", inner)
    # Blank out string literals so quoted text is never read as a reference.
    blanked = _STRING_RE.sub(lambda m: " " * len(m.group(0)), inner)
    paths: list[str] = []
    for m in _PATH_RE.finditer(blanked):
        root = m.group(1)
        tail = m.group(2)
        parts = [root]
        for piece in re.finditer(r"\.\s*([A-Za-z_][A-Za-z0-9_-]*)|\[\s*'([^']*)'\s*\]|\[\s*\"([^\"]*)\"\s*\]|\[\s*(\d+)\s*\]|\[\s*\*\s*\]", tail):
            name = piece.group(1) or piece.group(2) or piece.group(3)
            if name:
                parts.append(name)
            # numeric index / wildcard: dropped (parent collection kept)
        path = ".".join(parts)
        if path not in paths:
            paths.append(path)
    return paths


def expression_function_names(inner: str) -> list[str]:
    blanked = _STRING_RE.sub(lambda m: " " * len(m.group(0)), inner)
    return re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", blanked)


# ---------------------------------------------------------------------------
# Context classification — the trust table (ARCHITECTURE.md §6.1)
# ---------------------------------------------------------------------------

_UNTRUSTED_PREFIXES = (
    "github.event.pull_request.title", "github.event.pull_request.body",
    "github.event.issue.title", "github.event.issue.body",
    "github.event.comment.body", "github.event.review.body",
    "github.event.discussion.title", "github.event.discussion.body",
    "github.event.pull_request.head.ref", "github.event.pull_request.head.label",
    "github.head_ref",
    "github.event.commits",  # commit messages from the PR
    "github.event.inputs", "github.event.client_payload",
    "inputs",  # workflow_dispatch / workflow_call inputs
)
_UNTRUSTED_SUFFIXES = (".user", ".author", ".sender")  # *.user.* / *.author.* display data

_TRUSTED_PREFIXES = (
    "github.sha", "github.repository", "github.workflow", "github.run_id",
    "github.job", "github.action", "github.event_name", "github.ref_protected",
    "github.repository_id", "github.repository_owner", "github.workflow_ref",
    "github.workflow_sha", "github.run_number", "github.run_attempt",
    "github.server_url", "github.api_url", "github.graphql_url",
    "github.event.pull_request.number", "github.event.pull_request.id",
    "github.event.pull_request.base.", "github.event.repository.",
    "github.event.issue.number", "github.event.number",
    "runner.", "strategy.",
    "vars.",  # maintainer-controlled repo/org variables (assumption noted by rules)
)
_TRUSTED_EXACT = {
    "github.ref",  # branch/tag name is handled separately: untrusted only when
    # the trigger can be a fork PR; see classify_context(..., fork_trigger).
    "github.ref_name",
}


def _is_user_or_author(path: str) -> bool:
    parts = path.split(".")
    return any(p in ("user", "author", "sender") for p in parts[1:])


def classify_context(path: str, fork_trigger: bool = False) -> TrustLevel:
    """Map a dotted expression path to a trust level.

    ``UNKNOWN`` is never silently treated as trusted: callers that gate sinks
    treat it as untrusted and record the assumption.
    """
    if not path:
        return TrustLevel.UNKNOWN
    if path.startswith("secrets."):
        return TrustLevel.SECRET
    if path.startswith(("env.", "steps.", "needs.", "jobs.")):
        return TrustLevel.TAINTED
    if path.startswith("github.event.pull_request.head.") or path == "github.event.pull_request.head":
        return TrustLevel.UNTRUSTED
    for prefix in _UNTRUSTED_PREFIXES:
        if path == prefix or path.startswith(prefix + "."):
            return TrustLevel.UNTRUSTED
    if path.startswith("github.event.") and _is_user_or_author(path):
        return TrustLevel.UNTRUSTED
    if path in ("github.ref", "github.ref_name"):
        return TrustLevel.UNTRUSTED if fork_trigger else TrustLevel.TRUSTED
    for prefix in _TRUSTED_PREFIXES:
        if path == prefix or path.startswith(prefix):
            return TrustLevel.TRUSTED
    if path.startswith("github.event."):
        return TrustLevel.UNKNOWN  # fail closed on unknown event data
    if path.startswith("github."):
        return TrustLevel.UNKNOWN
    if path.startswith("matrix."):
        return TrustLevel.UNKNOWN
    return TrustLevel.UNKNOWN


def is_attacker_controlled(path: str, fork_trigger: bool = False) -> bool:
    return classify_context(path, fork_trigger) in (TrustLevel.UNTRUSTED, TrustLevel.UNKNOWN)


# ---------------------------------------------------------------------------
# Action references
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ActionRef:
    raw: str
    kind: str  # "action" | "docker" | "local" | "reusable-workflow" | "expression"
    owner: str = ""
    repo: str = ""
    path: str = ""
    ref: str = ""
    digest: str = ""

    @property
    def is_full_sha(self) -> bool:
        return bool(re.fullmatch(r"[0-9a-f]{40}", self.ref or ""))

    @property
    def is_short_sha(self) -> bool:
        return bool(re.fullmatch(r"[0-9a-f]{7,39}", self.ref or ""))


_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def parse_action_ref(uses: str | None) -> ActionRef | None:
    """Parse a ``uses:`` string into an :class:`ActionRef`."""
    if not uses:
        return None
    raw = uses.strip()
    if "${{" in raw:
        return ActionRef(raw=raw, kind="expression")
    if raw.startswith("docker://"):
        rest = raw[len("docker://"):]
        digest = ""
        if "@sha256:" in rest:
            rest, digest = rest.split("@sha256:", 1)
            digest = "sha256:" + digest
        return ActionRef(raw=raw, kind="docker", path=rest, digest=digest)
    if raw.startswith("./") or raw.startswith("../"):
        return ActionRef(raw=raw, kind="local", path=raw)
    # owner/repo[/path][@ref]  — or a reusable workflow path.
    ref = ""
    body = raw
    if "@" in raw:
        body, ref = raw.rsplit("@", 1)
    parts = body.split("/")
    if len(parts) >= 2 and parts[-1].endswith((".yml", ".yaml")):
        return ActionRef(raw=raw, kind="reusable-workflow", owner=parts[0],
                         repo=parts[1], path="/".join(parts[2:]), ref=ref)
    if len(parts) < 2:
        return ActionRef(raw=raw, kind="action", path=body, ref=ref)
    return ActionRef(raw=raw, kind="action", owner=parts[0], repo=parts[1],
                     path="/".join(parts[2:]) if len(parts) > 2 else "", ref=ref)


_BRANCH_REFS = frozenset({"main", "master", "develop", "dev", "trunk", "head"})
_SEMVER_RE = re.compile(r"^v?\d+(\.\d+){0,2}(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")


def ref_kind(ref: str | None) -> str:
    """'sha' | 'tag' | 'branch' | 'none' for a ``uses:`` ref."""
    if not ref:
        return "none"
    if _SHA_RE.match(ref) or re.fullmatch(r"[0-9a-f]{7,39}", ref):
        return "sha"
    if _SEMVER_RE.match(ref) or ref.lower() == "latest":
        return "tag"
    return "branch"
