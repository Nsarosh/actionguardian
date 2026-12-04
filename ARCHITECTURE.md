# ActionGuardian — Architecture

> **Status:** S1 design deliverable, 2026-12-04. This is the design S2 (engine +
> rules) and S3 (CLI + Action + packaging) build against. Where a decision is
> genuinely open, it is marked **[OPEN]** with the options and the default.
> Tagline: "Security intelligence for GitHub Actions." Package `actionguardian`,
> CLI entry point `actionguardian`, Python 3.12, stdlib + PyYAML only.

## 0. Design principles (non-negotiable)

1. **Offline core.** The default scan makes zero network requests, needs no token,
   no secrets, and no GitHub account. Any future network feature is a separate,
   explicit, opt-in command.
2. **Read-only by default.** Scanning never modifies a file. Fixes happen only
   under an explicit `--fix` flag (see §9), and only from a narrow allowlist.
3. **Never invent a vulnerability.** Every finding must cite the exact evidence
   (file, line, expression, taint chain) that produced it. No finding without
   evidence; no aggregate "security score"; no claim that a clean scan proves a
   workflow safe.
4. **Deterministic output.** Same input + same config + same version ⇒ byte-identical
   findings (same order, same fingerprints). No timestamps, no random iteration
   order, no absolute paths in output (paths are relative to the scan root).
5. **Scanned code is untrusted input.** Workflow YAML is data, never code: it is
   parsed, never executed; no `eval`, no shelling out to workflow contents, no
   following of URLs in workflow files. Malformed YAML is a diagnostic, not a crash.
6. **Precision over recall.** A rule that fires wrongly in CI trains users to ignore
   the tool. Every rule carries a confidence, and taint findings carry an evidence
   chain so a human can verify them in seconds.
7. **Python-first contribution path.** A new rule is one file + one test file, no
   new language, no build step beyond `pip install -e .`.

## 1. Module layout — `src/` layout (chosen)

**Decision: `src/` layout** (`src/actionguardian/` + `pyproject.toml` at repo root),
not flat layout. Justification:

- The `src/` layout guarantees tests import the *installed* package, not the
  source tree by accident — the exact class of mistake that hides packaging bugs
  until release day.
- It keeps the repo root clean for the GitHub Action, docs, and examples, and it
  is the layout `workflow-sentry` (the closest incumbent) also uses, so Python
  contributors will find it familiar.
- Cost (one extra directory level, `pip install -e .` needed for development) is
  trivial and is documented in the contributor guide S3 writes.

```
actionguardian/
├── pyproject.toml               # build (setuptools), console script, metadata
├── README.md
├── COMPETITIVE_ANALYSIS.md      # this repo: S1
├── ARCHITECTURE.md              # this file
├── PLAN.md                      # S2/S3/Round 2/Stages 9–10 plan + rule catalog
├── action.yml                   # GitHub Action (S3)
├── .github/workflows/           # dogfood: ActionGuardian scans itself (S3)
├── src/actionguardian/
│   ├── __init__.py              # __version__, public re-exports
│   ├── __main__.py              # `python -m actionguardian`
│   ├── cli.py                   # argparse surface, exit codes, output dispatch (S3)
│   ├── config.py                # actionguardian.yml loading, validation, defaults
│   ├── findings.py              # Finding / Severity / Confidence dataclasses (§3)
│   ├── fingerprints.py          # stable finding fingerprints (§3.4)
│   ├── parser.py                # YAML → WorkflowDocument, with line numbers (§2)
│   ├── model.py                 # typed workflow model: Workflow/Job/Step (§2)
│   ├── expressions.py           # ${{ }} extraction + dot-path parsing (§2.3)
│   ├── taint.py                 # cross-step taint engine (§6)
│   ├── rules/
│   │   ├── __init__.py          # rule registry, discovery
│   │   ├── base.py              # Rule base class + RuleContext (§4)
│   │   ├── ag001_pinning.py     # one module per rule (or per rule family — S2 decides)
│   │   └── ...                  # ... named agNNN_<slug>.py
│   ├── engine.py                # scan orchestration: parse → taint → rules → findings (§5)
│   ├── baseline.py              # baseline load/compare, new-only evaluation
│   ├── suppressions.py          # inline + config suppressions, expiry, binding
│   ├── fix.py                   # autofix allowlist + diff preview (§9)
│   └── reporters/
│       ├── __init__.py
│       ├── terminal.py          # human terminal report
│       ├── json_report.py       # JSON report
│       └── sarif.py             # SARIF 2.1.0 (§7)
├── tests/
│   ├── fixtures/workflows/      # vulnerable + clean workflow fixtures, one per rule
│   ├── test_parser.py  test_taint.py  test_rules_*.py  test_cli.py ...
│   └── conftest.py
└── examples/
    ├── vulnerable.yml           # demo workflow with known findings (S2)
    └── actionguardian.yml       # example config (S3)
```

**Dependency rule:** `parser.py`, `model.py`, `expressions.py`, `taint.py`,
`findings.py`, and `rules/*` must not import `cli.py` or `reporters/*`.
The engine is importable as a library (`import actionguardian`) with no CLI
side effects. Only `cli.py` reads `sys.argv` / writes stdout.

## 2. Parsing — YAML with exact line numbers

### 2.1 Two-layer parse (required)

PyYAML's `yaml.safe_load` discards line numbers, and line numbers are a core
product promise ("exact line number" per finding). S2 **must** therefore parse in
two layers:

1. **Node layer:** `yaml.compose_all()` (or `yaml.compose()` for a single document)
   to obtain the `yaml.Node` tree. Every scalar/mapping/sequence node carries
   `start_mark.line` (0-based) and `start_mark.column`. This is the source of
   truth for locations.
2. **Value layer:** convert the node tree into the typed model (§2.2), keeping a
   `NodeMap` — a mapping from each model object (workflow/job/step/field) to its
   source node, so any finding can resolve an exact `(line, column, end_line)`.

Rules never do their own YAML parsing; they receive model objects that already
know their locations. If a rule needs a location the model does not carry, that
is a model gap to fix in `model.py`, not a reason for the rule to re-parse.

### 2.2 Typed model (`model.py`)

```python
@dataclass(frozen=True)
class SourceRange:
    path: str            # path relative to scan root, e.g. ".github/workflows/ci.yml"
    line: int            # 1-based
    column: int          # 1-based
    end_line: int        # 1-based, inclusive
    snippet: str = ""    # the exact source line(s), for reports (never a secret value)

@dataclass(frozen=True)
class Step:
    id: str | None
    name: str | None
    uses: str | None                 # raw `uses:` string, e.g. "actions/checkout@v4"
    run: str | None                  # raw `run:` block (multi-line preserved)
    shell: str | None
    env: dict[str, str]              # step-level env (raw values, expressions intact)
    with_: dict[str, str]            # `with:` inputs (raw values)
    outputs: dict[str, str]          # step outputs (id → raw value/expression)
    if_: str | None
    working_directory: str | None
    source: SourceRange              # location of the step mapping
    run_source: SourceRange | None   # location of the `run:` value specifically

@dataclass(frozen=True)
class Job:
    id: str
    name: str | None
    runs_on: str | list[str] | dict  # raw; rules interpret labels
    needs: list[str]
    permissions: dict[str, str] | str | None   # None = absent (a finding in itself)
    env: dict[str, str]
    outputs: dict[str, str]
    steps: list[Step]
    if_: str | None
    uses: str | None                 # reusable-workflow call (jobs.<id>.uses)
    secrets: str | dict | None       # `secrets: inherit` is a distinct case
    container: str | dict | None
    services: dict
    source: SourceRange

@dataclass(frozen=True)
class Workflow:
    path: str                        # relative to scan root
    name: str | None
    on: dict | str | list            # raw `on:` — triggers in all three YAML shapes
    permissions: dict[str, str] | str | None
    env: dict[str, str]
    concurrency: str | dict | None
    jobs: dict[str, Job]
    source: SourceRange
    parse_diagnostics: list[ParseDiagnostic]  # non-fatal issues (see §2.4)
```

Notes for S2:
- `on:` arrives as a string (`"push"`), a list (`[push, pull_request]`), or a
  mapping (`{push: {branches: [...]}, pull_request_target: ...}`). The model
  normalizes it to a `Triggers` view with helpers (`has_trigger(name)`,
  `trigger_config(name)`); rules never branch on the raw YAML shape.
- `permissions:` arrives as a mapping, the string `"read-all"` / `"write-all"`,
  or absent. Normalize to a `Permissions` view: `is_write_all`, `is_read_all`,
  `scope_level(scope) -> "read" | "write" | "none" | "absent"`.
- `uses:` strings are parsed into `ActionRef(owner, repo, ref, path, raw)` by a
  helper in `expressions.py` (or a small `refs.py` — S2 decides). A ref is a
  full 40-hex SHA, a short SHA, a semver/major tag, a branch name, or absent.
  Docker actions (`docker://image:tag`) and local actions (`./local/path`) are
  distinct kinds, not parse failures.
- Reusable-workflow calls (`jobs.<id>.uses: owner/repo/.github/workflows/x.yml@ref`)
  are first-class: the job has `uses` set and (usually) no `steps`.

### 2.3 Expressions (`expressions.py`)

- `extract_expressions(text) -> list[Expression]`: finds every `${{ ... }}`
  span, returning the inner text, its span within the source string, and the
  1-based line offset inside a multi-line `run:` block. Must handle nested
  braces in string literals conservatively: if the parser cannot determine the
  closing `}}` unambiguously, treat the whole remainder as one expression and
  mark the expression `uncertain=True` (rules must then downgrade confidence,
  never guess).
- `parse_expression(inner) -> ExpressionAst`: a small, purpose-built parser for
  the subset that matters — dotted paths (`github.event.pull_request.title`),
  index access (`github.event['pull_request'].title`, `github.event.commits[0].message`),
  function calls (`contains(...)`, `startsWith(...)`, … — recognized, not evaluated),
  string literals (recognized so quoted text is never mistaken for a reference),
  and operators (recognized, structure preserved). It is **not** a full evaluator:
  ActionGuardian never evaluates an expression, only classifies which contexts it
  reads.
- `classify_context(path) -> TrustLevel`: maps a dotted path to
  `UNTRUSTED` / `TRUSTED` / `UNKNOWN` using the context table in §6.1.
  `UNKNOWN` is never silently treated as trusted.

### 2.4 Malformed YAML (graceful degradation)

- A file that fails `yaml.compose` produces one `ParseDiagnostic` (severity
  Informational, rule id `AG000` — reserved, not a security rule) with file + line
  of the parse error, and the file is skipped. The scan continues with the
  remaining files and exits non-zero only if `--fail-on` is met by real findings;
  the diagnostic is reported separately so a broken file can never silently pass.
- A file that parses but is not a workflow (missing `on:`/`jobs:`) is skipped with
  an Informational diagnostic, not a finding — `.github/workflows/` can contain
  non-workflow YAML.
- Duplicate YAML keys: PyYAML silently keeps the last; the parser must detect
  duplicates at the node layer and emit a diagnostic (duplicate `permissions:` or
  `on:` keys have caused real misconfigurations).
- Files larger than a sane bound (default 1 MiB per file, configurable) are skipped
  with a diagnostic rather than read unboundedly — scanned input is untrusted.
- No file is ever executed, and no URL found in a workflow is ever fetched.

## 3. Finding model (`findings.py`)

Every rule emits the same shape. This is the contract between engine, CLI,
reporters, SARIF, and baselines — it does not change without a version bump.

```python
class Severity(str, Enum):
    CRITICAL = "critical"        # directly exploitable as written (pwn request,
                                 # reachable injection into a privileged sink)
    HIGH = "high"               # serious misconfiguration, exploitable with a
                                 # plausible precondition (unpinned action, write-all)
    MEDIUM = "medium"           # meaningful risk, needs an additional factor
    LOW = "low"                 # hygiene / defense-in-depth
    INFORMATIONAL = "informational"  # observations, parse diagnostics, notes

class Confidence(str, Enum):
    HIGH = "high"      # evidence is conclusive from the file alone
    MEDIUM = "medium"  # strong evidence; one stated assumption (see `assumptions`)
    LOW = "low"        # weak / heuristic; only emitted when the rule's docs say so,
                       # and never gates a build by default

@dataclass(frozen=True)
class Evidence:
    kind: str            # "expression" | "taint-hop" | "config-value" | "reference" ...
    text: str            # the exact source text (a line, an expression, a `uses:` value)
    location: SourceRange
    note: str = ""       # what this piece of evidence shows

@dataclass(frozen=True)
class Finding:
    rule_id: str                    # "AG007" — never WS###, never another tool's ID
    rule_name: str                  # short slug, e.g. "script-injection"
    title: str                      # one line, e.g. "Untrusted PR title interpolated into run block"
    severity: Severity
    confidence: Confidence
    path: str                       # relative to scan root
    location: SourceRange           # exact line/column of the primary evidence
    evidence: tuple[Evidence, ...]  # full chain; for taint findings, source → hops → sink
    explanation: str                # what is wrong, in plain language (2–4 sentences)
    why_it_matters: str             # the concrete attack / failure scenario
    remediation: str                # the concrete fix, as imperative steps
    secure_example: str             # minimal corrected YAML snippet (valid YAML)
    references: tuple[str, ...]     # authoritative links (GitHub docs, OpenSSF, CVE, …)
    fingerprint: str                # stable ID, see §3.4 (computed by engine, not rules)
    assumptions: tuple[str, ...] = ()   # stated assumptions, if confidence < HIGH
    fixable: bool = False           # True only if an autofix exists (§9) and applies
    suggested_fix: str = ""         # the autofix diff hunk, when fixable (preview only)
```

### 3.1 Field rules

- `title`, `explanation`, `why_it_matters`, `remediation`, `secure_example`,
  `references` are **mandatory** for every rule. A rule that cannot write a
  secure example for its finding does not ship — the example is the product.
- `references` must be authoritative (docs.github.com, GitHub security blog,
  OpenSSF, a CVE, or the affected action's own docs). No blogspam, no dead links;
  S2 verifies every link returns HTTP 200 before the rule ships.
- `secure_example` must be valid YAML and must itself scan clean under the rule
  that produced the finding (S2 tests this property automatically).
- Findings never contain secret values. `evidence.text` is source *structure*
  (an expression, a `uses:` line, a permissions block) — if a value looks like a
  secret (matches `secrets.*` or a high-entropy token pattern), it is redacted
  to `<redacted>` before it enters a finding or a report.

### 3.2 Severity assignment (how a rule picks a tier)

- **Critical:** the vulnerable pattern is present *and* the exploit preconditions
  are present in the same file (e.g. `pull_request_target` + checkout of the PR
  head; tainted value reaching a `run:` sink in a job that holds secrets or a
  write token). No additional attacker step is needed beyond opening a PR.
- **High:** a serious misconfiguration whose exploitation needs one plausible
  extra step (unpinned third-party action — needs the upstream tag to move;
  `permissions: write-all` — needs any other flaw to become privilege escalation).
- **Medium:** a real risk that needs a specific additional factor (secret printed
  to logs in a job whose logs are broadly visible; cache poisoning where the cache
  key is attacker-influenced).
- **Low:** hygiene / defense-in-depth (missing `timeout-minutes`, missing version
  comment on a SHA pin).
- **Informational:** observations that are not defects (parse diagnostics,
  `security-events: write` noted as required evidence — following workflow-sentry's
  precedent of surfacing it as evidence rather than a defect).
- A rule's *default* severity is fixed in the catalog (PLAN.md). The config file
  can raise/lower a rule's severity (§4.3), but can never silently turn a
  Critical into Informational without that override being visible in the report
  header (the report lists active severity overrides).

### 3.3 Confidence

- Taint findings are High confidence only when the full chain is evidenced
  (source expression → each hop → sink, all in the scanned files). If a hop
  crosses a boundary the analyzer cannot see (reusable workflow in another repo,
  an action's internals, an artifact produced by another workflow), confidence
  drops to Medium and the finding says so in `assumptions`
  (e.g. "assumes the artifact consumed here was produced by the untrusted run").
- Heuristic rules (e.g. "this shell pattern *looks* dangerous") are Medium at best
  and must say what would confirm or refute them.

### 3.4 Fingerprints (`fingerprints.py`)

- `fingerprint = sha256("{path}\0{rule_id}\0{logical_location}\0{evidence_key}")`,
  truncated to 16 hex chars for display, full hash stored in JSON.
- `logical_location` is structural (`jobs.build.steps[2].run`), not a line number,
  so the fingerprint survives unrelated line moves; `evidence_key` is the
  normalized evidence (e.g. the expression text, the `uses:` value) so a *changed*
  finding gets a new fingerprint.
- Fingerprints are computed by the engine, never by rules, and are stable across
  runs on unchanged input (deterministic ordering, §5).

## 4. Rule engine interface (`rules/base.py`)

### 4.1 The `Rule` contract

```python
@dataclass(frozen=True)
class RuleMetadata:
    id: str                       # "AG007"
    name: str                     # "script-injection"
    title: str
    default_severity: Severity
    description: str              # one paragraph, for `actionguardian rules`
    references: tuple[str, ...]
    # Which model elements the rule needs — the engine uses this to schedule it.
    needs_taint: bool = False     # True: rule runs after the taint pass (§6)
    categories: tuple[str, ...] = ()  # e.g. ("injection", "events")

class Rule(ABC):
    metadata: RuleMetadata
    def check(self, ctx: RuleContext) -> Iterable[Finding]: ...

@dataclass
class RuleContext:
    workflow: Workflow
    config: ResolvedConfig        # per-rule severity/enablement after config merge
    taint: TaintGraph | None      # None unless the rule declared needs_taint
    # Helpers — rules use these, never raw dict access:
    def findings(self, ...) -> Finding: ...   # builds a Finding with fingerprint slot
    def suppressions(self) -> SuppressionSet: ...
```

Rules are **independent**: a rule reads the workflow model (+ taint graph if it
asked for one) and yields findings. Rules never call each other, never share
mutable state, and never depend on execution order. The engine runs rules in
registry order (sorted by rule ID) so output is deterministic.

### 4.2 Registry and discovery

- `rules/__init__.py` holds `REGISTRY: dict[str, Rule]` — explicit imports, no
  filesystem auto-discovery magic (explicit is greppable, testable, and cannot
  be surprised by a stray file). Adding a rule = one module + one registry line
  + one test file.
- `actionguardian rules` (S3) lists every registered rule with ID, name, default
  severity, and description, from the registry — never from a hand-maintained list.

### 4.3 Configuration (`config.py`, file `actionguardian.yml`)

```yaml
# actionguardian.yml — all fields optional; unknown fields are an error, not ignored.
version: 1
fail_on: high                 # severity threshold that fails the build (see §8)
severity:                     # per-rule severity overrides (visible in report header)
  AG003: medium
disable:                      # rules disabled entirely for this repo
  - AG012
enable:                       # allowlist mode: if non-empty, ONLY these rules run
  - AG001
paths:
  include:                    # globs, relative to config file; default: .github/workflows/**/*.y{,a}ml
    - ".github/workflows/**/*.yml"
  exclude:
    - ".github/workflows/fixtures/**"
suppressions:                 # config-file suppressions (see §4.4)
  - rule: AG005
    path: ".github/workflows/release.yml"
    reason: "Release job intentionally needs contents:write; reviewed 2026-12-04."
    expires: 2027-03-01
    # fingerprint binding is computed at suppression-creation time by `actionguardian`
    # (S3: a helper prints the fingerprint to paste here); an unbound suppression
    # is recorded as unbound and NEVER suppresses a finding.
baseline: ".actionguardian/baseline.json"   # optional default baseline path
```

- Config discovery: `actionguardian.yml` / `.actionguardian.yml` in the scan root,
  else `--config <path>`. If both exist, it is an error (ambiguity), not a silent pick.
- Validation is strict: unknown keys, unknown rule IDs, invalid severities, bad
  dates, and malformed globs all fail fast with a clear error naming the key and
  the file. A config that silently ignores a typo is worse than no config.
- Severity overrides and disables are reported in every report header so a
  suppressed Critical is visible, not hidden.

### 4.4 Suppressions

Three mechanisms, in precedence order (first match wins):

1. **Inline suppression comment** — on the line above the finding, or at the end
   of the offending line:
   ```yaml
   # actionguardian: ignore AG007 -- PR title is allowlisted to [a-z0-9-]+ by the previous step
   - run: echo "${{ github.event.pull_request.title }}"
   ```
   Format: `# actionguardian: ignore <RULE_ID>[, <RULE_ID>...] -- <reason>`.
   A reason is **required**; a bare ignore with no reason is an error diagnostic,
   not a suppression. The reason is recorded in the report's suppressed-findings
   section. Inline suppressions apply to the finding whose location is on the
   same line or the immediately following line.
2. **Config-file suppression** (§4.3) — bound to a finding fingerprint (+ the
   workflow file's configuration hash, following workflow-sentry's binding idea:
   if the workflow's relevant configuration changes, the suppression stops
   applying and the finding re-opens). Requires `reason` and `expires`.
3. **Baseline** (§5.3) — findings present in the baseline are "known"; with
   `--new-only` they do not fail the build, but they are still *listed*.

Suppressed findings are never deleted: every report has a "suppressed" section
listing rule, path, line, reason, and expiry. An expired suppression never
suppresses. Suppression of a Critical requires a reason *and* an expiry date —
no permanent Critical suppressions.

## 5. Engine (`engine.py`) — scan orchestration

```
scan(paths, config) -> ScanResult
  1. Discover files: expand paths (files or directories), apply include/exclude
     globs, sort deterministically (lexicographic by relative path). Symlinks
     resolving outside the scan root are skipped with a diagnostic.
  2. Parse each file (§2). Collect Workflow objects + ParseDiagnostics.
  3. Build the taint graph per workflow (§6). This runs once per workflow, not
     once per rule — rules that declared needs_taint share the graph.
  4. Run every enabled rule (registry order, sorted by ID) over every workflow.
     Rules yield Findings (fingerprint slot empty).
  5. Attach fingerprints (§3.4), apply severity overrides (§4.3).
  6. Apply suppressions (§4.4) — mark findings suppressed, keep them in the result.
  7. Apply baseline comparison (§5.3) — mark findings new/unchanged/resolved/
     unverified (baseline source not scanned in this run).
  8. Sort findings deterministically: (path, line, column, rule_id).
  9. Return ScanResult(findings, suppressed, diagnostics, stats, config_echo).
```

```python
@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...]      # unsuppressed, sorted
    suppressed: tuple[Finding, ...]    # suppressed, sorted, with reason attached
    diagnostics: tuple[ParseDiagnostic, ...]
    stats: ScanStats                   # files scanned/skipped, rules run, duration_ms
    config_echo: ConfigEcho            # effective config: overrides, disables, baseline used

def scan_paths(paths: list[str], config: Config | None = None) -> ScanResult: ...
def scan_text(text: str, path: str = "<stdin>") -> ScanResult: ...
    # library entry point for tests and embeddings; path is used in findings.
```

### 5.1 Performance notes

- Target: a 50-workflow repo scans in well under 5 s on this VM's class of machine;
  S2 measures and records the actual number (PLAN.md, Round 2). No per-file
  process spawns; parsing is the dominant cost (PyYAML) and is linear in file size.
- The taint graph is built once per workflow and shared. Rules do no I/O.
- Memory is bounded: findings are held in memory (a repo with thousands of
  findings is still small); files are read one at a time and capped at 1 MiB (§2.4).

### 5.2 Exit codes (CLI contract, S3 implements)

| Code | Meaning |
|---|---|
| 0 | No unsuppressed finding at or above `--fail-on` (default: `high`). |
| 1 | At least one unsuppressed finding at or above `--fail-on`. |
| 2 | Usage/config error (bad config, no files found, unknown rule, bad flag). |
| 3 | Internal error (unexpected exception; engine must print a traceback to stderr and exit 3, never 0). |

`--fail-on` accepts `critical|high|medium|low|informational|never`.
`--new-only` (requires `--baseline`) changes *failure evaluation only*: all
findings are still reported; only new/updated findings can fail the build.
Parse diagnostics alone never fail a build, but are always shown.

### 5.3 Baselines (`baseline.py`)

- A baseline is a JSON file produced by a previous scan (`--output baseline.json`
  in JSON format, or a dedicated `actionguardian baseline` snapshot — **[OPEN]**,
  S3 decides; default: the JSON report itself is the baseline).
- Comparison is by fingerprint: `new` (fingerprint not in baseline), `unchanged`,
  `resolved` (in baseline, absent now), `unverified` (baseline source file not
  scanned in this run — a missing file is never reported as "resolved").
- Baselines are relative to the scan root: paths stored relative, so a baseline
  works across checkouts.

## 6. Cross-step taint analysis (`taint.py`) — the headline feature

Designed in from the start. The taint engine is a separate pass that runs before
taint-aware rules; it is not bolted onto individual rules.

### 6.1 Trust model — sources

An expression context is **untrusted** when an outside actor can influence its
value without write access to the repository. The source table (S2 owns the exact
list; the table below is the minimum):

| Source (expression prefix) | Trust | Reason |
|---|---|---|
| `github.event.pull_request.title` / `.body` | UNTRUSTED | PR author controls it (forks included) |
| `github.event.issue.title` / `.body` | UNTRUSTED | issue author controls it |
| `github.event.comment.body` | UNTRUSTED | commenter controls it |
| `github.event.review.body` | UNTRUSTED | reviewer controls it |
| `github.event.pull_request.head.ref` / `.head.label` | UNTRUSTED | branch name from the fork |
| `github.head_ref` | UNTRUSTED | same, short form |
| `github.event.commits[*].message` | UNTRUSTED | commit message from the PR |
| `github.event.pull_request.user.login` and other `*.user.*` / `*.author.*` | UNTRUSTED | attacker-chosen display data |
| `github.event.inputs.*` | UNTRUSTED* | `workflow_dispatch` inputs are typed by the caller; treat as untrusted unless the workflow validates them (see §6.4) |
| `github.event.client_payload.*` | UNTRUSTED | `repository_dispatch` payload is caller-controlled |
| `github.ref` / `github.ref_name` | UNTRUSTED* | branch/tag name; untrusted when the trigger can be a fork PR |
| `github.event.*` (any other leaf) | UNKNOWN → treated as UNTRUSTED for sink purposes, flagged as assumption | fail closed on unknown event data |
| `github.sha`, `github.repository`, `github.workflow`, `github.run_id`, `github.job`, `github.action_*` | TRUSTED | platform-controlled identifiers |
| `secrets.*` | SECRET (distinct lattice value) | not attacker-controlled, but must never reach a disclosure sink (§6.3) |
| `vars.*` | TRUSTED* | repo/org variables are maintainer-controlled; note the assumption |
| `env.*` (workflow/job/step env) | TAINTED iff its value is tainted | propagation, see §6.2 |
| `steps.<id>.outputs.*` / `jobs.<id>.outputs.*` / `needs.<job>.outputs.*` | TAINTED iff the producing step/job output is tainted | propagation, see §6.2 |

The trigger matters: the same expression is more dangerous under
`pull_request_target` / `workflow_run` (privileged token + secrets present) than
under `pull_request` (read-only token, no secrets). The taint graph records the
trigger context on every flow so rules can raise severity when the sink job is
privileged — this is how a taint finding becomes Critical rather than High.

### 6.2 Propagation — how taint moves

Taint is a per-workflow data-flow graph. Nodes are *values* (expressions, env
vars, step outputs, files); edges are *flows*. The engine builds it in three
passes over the model:

1. **Seed:** every expression classified UNTRUSTED (§6.1) in any `run:`, `env:`,
   `with:`, `if:`, or output value becomes a tainted node, tagged with its source
   (the exact expression + location).
2. **Propagate within a job, step by step, in order:**
   - `env:` assignment: `env.FOO: ${{ github.event.issue.title }}` ⇒ `env.FOO`
     is tainted (source = the issue title). Any later step reading `$FOO` or
     `${{ env.FOO }}` reads tainted data.
   - `run:` block writes to `GITHUB_ENV` / `GITHUB_OUTPUT`: the engine parses
     `run:` text for `>> "$GITHUB_ENV"` / `>> $GITHUB_OUTPUT` patterns
     (`NAME=value` lines) and for `echo "name=value" >> $GITHUB_OUTPUT`.
     If the written value contains a tainted expression or a tainted `$VAR`,
     the named env var / step output becomes tainted. (This is deliberately
     syntactic — the engine reads the *text* of the script, it does not execute it.
     Values that cannot be resolved statically are marked tainted-with-assumption
     rather than dropped; see §6.4.)
   - Step outputs declared in `action.yml`-style `outputs:` on a step, and
     `jobs.<id>.outputs:` mappings that reference `steps.<id>.outputs.*` or
     `needs.<job>.outputs.*`, propagate taint across the step→job→downstream-job
     boundary. The graph records each hop with its location, so a finding can show
     the whole chain.
   - `with:` inputs to an action: a tainted value passed as an action input is
     recorded as flowing *into the action*. Whether the action then executes it is
     unknowable statically — the graph marks the edge `into-action (opaque)` and
     the finding's confidence drops to Medium with the assumption stated. It is
     never silently treated as safe.
   - Shell variables inside a single `run:` block: `$VAR` assignments (`VAR=...`)
     and their later uses in the same block propagate taint textually. This is
     best-effort and line-scoped; cross-block shell state is not modeled (a step's
     shell does not persist to the next step except via `GITHUB_ENV`, which *is*
     modeled).
3. **Propagate across jobs:** `needs.<job>.outputs.<name>` in a downstream job
   resolves to the upstream job's `outputs:` mapping, which resolves to its steps.
   A tainted upstream output taints the downstream read. `needs:` ordering is
   respected — a job cannot receive taint from a job it does not `need`.

**What is NOT modeled in v1 (explicit limits, not oversights):**
- Reusable workflows in other repositories (needs network + token). The graph
  records the call edge as `cross-repo (unresolved)`; a rule may emit a Medium
  "review this call" finding, never a Critical, on an unresolved edge.
- Action internals (what `actions/github-script` does with its `script:` input
  *is* modeled — it is inline text in the workflow; what a third-party action
  does with its inputs is opaque, per the `into-action` rule above).
- Artifacts (`actions/upload-artifact` / `download-artifact`): an artifact is a
  taint *carrier*. If a step writes tainted data to a file that is uploaded, and
  a later job downloads that artifact and uses its contents, the flow is real but
  the engine cannot see file contents statically. v1 handles this as: upload of a
  file written from tainted data ⇒ Medium finding on the upload step ("tainted
  artifact"); download + use in a privileged context ⇒ Medium finding on the
  consuming step, with the assumption stated. S2 must not upgrade either to
  Critical on file-content speculation.
- `GITHUB_ENV`/`GITHUB_OUTPUT` writes constructed dynamically (e.g. via
  `printf` with a variable filename) are marked `unresolved-write` and treated as
  tainting the *whole* env/output namespace of that step conservatively — with the
  assumption stated in the finding. Over-tainting with a stated assumption is
  preferable to silently dropping a flow.

### 6.3 Sinks — where tainted data must not reach

| Sink | Example | Rule |
|---|---|---|
| `run:` block (shell) | `run: echo "${{ github.event.issue.title }}"` | AG007 (direct) / AG008 (via taint chain) |
| `actions/github-script` `script:` | `script: core.setOutput('x', context.payload...)` | AG009 |
| `env:` of a step that executes a shell command using it | tainted env var read as `$VAR` in `run:` | AG008 |
| Secret disclosure: any sink that prints/logs/exfiltrates | `run: echo "${{ secrets.X }}"`, tainted value in `curl` URL, artifact upload of a file containing a secret | AG010/AG011 |
| `uses:` with a tainted ref | `uses: actions/checkout@${{ github.event... }}` | AG003 |
| `if:` conditions | tainted value controlling job execution | noted in taint graph; AG013 (event+permission+execution combo) |
| External calls in `run:` (`curl`, `gh api`, `git push`) with tainted arguments | `run: curl https://example.com/?q=${{ ... }}` | AG011 (exfiltration-shaped) |

A sink is **privileged** when its job has a write token, `secrets: inherit`, or
runs on a self-hosted runner — rules raise severity accordingly. The taint graph
annotates every sink with its job's privilege context so rules do not recompute it.

### 6.4 Sanitizers — what cleans taint

Taint is removed only by an explicit, recognized sanitizer — never by "the value
passed through a step, so it must be fine":

- **Env indirection for shell interpolation:** moving `${{ github.event... }}`
  out of a `run:` block into `env:` and referencing `$VAR` in the shell is the
  *documented safe pattern* — but it is safe only against *shell injection*, not
  against the value being dangerous data. So: env indirection **sanitizes the
  AG007 direct-interpolation finding** (the `run:` block no longer contains the
  expression) but the value **remains tainted** in the graph, and a rule that
  cares about the *data* (e.g. the value is later used as a git ref, a URL, or a
  filename) still fires. This distinction is the single most important subtlety
  in the design; S2 must implement it exactly this way and test it.
- **Allowlist validation:** an `if:` condition or a prior step that checks the
  value against an explicit allowlist (`contains(fromJSON('["a","b"]'), ...)`,
  a `case` statement over literal values, a regex anchored match in a prior step)
  is recognized as a sanitizer *only* when the check is an equality/allowlist
  match against literals. A `contains(github.event..., 'x')` substring check is
  NOT a sanitizer. When recognized, the taint edge is marked `sanitized-by`
  with the location of the check, and the finding is not emitted — but the
  sanitizer itself is recorded in the report's evidence so a reviewer can see it.
- **Quoting does not sanitize.** `"${{ ... }}"` inside `run:` is still injection.
  (workflow-sentry's WS009 precedent — quoted strings *inside the expression*
  don't trigger, but the expression itself in a shell still does — is followed here.)
- **`toJSON()` / encoding does not sanitize for shell sinks.** It changes the
  encoding, not the trust. Only a sink-appropriate encoding *plus* env indirection
  counts, and even then only for the shell-injection rule.

### 6.5 Graph representation (for S2)

```python
@dataclass(frozen=True)
class TaintNode:
    id: str                  # e.g. "job.build.step.2.env.TITLE"
    kind: str                # "source" | "env" | "output" | "sink" | "opaque-action" | ...
    location: SourceRange
    label: str               # human-readable, e.g. "env.TITLE in step 'greet'"

@dataclass(frozen=True)
class TaintEdge:
    from_id: str
    to_id: str
    kind: str                # "assign" | "env-write" | "output" | "needs" | "shell-var" | ...
    location: SourceRange
    sanitized_by: str | None = None   # location/ID of the sanitizer, if any

@dataclass
class TaintGraph:
    nodes: dict[str, TaintNode]
    edges: list[TaintEdge]
    def flows_to_sink(self, source_id: str) -> list[list[TaintEdge]]: ...
        # all paths from a source to any sink, for findings' evidence chains
    def is_tainted(self, node_id: str) -> bool: ...
```

The graph is per-workflow, built once, and exposed read-only to rules. Rules
ask "does tainted data reach this sink, and by which path?" and turn the returned
path into the finding's `evidence` chain. The graph itself is not part of the
public JSON output in v1 (it is large); **[OPEN]** whether S3 adds a
`--show-taint` debug output for it — default no.

## 7. Output formats (`reporters/`)

### 7.1 Terminal (`terminal.py`)

- Grouped by file, then severity (Critical first), then line. Each finding: severity
  badge, rule ID, title, `path:line:column`, one-line explanation, and the
  remediation's first line. `--verbose` (or default for Critical/High?) prints the
  full remediation + secure example. **[OPEN — S3 decides the exact verbosity
  split; default must fit a normal CI log without scrolling for pages.]**
- A summary footer: files scanned, findings by severity, suppressed count,
  baseline status (new/unchanged/resolved/unverified), and the effective
  `--fail-on` threshold. Colors when stdout is a TTY, plain text otherwise
  (never emit ANSI codes into a pipe).
- Exit code follows §5.2 regardless of format.

### 7.2 JSON (`json_report.py`)

- One JSON object, schema versioned (`"schema_version": 1`, `"tool": "actionguardian"`,
  `"tool_version": <version>`). Top level: `findings[]` (full Finding fields),
  `suppressed[]`, `diagnostics[]`, `stats`, `config` (effective config echo).
- Stable key order (insertion order, deterministic), sorted findings (§5).
  This JSON *is* the baseline format (§5.3).

### 7.3 SARIF (`sarif.py`) — SARIF 2.1.0

- `$schema`: `https://json.schemastore.org/sarif-2.1.0.json`, `version: "2.1.0"`.
- One `run` per scan; `tool.driver.name: "ActionGuardian"`,
  `informationUri` = the repo URL (once public; until then the docs URL placeholder
  **[OPEN — S3: use the GitHub repo URL once created]**), `rules[]` built from the
  registry (id, name, shortDescription, fullDescription, helpUri per rule,
  `defaultConfiguration.level`: `error` for Critical/High, `warning` for Medium,
  `note` for Low/Informational; `properties` carry `severity`, `confidence`,
  `remediation`, `secure_example`, `references`).
- Each finding ⇒ one `result`: `ruleId`, `level`, `message.text` (title + one-line
  explanation), `locations[]` with `physicalLocation` (`artifactLocation.uri` =
  path relative to scan root, `region.startLine/startColumn/endLine`, `regionExact`
  true when the location is exact, false for missing-property findings),
  `partialFingerprints` (the §3.4 fingerprint), `codeFlows` for taint findings
  (threadFlows with one location per hop — this is how the evidence chain
  surfaces in GitHub code scanning), and `properties` with `confidence`,
  `remediation`, `secureExample`, `references`, `suppressed` state.
- SARIF output must validate against the 2.1.0 schema (S2/S3 test with a local
  schema check; no network fetch at test time — vendor the schema or check
  structurally).
- Markdown/HTML reports are **not** v1 (workflow-sentry already covers HTML well;
  ActionGuardian wins on detection, not formats). **[OPEN — S3/Round 2 may add
  Markdown later if users ask; do not build it in v1.]**

## 8. CLI command surface (`cli.py`, S3 implements)

```
actionguardian scan [PATH...] [--config FILE] [--format terminal|json|sarif]
    [--output FILE] [--fail-on SEVERITY] [--new-only --baseline FILE]
    [--fix] [--dry-run] [--verbose] [--quiet]
    # Default PATH: .github/workflows. Default format: terminal.
    # `scan` is the default command: bare `actionguardian [PATH...]` == `scan`.

actionguardian check [PATH...] [same flags as scan]
    # Same as scan, but intended for CI gating: defaults --fail-on high and
    # --format terminal; exits non-zero per §5.2. (Thin wrapper over scan;
    # the distinction is intent and defaults, not a second engine.)

actionguardian rules [--format terminal|json] [--rule AG###]
    # List all rules (ID, name, default severity, description) from the registry.
    # --rule prints one rule's full metadata + remediation template.

actionguardian init [--force]
    # Write a starter actionguardian.yml in the current directory (with comments).
    # Refuses to overwrite an existing file unless --force. Never writes anything
    # else; never modifies workflows.

actionguardian version [--format terminal|json]
    # Print version + Python version + rule count. No scan.
```

Global flags: `--config`, `--verbose`/`--quiet`, `--no-color`. `--help` on every
command. Argument errors exit 2 with usage on stderr.

## 9. Autofix safety rules (`fix.py`)

Autofix is the most dangerous feature in this tool: it rewrites files the user
trusts. The rules are absolute:

1. **Opt-in only.** No fix is ever applied unless `--fix` is passed. `--fix`
   without `--yes` prints the diff and asks for confirmation on a TTY; in CI
   (non-TTY) `--fix` without `--yes` is an error telling the user to add `--yes`
   or use `--dry-run`. `--dry-run` (default preview) prints the unified diff and
   changes nothing.
2. **Allowlist, not open-ended.** v1 autofix covers **only**:
   - (a) **Interpolation-to-env rewrite** (AG007/AG008, single-expression cases
     only): move `${{ github.event... }}` from a `run:` line into a step `env:`
     entry and replace it with `$VAR`. Only when the expression is the *sole*
     `${{ }}` span on that line and the env name does not collide. Multi-expression
     lines, expressions inside `if:`, and expressions in `with:` are **not**
     autofixed.
   - (b) **SHA pinning** (AG001/AG002): only when the SHA can be resolved — which
     needs the GitHub API — so this fix is **network-gated and off by default**:
     it requires both `--fix` and an explicit `--allow-network` flag, and it
     refuses to run if no token is available (rate limits). The docs must recommend
     pinact for bulk pinning instead.
   - Nothing else in v1. In particular: permissions changes, `persist-credentials`,
     timeouts, and trigger changes are **never** autofixed — they change workflow
     behavior and can break builds.
   **[OPEN — S3 may shrink this allowlist further (e.g. ship only (a) in v1);
   it may never grow it without a design note and new tests.]**
3. **Diff first, always.** Every fix prints a unified diff before applying.
   Applied fixes are listed in the report; a fix that fails to apply cleanly
   aborts that file (no partial writes).
4. **Atomic writes.** A fixed file is written to a temp file in the same directory
   and renamed over the original, preserving permissions. No in-place stream edits.
5. **Re-scan after fix.** After applying fixes, the engine re-scans the changed
   files and reports whether each fixed finding is gone and whether any *new*
   finding appeared. A fix that introduces a new finding is reported as a failure
   and the user is told to review the diff.
6. **Fixes are verifiable.** Every autofix has a test proving the fixed workflow
   scans clean under the rule it fixed, and that the fix is idempotent (running
   `--fix` twice changes nothing the second time).
7. **Never fix what you do not understand.** If the YAML around a finding is
   ambiguous (anchors, merge keys, multi-document files), the fix is skipped with
   a reason. YAML anchors/aliases are preserved or the fix is refused — never
   silently expanded.

## 10. GitHub Action shape (`action.yml`, S3 implements)

```yaml
# action.yml (draft — S3 finalizes)
name: "ActionGuardian"
description: "Security intelligence for GitHub Actions — scan workflows for misconfigurations."
runs:
  using: "composite"          # v1: composite wrapping the pip-installed CLI (simplest, auditable)
  steps:
    - run: pip install actionguardian==<version>   # pinned version; S3 decides the pin
      shell: bash
    - run: actionguardian check --format sarif --output actionguardian.sarif ${{ inputs.path }}
      shell: bash
inputs:
  path:       { description: "Path(s) to scan", default: ".github/workflows" }
  fail-on:    { description: "Severity that fails the build", default: "high" }
  config:     { description: "Path to actionguardian.yml", default: "" }
  # No token input in v1 — the core scan needs none.
```

- The Action runs with `permissions: contents: read` only, and the example
  workflow in the repo (`.github/workflows/actionguardian.yml`) uses exactly that.
- SARIF upload is a separate step in the example workflow
  (`github/codeql-action/upload-sarif`), not baked into the Action — so users who
  only want the gate don't pay for the upload, and the Action never needs
  `security-events: write` itself.
- **[OPEN — S3: composite vs. Docker action.** Composite is the v1 default because
  it is transparent (users can read every step) and needs no image maintenance.
  A Docker action pins the runtime better but adds a build/publish pipeline;
  revisit after v1 if users ask.]

## 11. Config file format — summary

See §4.3 for the full example. File: `actionguardian.yml` (or
`.actionguardian.yml`), `version: 1`, keys: `fail_on`, `severity` (per-rule
overrides), `disable`, `enable`, `paths.include/exclude`, `suppressions[]`
(`rule`, `path`, `reason`, `expires`, fingerprint binding), `baseline`.
Strict validation; unknown keys are errors.

## 12. Performance / reliability notes

- **Offline core analysis:** zero network in the default scan (test: run with
  networking disabled; S2 adds this test).
- **Deterministic output:** sorted discovery, sorted findings, no timestamps in
  findings, relative paths only (§0.4, §5).
- **Malformed YAML handled gracefully:** one diagnostic per bad file, scan
  continues (§2.4). A single bad file must never fail the whole scan with a
  traceback.
- **Scanned code never executed:** no `eval`, no subprocess on workflow content,
  no URL fetches from workflow files (§2.4).
- **No repo secrets needed:** the scan reads workflow YAML only. It never reads
  `.env`, `.git/config`, or any secrets store, and never prints a secret value (§3.1).
- **Resource bounds:** 1 MiB per file (configurable), bounded findings in memory,
  no unbounded recursion on YAML anchors (PyYAML's loader is used with anchor
  expansion limits — S2 must verify `yaml.compose` handles hostile anchors
  without exponential blowup, e.g. billion-laughs-style alias chains; if it does
  not, add a node-count cap and emit a diagnostic).
- **Python 3.12, stdlib + PyYAML only.** No `requests`, no `click`, no `rich` in
  v1 — `argparse` + plain terminal output keep the install trivial and the audit
  surface small. (If S3 wants color, it uses hand-rolled ANSI with TTY detection.)
- **Error handling:** the engine catches per-file exceptions (parse, rule) and
  converts them to diagnostics; only an unexpected engine-level failure exits 3.

## 13. What S2/S3 may change — and what they may not

**May not change without coming back to this document:**
- The Finding model field set (§3) and the `AG###` numbering.
- The offline/read-only/deterministic principles (§0).
- The autofix allowlist (§9) — it may shrink, never grow silently.
- The taint sanitizer rules (§6.4) — especially "quoting does not sanitize" and
  "env indirection sanitizes the shell rule but not the data taint".

**May decide freely:**
- One module per rule vs. one module per rule family; exact helper layout inside
  `rules/`; `refs.py` vs. putting `ActionRef` in `expressions.py`.
- Terminal verbosity split; whether `check` differs from `scan` beyond defaults.
- Whether the baseline is the JSON report or a dedicated snapshot command.
- Composite vs. Docker action (default composite, §10).
- Test framework details (pytest is assumed; S2 confirms).
