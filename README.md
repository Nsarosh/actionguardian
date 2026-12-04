# ActionGuardian

> **Security intelligence for GitHub Actions.**

ActionGuardian is a Python static analyzer for GitHub Actions workflows.
It finds dangerous misconfigurations — unpinned actions, excessive token
permissions, leaked secrets, script injection, pwn-request patterns — and
explains each one with the exact evidence, why it matters, and a secure
example you can copy.

Its headline feature is **cross-step taint analysis**: untrusted event data
(a PR title, an issue body, a commit message) is tracked as it flows across
steps, `env:` variables, step/job outputs, `GITHUB_ENV` / `GITHUB_OUTPUT`,
and downstream jobs — and the finding shows the full chain
(source → each hop → sink). A workflow that launders attacker input through
an intermediate variable is invisible to per-expression checkers. It is not
invisible to ActionGuardian.

**Status:** 0.1.0, unreleased. The engine and CLI are built and tested
(127 tests passing); the package has not been published to PyPI yet and the
public repository does not exist yet. See
[`CHANGELOG.md`](CHANGELOG.md).

## Principles

- **Offline core.** The default scan makes zero network requests, needs no
  token, no secrets, and no GitHub account.
- **Read-only by default.** Scanning never modifies a file. Fixes happen
  only under an explicit `--fix`, from a narrow allowlist.
- **Never invent a vulnerability.** Every finding cites the exact evidence
  (file, line, expression, taint chain) that produced it. No finding without
  evidence; no aggregate "security score"; a clean scan does not prove a
  workflow safe.
- **Deterministic output.** Same input + same config + same version ⇒
  byte-identical findings. No timestamps, no absolute paths in output.
- **Precision over recall.** A rule that fires wrongly in CI trains users to
  ignore the tool. Every finding carries a confidence, and taint findings
  carry an evidence chain a human can verify in seconds.
- **Python 3.12, stdlib + PyYAML only.** No `requests`, no `click`, no
  `rich` — `argparse` + plain terminal output keep the install trivial and
  the audit surface small.

## The problem

GitHub Actions workflows are code that runs with a token and secrets — and
they routinely consume attacker-controlled input. A PR title interpolated
into a `run:` block is arbitrary code execution. A `pull_request_target`
workflow that checks out the PR head is a pwn request: anyone who opens a
PR gets code execution with write access. A tag ref (`@v4`) can be repointed
at different code without any workflow change. These are not hypothetical:
they are the most common CI/CD supply-chain failures, and they hide in YAML
that looks innocuous.

## Why existing solutions fall short

See [`COMPETITIVE_ANALYSIS.md`](COMPETITIVE_ANALYSIS.md) for the full
comparison. In short:

| Tool | What it misses |
|---|---|
| **zizmor** (Rust) | Deepest rule set in the space, but no Critical severity tier, no baseline/new-only gating, terse per-finding remediation, and a Rust contribution bar. |
| **actionlint** (Go) | A linter, not a security analyzer: no least-privilege, pinning, secret, or trust-boundary analysis; no SARIF. |
| **OpenSSF Scorecard** (Go) | One repo-wide 0–10 score per check — no per-line location, no per-finding fix. A repo can score well while one workflow still contains a Critical injection. |
| **pinact** (Go) | A fixer, not a detector: it pins what you tell it to pin. It says nothing about permissions, secrets, triggers, injection, or runners — and pinning needs the GitHub API. |
| **Gato-X** (Python) | Offensive, token-gated, recall-tuned: built for red teams, not for gating a maintainer's CI. No remediation story, no autofix, no baseline. |
| **step-security / Harden-Runner** (TypeScript) | Runtime protection, not static analysis: it does nothing until the workflow runs, and cannot tell you before merge that a workflow contains a pwn request. |
| **workflow-sentry** (Python) | The closest incumbent — Python, offline, baselines — but its injection rule is per-expression only: it does not track untrusted data through `env:`, outputs, or downstream jobs. |

ActionGuardian takes the best ideas in this space — zizmor's depth and
offline posture, workflow-sentry's baselines and fingerprints — and adds
what none of them has: **cross-step taint analysis, offline, in Python**,
with a Critical tier, baseline/new-only gating, and full per-finding
remediation (explanation + why-it-matters + fix + secure example + links)
as structured data in every output format.

What ActionGuardian deliberately does **not** do: re-implement actionlint
(syntax linting), pinact (SHA resolution), Scorecard (posture scoring),
Harden-Runner (runtime EDR), or Gato-X's attack features. It detects; it
points at pinact/Dependabot for pinning; it recommends runtime controls
where relevant but never depends on them.

## Installation

Requires Python 3.12+ and PyYAML (the only runtime dependency).

```bash
# From a checkout (the package is not on PyPI yet and the public
# repository does not exist yet — install from your local checkout):
cd actionguardian
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"   # dev extras: pytest
```

Verify the install:

```
$ actionguardian version
actionguardian 0.1.0
Python 3.12.3
Rules: 18
```

## Quick start — first scan in under 5 minutes

```bash
# Scan the current repo's workflows (the default path):
actionguardian scan

# Scan a specific file or directory:
actionguardian scan .github/workflows
actionguardian scan examples/vulnerable.yml

# CI gating (same engine, intent is the gate):
actionguardian check .github/workflows

# Machine-readable output for CI / code scanning:
actionguardian scan --format json --output report.json .github/workflows
actionguardian scan --format sarif --output report.sarif .github/workflows
```

Exit codes: `0` = no finding at or above `--fail-on` (default `high`);
`1` = findings at/above the threshold; `2` = usage/config error;
`3` = internal error.

## Example output

Real output from the tool (0.1.0) against the bundled demo workflow,
`examples/vulnerable.yml`:

```
$ actionguardian scan examples/vulnerable.yml

examples/vulnerable.yml
[CRITICAL] AG002 unpinned-action-branch — Action pinned to branch or no ref @main
  examples/vulnerable.yml:18:15
  `actions/setup-node@main` uses @main. A branch ref can move on every push, so the workflow runs whatever code is at the tip at run time — there is no stable, reviewable version.
  Fix: Pin the action to a full 40-hex commit SHA and keep the version as a trailing comment, e.g. `uses: owner/repo@<full-sha> # vX.Y.Z`.
[CRITICAL] AG012 pull-request-target-checkout — Privileged workflow checks out attacker-controlled PR code
  examples/vulnerable.yml:24:11
  This workflow runs on `pull_request_target` (or `workflow_run`) with a privileged token, and step `1` checks out the PR head (`${{ github.event.pull_request.head.sha }}`). The checked-out code is attacker-controlled and runs with the privileged token and secrets.
  Fix: Use `pull_request` for building untrusted code. Keep `pull_request_target` only for labeling/commenting, without checking out the PR head — check out the base ref instead.
[CRITICAL] AG007 script-injection — Untrusted github.event.pull_request.title interpolated into run block
  examples/vulnerable.yml:31:14
  The expression `${{ github.event.pull_request.title }}` is interpolated directly into a `run:` block. GitHub Actions expands it before the shell runs, so an attacker who controls the value can inject arbitrary shell commands.
  Fix: Move the value into `env:` and reference `$VAR` in the shell — never interpolate untrusted data into `run:` directly.
[HIGH] AG004 excessive-permissions — Workflow grants `permissions: write-all`
  examples/vulnerable.yml:10:14
  The workflow grants the GITHUB_TOKEN write access to every scope. Any flaw in any job — an injection, a compromised action — becomes full repository write access.
  Fix: Set top-level `permissions: {}` (or `contents: read`) and grant only the scopes each job needs, per job.
[HIGH] AG001 unpinned-action-tag — Action pinned to mutable tag @v4
  examples/vulnerable.yml:20:15
  `actions/checkout@v4` pins the action to the tag `v4`. Tags are mutable: the upstream maintainer (or an attacker who compromises the tag) can repoint the tag at different code, and the workflow will silently run it.
  Fix: Pin the action to a full 40-hex commit SHA and keep the version as a trailing comment so Dependabot/Renovate can update it. Use pinact or Dependabot to manage pins.
[HIGH] AG014 untrusted-checkout — Checkout uses an attacker-controlled ref
  examples/vulnerable.yml:24:11
  `actions/checkout` is given `ref: ${{ github.event.pull_request.head.sha }}`, whose value is attacker-controlled. The workflow checks out whatever ref the attacker names.
  Fix: Check out the merge commit or the base ref, or validate the ref against an allowlist before checking it out.
[HIGH] AG003 suspicious-action-ref — Docker action without a digest
  examples/vulnerable.yml:26:15
  `docker://alpine:3.19` runs a Docker action pinned by tag only. Tags are mutable, so the image can change without any workflow change.
  Fix: Pin the image by digest, e.g. `docker://image:tag@sha256:<digest>`.
[HIGH] AG010 secret-exposed — Secret interpolated directly into a run block
  examples/vulnerable.yml:33:7
  A secret value (${{ secrets.DEPLOY_TOKEN }}) reaches a place where it can be recorded: logs, step/job outputs, or artifact contents. Secrets printed to logs stay visible to anyone who can read the run's logs.
  Fix: Never print secrets. Pass them via `env:` to the command that needs them, and use `::add-mask::` if a value might appear in output. Do not put secrets in outputs or artifact paths.
[HIGH] AG016 curl-pipe-shell — Remote script piped into an interpreter
  examples/vulnerable.yml:37:1
  `curl -fsSL https://example.com/install.sh | bash` downloads a remote script and pipes it straight into an interpreter. Whatever the server returns at run time is executed — there is no checksum, signature, or review step.
  Fix: Download the script, verify its checksum or signature, then execute the verified file — or use a pinned action/package instead.
[MEDIUM] AG017 self-hosted-cache-poisoning — Job `build` runs on a self-hosted runner with a fork-controllable trigger
  examples/vulnerable.yml:14:5
  Job `build` runs on a self-hosted runner and the workflow has a fork-controllable trigger. Self-hosted runners are persistent: state, credentials, and files survive between runs, so untrusted code can persist and steal secrets from later runs.
  Fix: Use GitHub-hosted runners for PR-triggered jobs. If self-hosted runners are required, isolate them per trust level and never share one between untrusted and trusted runs.
[LOW] AG018 missing-timeout-container-digest — Job `build` has no `timeout-minutes`
  examples/vulnerable.yml:14:5
  Job `build` has no `timeout-minutes`. A hung job burns runner time and can hold its token for hours.
  Fix: Add `timeout-minutes: <N>` to every job (e.g. 10–30 for most jobs).

Scanned 1 file(s); 11 finding(s) (3 critical, 6 high, 1 medium, 1 low)
Fail-on threshold: high
```

And the secure counterpart, `examples/clean.yml`, scans with zero findings:

```
$ actionguardian scan examples/clean.yml
No findings. Workflows look clean under the enabled rules.
(A clean scan does not prove a workflow safe — see SECURITY.md.)

Scanned 1 file(s); 0 finding(s) (none)
Fail-on threshold: high
```

## How it works

### Cross-step taint analysis

The taint engine runs once per workflow, before the taint-aware rules:

1. **Seed.** Every expression classified *untrusted* — PR/issue titles and
   bodies, comment bodies, commit messages, `github.head_ref`,
   `workflow_dispatch` inputs, `repository_dispatch` payloads, and any other
   unknown `github.event.*` leaf (fail closed) — becomes a tainted node,
   tagged with its exact source expression and location. `secrets.*` is a
   distinct lattice value: not attacker-controlled, but must never reach a
   disclosure sink.
2. **Propagate, step by step, in order.** `env:` assignments, `run:` writes
   to `GITHUB_ENV` / `GITHUB_OUTPUT`, step outputs, job outputs, and
   `needs.<job>.outputs.<name>` in downstream jobs all carry taint forward.
   Shell variables inside a single `run:` block propagate textually. The
   graph records each hop with its location, so a finding can show the
   whole chain.
3. **Sinks.** A tainted value reaching a `run:` block, a
   `actions/github-script` `script:`, an external call (`curl`, `gh api`,
   `git push`), or a `uses:` ref is a finding. A sink is *privileged* when
   its job has a write token, `secrets: inherit`, or a self-hosted runner —
   that is how a taint finding becomes Critical rather than High.

One subtlety matters more than any other: **env indirection sanitizes the
shell rule but not the data taint.** Moving `${{ github.event... }}` out of
a `run:` block into `env:` and referencing `$VAR` stops direct shell
injection (AG007 no longer fires) — but the value remains tainted in the
graph, and a rule that cares about the *data* (used as a git ref, a URL, a
filename) still fires. Quoting does not sanitize. `toJSON()` does not
sanitize for shell sinks. Only an allowlist check against literals
sanitizes — and the sanitizer is recorded in the evidence so a reviewer can
see it.

A taint finding looks like this (JSON, from the AG008 fixture — issue title
written to `GITHUB_OUTPUT` in one step, read in the next):

```
Untrusted data reaches a shell sink via 1 hop(s)        [AG008, High]
  source:  ${{ github.event.issue.title }}            line 10
  hop:     step output `out` (via $GITHUB_OUTPUT)
  sink:    echo "${{ steps.pass.outputs.out }}"        line 11
```

AG007 fires only for direct interpolation with no intermediate hop; if a
taint chain exists, AG008 owns it — never both for the same sink.

### The rule engine

Rules are independent: each reads the typed workflow model (plus the taint
graph if it asked for one) and yields findings. Rules never call each other
and never depend on execution order; the engine runs them in registry order
(sorted by rule ID) so output is deterministic. Every finding carries the
same shape: rule ID, title, severity, confidence, exact location, evidence
chain, explanation, why-it-matters, remediation, secure example,
authoritative references, and a stable fingerprint (structural, so it
survives unrelated line moves).

### Parsing

PyYAML's `safe_load` discards line numbers, so the parser works in two
layers: `yaml.compose_all()` for the node tree (every node carries its
source mark), then conversion into a typed model (`Workflow` / `Job` /
`Step`) that keeps a mapping from each model object to its source node.
Malformed YAML is a diagnostic (rule id `AG000`, Informational), not a
crash — the scan continues with the files it can read. Duplicate YAML keys
are detected at the node layer. Files over 1 MiB are skipped with a
diagnostic. Scanned code is untrusted input: it is parsed, never executed,
and no URL found in a workflow is ever fetched.

## The 18 rules

Real output of `actionguardian rules` (0.1.0):

```
AG001  unpinned-action-tag  [HIGH]  A `uses:` reference pins an action to a mutable tag instead of a full commit SHA.
AG002  unpinned-action-branch  [CRITICAL]  A `uses:` reference uses a branch ref (or no ref), which moves on every push.
AG003  suspicious-action-ref  [HIGH]  A `uses:` value contains an expression, a Docker action without a digest, or a local path escaping the repo.
AG004  excessive-permissions  [HIGH]  `permissions: write-all`, or a broad write scope at workflow level when no job narrows it.
AG005  missing-permissions  [MEDIUM]  No `permissions:` at workflow level and no job-level `permissions:` anywhere — the token inherits the repository default.
AG006  secrets-inherit  [MEDIUM]  A reusable-workflow call uses `secrets: inherit`, passing every secret to the called workflow.
AG007  script-injection  [CRITICAL]  An untrusted expression interpolated directly into a `run:` block.
AG008  cross-step-taint  [CRITICAL]  Untrusted data reaches a `run:` sink through env vars, outputs, or GITHUB_ENV/GITHUB_OUTPUT.
AG009  github-script-injection  [HIGH]  Untrusted data inside `actions/github-script` `script:` input, or an evaluated code expression.
AG010  secret-exposed  [HIGH]  A secret is interpolated into a `run:` block, printed, written to an output, or included in an artifact path.
AG011  exfiltration  [HIGH]  A secret (or tainted value) is sent to an external destination — curl/wget URL or header, `gh api`, `git push`, or an uploaded artifact.
AG012  pull-request-target-checkout  [CRITICAL]  A `pull_request_target` (or `workflow_run`) workflow checks out the PR head — the pwn-request pattern.
AG013  risky-event-permission-execution-combo  [HIGH]  A workflow combines two of: a fork-controllable trigger, a write token / `secrets: inherit`, execution of untrusted code.
AG014  untrusted-checkout  [HIGH]  `actions/checkout` with a `ref:` (or `repository:`) taken from untrusted event data.
AG015  workflow-run-artifact-trust  [MEDIUM]  A `workflow_run`-triggered workflow downloads artifacts and then runs them or uses them with a privileged token, without validation.
AG016  curl-pipe-shell  [HIGH]  `run:` contains `curl … | bash|sh|python|pwsh` (or `wget … | …`, or `bash <(curl …)`).
AG017  self-hosted-cache-poisoning  [MEDIUM]  Self-hosted runners on fork-controllable triggers, or cache keys containing untrusted event data.
AG018  missing-timeout-container-digest  [LOW]  A job without `timeout-minutes`, or a `container:` image without a digest.
```

Per-rule documentation — what each rule detects, its severity and
confidence, a vulnerable example, why it matters, the fix, and a secure
example — lives in [`docs/rules/`](docs/rules/AG001.md). Severity notes:
AG007 is Critical only when the trigger can be fork-controlled (otherwise
High); AG008 is Critical only when the sink job is privileged (otherwise
High); AG011 is Medium for tainted data in an unprivileged job; AG001's
bare-SHA-without-a-version-comment note is Low.

## Before / after

### Script injection (AG007)

Before — a PR title interpolated into the shell:

```yaml
- run: |
    echo "Title: ${{ github.event.pull_request.title }}"
```

After — the value travels via `env:`, never through the shell parser:

```yaml
- name: Greet
  env:
    TITLE: ${{ github.event.pull_request.title }}
  run: |
    echo "Title: $TITLE"
```

This is the exact pattern in `examples/clean.yml`, which scans with zero
findings. Note the subtlety above: env indirection stops the *injection*,
but the value is still untrusted data — do not use `$TITLE` as a git ref,
a URL, or a filename without validating it.

### Unpinned action (AG001)

Before:

```yaml
- uses: actions/checkout@v4
```

After — full SHA, version kept as a comment so Dependabot/Renovate can
update it:

```yaml
- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
```

### Excessive permissions (AG004)

Before:

```yaml
permissions: write-all
```

After — least privilege at the top, per-job grants only where needed:

```yaml
permissions:
  contents: read
jobs:
  release:
    permissions:
      contents: write
```

## Configuration

`actionguardian init` writes a commented starter `actionguardian.yml`
(refuses to overwrite without `--force`). All fields are optional; unknown
fields are an error, not ignored.

```yaml
version: 1
fail_on: high                 # severity that fails the build
severity:                     # per-rule severity overrides (shown in every report header)
  AG003: medium
disable:                      # rules disabled entirely for this repo
  - AG012
enable:                       # allowlist mode: if non-empty, ONLY these rules run
  - AG001
paths:
  include:
    - ".github/workflows/**/*.yml"
  exclude:
    - ".github/workflows/fixtures/**"
suppressions:                 # config-file suppressions: reason + expiry required
  - rule: AG005
    path: ".github/workflows/release.yml"
    reason: "Release job intentionally needs contents:write; reviewed 2026-12-04."
    expires: 2027-03-01
baseline: ".actionguardian/baseline.json"
```

**Suppressions.** Inline, on the line above the finding or at the end of
the offending line — a reason is required; a bare ignore with no reason is
a diagnostic, not a suppression:

```yaml
# actionguardian: ignore AG007 -- PR title is allowlisted to [a-z0-9-]+ by the previous step
- run: echo "${{ github.event.pull_request.title }}"
```

Config-file suppressions are bound to a finding fingerprint: if the
workflow's relevant configuration changes, the suppression stops applying
and the finding re-opens. Suppressed findings are never deleted — every
report lists them with rule, path, line, reason, and expiry. An expired
suppression never suppresses.

**Baselines.** A JSON report from a previous scan *is* the baseline.
Gate PRs on new findings only:

```bash
actionguardian scan --format json --output baseline.json .github/workflows
actionguardian scan --new-only --baseline baseline.json .github/workflows
```

Comparison is by fingerprint: `new`, `unchanged`, `resolved`, or
`unverified` (a baseline source file not scanned in this run — a missing
file is never reported as "resolved"). Verified against the demo workflow:
with the baseline taken from the same file, the second scan reports
`0 new, 11 unchanged, 0 resolved, 0 unverified` and exits 0.

## Autofix (opt-in, narrow allowlist)

Autofix rewrites files you trust, so it is deliberately narrow:

- **(a) Interpolation-to-env rewrite** (AG007/AG008, single-expression lines
  only): moves `${{ github.event... }}` from a `run:` line into a step
  `env:` entry and replaces it with `$VAR`. Multi-expression lines,
  expressions inside `if:`, and expressions in `with:` are **not**
  autofixed.
- **(b) SHA pinning** (AG001/AG002): **not implemented in v1** — resolving a
  tag to a SHA needs the GitHub API. Use
  [pinact](https://github.com/suzuki-shunsuke/pinact) or Dependabot/Renovate
  for bulk pinning.

```bash
actionguardian scan --fix --dry-run examples/vulnerable.yml   # preview the diff, change nothing
actionguardian scan --fix --yes examples/vulnerable.yml       # apply (non-TTY requires --yes)
```

Every fix prints a unified diff before applying, writes atomically, and the
engine re-scans the changed files afterwards to confirm each fixed finding
is gone and no new finding appeared. `--fix` without `--yes` on a non-TTY
is refused. Permissions changes, `persist-credentials`, timeouts, and
trigger changes are **never** autofixed.

Real `--dry-run` preview for the AG007 finding in `examples/vulnerable.yml`:

```diff
--- a/vulnerable.yml
+++ b/vulnerable.yml
@@ -28,7 +28,9 @@
           args: echo hi
       # AG007: untrusted PR title interpolated directly into a run: block.
       - run: |
-          echo "Title: ${{ github.event.pull_request.title }}"
+          echo "Title: $TITLE"
+        env:
+          TITLE: ${{ github.event.pull_request.title }}
       # AG010: secret printed to logs.
       - run: echo "${{ secrets.DEPLOY_TOKEN }}"
         env:
```

## GitHub Action

`action.yml` is a composite action. It needs `permissions: contents: read`
only, makes no network requests in its default scan, and takes no token.
SARIF upload is deliberately **not** baked in — it is a separate step in
the calling workflow, so users who only want the gate do not need
`security-events: write`.

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - name: Scan workflows
        uses: ./   # the Action from this checkout; use the published
                   # actionguardian/actionguardian action once published
        with:
          path: .github/workflows
          fail-on: high
```

The repo dogfoods itself: [`.github/workflows/actionguardian.yml`](.github/workflows/actionguardian.yml)
scans the repo's own workflows on every PR and push to `main`. A variant
with SARIF upload to code scanning lives in
[`examples/github-action-sarif.yml`](examples/github-action-sarif.yml) —
note the comment there: the SARIF-upload shape currently trips one Medium
AG006 note on the upload job (it grants `security-events: write`, which the
workflow-level block does not list). That is the least-privilege shape
GitHub documents, and the gate still passes at `fail-on: high`.

## Output formats

- **Terminal** (default): grouped by file, then severity (Critical first).
  `--verbose` prints full remediation, secure example, and evidence;
  `--quiet` prints only the one-line summary. No ANSI color when piped.
- **JSON** (schema v1): one object — `schema_version`, `tool`,
  `tool_version`, `findings[]` (full finding fields),
  `suppressed[]`, `diagnostics[]`, `stats`, `config` (effective config
  echo). This JSON *is* the baseline format.
- **SARIF 2.1.0**: one run; `tool.driver.name: "ActionGuardian"`;
  `defaultConfiguration.level` is `error` for Critical/High, `warning` for
  Medium, `note` for Low/Informational; taint findings carry `codeFlows`
  with one location per hop; findings carry `partialFingerprints`.

Markdown/HTML reports are not v1.

## Architecture summary

`src/` layout, stdlib + PyYAML only. The engine is importable as a library
(`import actionguardian`) with no CLI side effects; only `cli.py` reads
`sys.argv` / writes stdout.

```
src/actionguardian/
├── __init__.py  __main__.py  cli.py          # argparse surface, exit codes
├── config.py    findings.py  fingerprints.py
├── parser.py    model.py     expressions.py  # two-layer YAML parse, typed model
├── taint.py     engine.py    baseline.py     # taint graph, scan pipeline
├── suppressions.py  fix.py                   # suppressions, autofix allowlist
├── rules/       # base.py, registry, one module per rule family
└── reporters/   # terminal.py, json_report.py, sarif.py
```

Full design: [`ARCHITECTURE.md`](ARCHITECTURE.md). Implementation plan and
rule catalog: [`PLAN.md`](PLAN.md).

## Current limitations

- **Cross-repo reusable workflows are not followed.** A call into another
  repository is recorded as an unresolved edge; no finding is raised on it
  beyond what is visible locally.
- **Action internals are opaque.** What a third-party action does with its
  inputs cannot be known statically; a tainted value passed as an action
  input is marked `into-action (opaque)` and confidence drops to Medium
  with the assumption stated.
- **Artifacts are carriers, not flows.** An upload of a file written from
  tainted data is a Medium finding on the upload step; a download + use in
  a privileged context is a Medium finding on the consuming step. Neither
  is upgraded to Critical on file-content speculation.
- **No online checks.** Impostor-commit / typosquat detection and
  known-vulnerable-action advisories need the GitHub API and a
  vulnerability database; they are out of v1 scope by design.
- **No Markdown/HTML reports in v1.** Terminal, JSON, and SARIF only.
- **SHA-pinning autofix is not implemented** (see Autofix above).
- **AG013/AG006 interaction (resolved in Round 2).** AG013's leg (b) now
  uses a job's *effective* permissions (job-level replaces workflow-level),
  and AG006 no longer flags per-job write grants. The recommended shape —
  a restrictive workflow-level block plus per-job grants — scans clean on
  both rules. See `examples/github-action-sarif.yml`.
- **AG010(c) does not follow secrets through `GITHUB_OUTPUT`.** A secret
  written to `$GITHUB_OUTPUT` is flagged at the write site, but a
  downstream step that reads the value back through `needs.*.outputs.*`
  is not flagged at the use site. The secret itself is still caught at
  the write site, so this is a completeness gap, not a blind spot.
- **A clean scan does not prove a workflow safe.** Static analysis cannot
  determine whether referenced third-party code is trustworthy, and cannot
  see runtime behavior. See [`SECURITY.md`](SECURITY.md).

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) — dev setup, how to add a rule
(one module + one registry line + fixtures + tests), how to run tests, code
style, and the PR process. Security reports: see
[`SECURITY.md`](SECURITY.md). Code of conduct:
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## License

MIT — see [`LICENSE`](LICENSE). **Note:** the license choice (MIT vs
Apache-2.0) was left open in the plan and is awaiting the maintainer's
confirmation; the package metadata already declares MIT, so the LICENSE
file matches it. See [`CHANGELOG.md`](CHANGELOG.md).
