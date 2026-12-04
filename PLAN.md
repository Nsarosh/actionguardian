# ActionGuardian — Implementation Plan

> **Status:** S1 plan, 2026-12-04. S2 builds the engine + rules; S3 builds the CLI +
> Action + packaging; Round 2 adds tests + docs; Stages 9–10 audit + final verify.
> Rule IDs are `AG###` — never `WS###`, never another tool's IDs. Severities below
> are the **defaults**; `actionguardian.yml` can override them (see
> ARCHITECTURE.md §4.3). Python 3.12, stdlib + PyYAML only. No publishing, no
> registering packages, no external accounts in any stage.

## 0. Stage map

| Stage | Owner | Exit criteria |
|---|---|---|
| S1 (this doc) | S1 — done | Repo created; COMPETITIVE_ANALYSIS.md, ARCHITECTURE.md, PLAN.md landed |
| S2 — engine + rules | S2 | Parser + model + expressions + taint engine + all 18 rules in §2, each with tests; `scan_paths`/`scan_text` API working; JSON output correct |
| S3 — CLI + Action + packaging | S3 | `scan`/`check`/`rules`/`init`/`version` working; exit codes per ARCHITECTURE §5.2; terminal + JSON + SARIF reporters; `action.yml` + example workflow; `pyproject.toml` + console script; `pip install -e .` clean |
| Round 2 — tests + docs | Round 2 | Full test suite green (parser, taint, rules, CLI, SARIF schema); README + CONTRIBUTING + SECURITY.md; example workflows (vulnerable + clean); docs for every rule |
| Stage 9 — audit | Audit | Independent re-check: every rule's fixtures re-run; every reference link checked (HTTP 200); autofix safety re-tested; no fake findings on clean fixtures; no missed findings on vulnerable fixtures |
| Stage 10 — final verification | Final | Name/package checks re-run (PyPI, npm, GitHub); `pip install` from a clean checkout; dogfood scan of the repo itself; version tag; release notes drafted (not published without user go-ahead) |

## 1. S2 — Engine + rules

### 1.1 Order of work (do it in this order; each step is testable before the next)

1. **Skeleton + packaging stub.** `pyproject.toml` (setuptools, `src/` layout,
   console script `actionguardian = "actionguardian.cli:main"` — the CLI module
   may be a stub raising "not implemented" until S3), `src/actionguardian/__init__.py`
   with `__version__ = "0.1.0"`, `tests/` layout, `pytest` config. Verify
   `pip install -e .` + `python -c "import actionguardian"` works.
2. **Findings + fingerprints** (`findings.py`, `fingerprints.py`). Dataclasses per
   ARCHITECTURE.md §3. Unit tests: fingerprint stability (same input ⇒ same
   fingerprint; line move ⇒ same fingerprint; evidence change ⇒ new fingerprint);
   secret redaction in evidence text.
3. **Parser + model** (`parser.py`, `model.py`). Two-layer parse with
   `yaml.compose_all` + node→model conversion, `SourceRange` on every object,
   `Triggers`/`Permissions` normalization, duplicate-key detection, malformed-YAML
   diagnostics (rule id `AG000`, Informational). Tests: all three `on:` shapes;
   permissions string/mapping/absent; reusable-workflow jobs; anchors/aliases
   (parse, don't expand silently); duplicate keys; broken YAML; non-workflow YAML;
   1 MiB cap.
4. **Expressions** (`expressions.py`). `${{ }}` extraction with spans and
   line offsets; the expression sub-parser (dotted paths, index access, string
   literals, function calls); context classification (trusted/untrusted/unknown/
   secret). Tests: quoted strings inside expressions are not references; nested
   braces; `github.event['pull_request'].title` ≡ dot form; uncertain-expression
   handling.
5. **Taint engine** (`taint.py`). Source table, propagation (env, `GITHUB_ENV`/
   `GITHUB_OUTPUT` writes, step→job→downstream-job outputs, shell vars within a
   `run:` block), sinks + privilege annotation, sanitizers (§6.4 — including the
   env-indirection distinction: sanitizes the shell rule, not the data taint).
   Tests: one fixture per propagation path; a fixture where taint is laundered
   through env + output + downstream job and the chain is reported end-to-end;
   a fixture where an allowlist check sanitizes and no finding fires; a fixture
   where quoting does *not* sanitize.
6. **Rule framework** (`rules/base.py`, `rules/__init__.py` registry). `Rule`,
   `RuleMetadata`, `RuleContext`. Tests: registry lists all rules; a rule cannot
   run out of order-dependence (run rules in shuffled order in a test — output
   must be identical after sorting).
7. **Rules, in this order** (each: module + fixtures + tests before moving on):
   batch A (no taint needed): AG001, AG002, AG003, AG004, AG005, AG006, AG012,
   AG013, AG014, AG016, AG017, AG018;
   batch B (taint needed): AG007, AG008, AG009, AG010, AG011, AG015.
   Per-rule acceptance: vulnerable fixture fires with the catalog severity and an
   exact line; clean fixture (including the rule's own `secure_example`) does not
   fire; every `references` link returns HTTP 200 (checked once, recorded — the
   link check is a Round 2 gate, but S2 must not ship a dead link knowingly).
8. **Engine orchestration** (`engine.py`, `baseline.py`, `suppressions.py`,
   `config.py`). Discovery (sorted, globs, symlink guard), scan pipeline per
   ARCHITECTURE.md §5, baseline compare (new/unchanged/resolved/unverified),
   inline + config suppressions (reason required, expiry enforced, fingerprint
   binding). Tests: deterministic output (run twice ⇒ identical JSON bytes);
   suppression expiry; baseline unverified-vs-resolved distinction.
9. **JSON reporter** (`reporters/json_report.py`). Schema v1. This is the only
   reporter S2 owes; terminal/SARIF are S3. Tests: JSON validates against the
   documented shape; findings sorted; config echo present.

### 1.2 S2 definition of done

- `scan_paths(["examples/vulnerable.yml"])` returns all expected findings with
  correct severities, exact lines, and non-empty evidence chains on taint findings.
- `scan_paths(["examples/clean.yml"])` returns zero findings (excluding
  Informational diagnostics, if any).
- `pytest` green; no rule without a test; no test without a fixture file on disk
  (fixtures are the contract — a rule's behavior is defined by its fixtures).
- Offline test passes with networking disabled (e.g. `unshare -n` or env with no
  route — S2 picks the mechanism and records it).

## 2. Rule catalog (S2 must implement all 18)

Severity = default. "Detects" = the precise condition. Every rule's finding
carries explanation + why-it-matters + remediation + secure example + references
(ARCHITECTURE.md §3.1). Rules are grouped by family; numbering is stable —
never renumber a rule once it ships; deprecate instead.

### Family A — Dependency pinning (AG001–AG003)

| ID | Severity | Rule | Detects |
|---|---|---|---|
| AG001 | High | Unpinned action (mutable tag) | `uses:` with a tag ref (`@v4`, `@v4.2.2`) instead of a full 40-hex SHA. Includes reusable-workflow calls (`jobs.<id>.uses`). Fix: pin to SHA, keep version as `# vX.Y.Z` comment; point at pinact/Dependabot. |
| AG002 | Critical | Unpinned action (branch / no ref) | `uses:` with a branch ref (`@main`, `@master`) or no ref at all. A branch can move on every run; no ref defaults to the default branch. Fix: pin to SHA. |
| AG003 | High | Suspicious or tainted action reference | `uses:` whose owner/repo is not a known-first-party-or-well-known action and (a) the ref is a SHA that cannot be checked offline — no, that is unknowable offline; instead: (a) `uses:` with an expression in it (`${{ ... }}` in owner/repo/ref — attacker-influenced ref selection), (b) `docker://` action without a digest (`docker://image:tag` instead of `@sha256:…`), (c) local action path that escapes the repo (`../`). Fix: literal refs only; digest-pin Docker actions. |

Notes: AG001 vs AG002 differ by exploitability (tag move needs a release/tag
attack; branch move is trivially continuous) — that is why the severity differs.
A bare SHA without a version comment is a Low note under AG001's implementation
("unannotated SHA pin — add `# vX.Y.Z` so Dependabot can update it"), not a
separate rule. First-party actions (`actions/*`, `github/*`) are still flagged
by AG001/AG002 — pinning applies to them too — but the remediation says so
explicitly and the confidence stays High (the evidence is the ref itself).

### Family B — Permissions (AG004–AG006)

| ID | Severity | Rule | Detects |
|---|---|---|---|
| AG004 | High | Excessive token permissions (`write-all` / broad write) | Workflow- or job-level `permissions: write-all`, or a write scope the job's steps do not plausibly need — v1 scope: `write-all` and any `contents: write` / `packages: write` / `actions: write` / `id-token: write` at workflow level when no job narrows it. Fix: top-level `permissions: {}` (or `contents: read`) + per-job least privilege. |
| AG005 | Medium | Missing permissions block | No `permissions:` at workflow level and no job-level `permissions:` anywhere — the token inherits the repository default, which may be read-write. (A repo whose default is read-only is still flagged Medium, with the explanation saying to make it explicit.) Fix: add explicit top-level `permissions:`. |
| AG006 | Medium | Job/workflow permission inconsistency + `secrets: inherit` | (a) A job grants a write scope its workflow-level block denies or does not grant — i.e. the effective permission is unclear/over-broad; (b) `secrets: inherit` on a reusable-workflow call, which passes *all* secrets to the called workflow. Fix: declare the exact scopes per job; pass named secrets explicitly instead of `inherit`. |

Notes: AG004 must not flag `security-events: write` — that scope is required
for SARIF upload and is surfaced as Informational evidence, not a defect
(precedent: workflow-sentry). AG005/AG004 interaction: a workflow with
`permissions: write-all` fires AG004, not AG005.

### Family C — Secrets (AG010–AG011, numbered with the injection family for grouping; see table)

| ID | Severity | Rule | Detects |
|---|---|---|---|
| AG010 | High | Secret exposed in logs / output | `${{ secrets.* }}` (or an env var holding a secret) interpolated into a `run:` block, `echo`/`printf`, a step/job output value, or an artifact upload path — anywhere the value can land in logs or artifacts. Includes `run: echo $SECRET` where `$SECRET` was assigned from `secrets.*` in `env:`. Fix: never print secrets; pass them via `env:` to the command that needs them, mask with `::add-mask::` where unavoidable. |
| AG011 | High | Secret or tainted data exfiltrated to an external destination | A secret (or tainted value) used as an argument to an external call in `run:` — `curl`/`wget` URL or header, `gh api` call, `git push` to an unusual remote, or written into an uploaded artifact. Tainted-data exfiltration is Medium unless the job holds secrets (then High). Fix: don't send secrets/tainted data to third parties; pin the destination; review the artifact contents. |

### Family D — Script injection (AG007–AG009)

| ID | Severity | Rule | Detects |
|---|---|---|---|
| AG007 | Critical | Direct script injection (untrusted expression in `run:`) | An untrusted `${{ github.event... }}` / `${{ github.head_ref }}` / `${{ inputs... }}` expression interpolated directly into a `run:` block (or `actions/github-script` `script:` — see AG009) in a job whose trigger can be fork-controlled (`pull_request`, `pull_request_target`, `issue_comment`, `workflow_run`, …). Severity drops to High when the trigger cannot be fork-controlled (e.g. `push` to a protected branch) — the rule must state which trigger applied. Fix: move the value to `env:` and reference `$VAR` in the shell. |
| AG008 | Critical | Cross-step taint: untrusted data reaches a shell sink via env/outputs | The taint engine's headline rule: an untrusted source reaches a `run:` sink through one or more hops (env var, `GITHUB_ENV`/`GITHUB_OUTPUT`, step output, job output, `needs:`). The finding's evidence is the full chain (source → each hop with file:line → sink). Severity Critical when the sink job is privileged (write token / secrets / self-hosted runner), else High. Fix: validate/allowlist the value at the boundary, or keep it out of the shell entirely. |
| AG009 | High | Script injection via `github-script` / evaluated expression | Untrusted data inside `actions/github-script` `script:` input, or inside an expression that is evaluated as code (`fromJSON(...)` on untrusted input used in a control position, `contains()`-style gates bypassed by embedding). Fix: pass values via `env:`/`with:` inputs, never interpolate into `script:`; treat `github-script` inputs as code. |

Notes: AG007 is the per-expression rule (what workflow-sentry's WS009 does, in
our own design); AG008 is the cross-step rule (what no incumbent does). A
finding fires under AG007 *or* AG008, never both for the same sink — if a taint
chain exists, AG008 owns it; AG007 fires only for direct interpolation with no
intermediate hop. S2 must test the boundary: direct interpolation ⇒ AG007 only;
`env:` laundering ⇒ AG008 only; both patterns in different steps ⇒ one finding
each, at their own lines.

### Family E — Events & trust boundaries (AG012–AG015)

| ID | Severity | Rule | Detects |
|---|---|---|---|
| AG012 | Critical | `pull_request_target` (or `workflow_run`) checks out PR code | Workflow triggers on `pull_request_target` (or `workflow_run` on a PR) *and* a step checks out the PR head (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}` / `head.ref` / `github.head_ref`, or a manual `git fetch`/`checkout` of the PR ref). This is the pwn-request pattern. Fix: use `pull_request` for building untrusted code; keep `pull_request_target` for labeling/commenting without checkout. |
| AG013 | High | Risky event + permission + execution combination | A workflow that combines any two of: (a) a fork-controllable trigger (`pull_request_target`, `workflow_run`, `issue_comment`), (b) a write token or `secrets: inherit`, (c) execution of untrusted code (checkout of PR code, `run:` on PR content) — without meeting AG012's full pattern. This is the "two halves of an exploit" rule. Fix: break one leg of the triangle (narrow trigger, least-privilege token, no untrusted checkout). |
| AG014 | High | Untrusted checkout (attacker-controlled ref) | `actions/checkout` with a `ref:` (or `repository:`) taken from untrusted event data (`github.event.pull_request.head.sha` outside a safe context, `github.head_ref`, `inputs.*` ref) — including the `allow-unsafe-pr-checkout` opt-in on checkout v7-era semantics. Fix: check out the merge commit / base ref, or validate the ref against an allowlist. |
| AG015 | Medium | Workflow-run / artifact trust-boundary review | A `workflow_run`-triggered workflow that downloads artifacts (`actions/download-artifact`) or reuses outputs from the triggering workflow and then runs them / uses them with a privileged token — without validation. Artifacts from a less-trusted run are data, not code. Severity Medium because exploitation needs a poisoned artifact; the finding must say what validation would close it (checksum, schema check, allowlist). Fix: validate artifact contents as bounded data before use; don't execute artifact contents. |

Notes: AG012/AG013/AG014 overlap by design (they are three views of the same
attack surface at different precision). The engine must not de-duplicate them
away: a workflow matching AG012's full pattern fires AG012 (Critical) and does
*not* also fire AG013 for the same trigger+permission pair — S2 implements this
as "AG013 skips a workflow/job already flagged by AG012 on the same job". AG014
is independent (it fires on the checkout step even in a `pull_request` workflow
where AG012 cannot apply).

### Family F — Execution & supply chain (AG016–AG018)

| ID | Severity | Rule | Detects |
|---|---|---|---|
| AG016 | High | Remote script piped into an interpreter (`curl \| sh`) | `run:` containing `curl … \| bash|sh|python|pwsh` (or `wget … \| …`, `… \| sudo bash`). Includes the `curl <url> \| bash` shape and `bash <(curl …)` process substitution. Fix: download, verify (checksum/signature), then execute — or use a pinned action/package instead. |
| AG017 | Medium | Self-hosted runner on untrusted triggers + cache/artifact poisoning | (a) `runs-on: [self-hosted, …]` (explicit label, or a runner group/labels mapping naming self-hosted) on a workflow with a fork-controllable trigger — persistent runners keep state and secrets between runs; (b) cache use (`actions/cache`) with a key containing untrusted event data, or cache restore on a `pull_request_target` job (cache poisoning across trust boundaries). Fix: GitHub-hosted runners for PR-triggered jobs; scope cache keys to trusted values; treat caches as untrusted input. |
| AG018 | Low | Missing `timeout-minutes` / container not digest-pinned | (a) A job without `timeout-minutes` (a hung job burns runner time and can hold a token for hours); (b) a `container:` image without a digest (`image: node:20` instead of `node:20@sha256:…`). Both Low — hygiene, not exploitable as written. Fix: add `timeout-minutes: <N>`; pin container images by digest. |

### Catalog summary (18 rules)

| ID | Severity | Family |
|---|---|---|
| AG001 | High | Pinning — mutable tag |
| AG002 | Critical | Pinning — branch / no ref |
| AG003 | High | Pinning — suspicious/tainted ref, Docker digest, path escape |
| AG004 | High | Permissions — write-all / broad write |
| AG005 | Medium | Permissions — missing block |
| AG006 | Medium | Permissions — inconsistency / `secrets: inherit` |
| AG007 | Critical* | Injection — direct interpolation in `run:` (*High when trigger not fork-controllable) |
| AG008 | Critical* | Injection — cross-step taint to shell sink (*High when sink job unprivileged) |
| AG009 | High | Injection — `github-script` / evaluated expression |
| AG010 | High | Secrets — exposure in logs/outputs/artifacts |
| AG011 | High | Secrets/taint — exfiltration to external destination |
| AG012 | Critical | Events — `pull_request_target` + PR checkout (pwn request) |
| AG013 | High | Events — risky trigger+permission+execution combo |
| AG014 | High | Events — untrusted checkout ref |
| AG015 | Medium | Events — `workflow_run` artifact trust boundary |
| AG016 | High | Execution — remote script piped to interpreter |
| AG017 | Medium | Execution — self-hosted runner on untrusted trigger / cache poisoning |
| AG018 | Low | Execution — missing timeout / container not digest-pinned |

Count check: 18 rules (AG001–AG018, no gaps). Severity spread: Critical 4
(AG002, AG007, AG008, AG012 — two of them conditional), High 9, Medium 4, Low 1,
Informational 0 (AG000 is a reserved parse-diagnostic ID, not a rule). This is a
realistic v1: deep enough to be useful, small enough for one build to make every
rule accurate.

**Explicitly out of v1 scope (do not add during S2/S3 without a plan change):**
known-vulnerable-action advisories (needs network + vulnerability DB), impostor-
commit / typosquat detection (needs GitHub API), OIDC / `id-token` trust
configuration beyond AG004's write-scope note, reusable-workflow calls into
other repos (cross-repo taint), and any rule whose evidence requires executing
the workflow or fetching a URL.

## 3. S3 — CLI + Action + packaging

1. **CLI** (`cli.py`): `argparse` with subcommands `scan` (default), `check`,
   `rules`, `init`, `version` per ARCHITECTURE.md §8. Exit codes §5.2. `--help`
   on every command. No color when piped. `--config` discovery + strict validation
   errors. `python -m actionguardian` works.
2. **Reporters** (`reporters/terminal.py`, `reporters/sarif.py`): terminal grouped
   by file/severity with summary footer; SARIF 2.1.0 with `codeFlows` for taint
   findings, `partialFingerprints`, rule metadata from the registry. Validate SARIF
   structurally in tests (vendored schema or structural assertions — no network
   fetch at test time).
3. **Autofix** (`fix.py`): allowlist per ARCHITECTURE.md §9 — v1 ships (a)
   interpolation-to-env rewrite only, plus (b) SHA pinning only behind
   `--allow-network` (S3 may ship (b) as "not implemented yet" with a clear
   message pointing at pinact — that is acceptable; silently half-implementing it
   is not). Diff preview, `--dry-run` default, atomic writes, re-scan after fix,
   idempotency tests.
4. **Packaging** (`pyproject.toml`): setuptools, `src/` layout, console script,
   `requires-python = ">=3.12"`, `dependencies = ["PyYAML"]`, project metadata
   (name `actionguardian`, description "Security intelligence for GitHub Actions.",
   license — **[OPEN: MIT vs Apache-2.0 — S3 proposes, user decides before
   Stage 10]**), classifiers, README as long description. `pip install .` from a
   clean checkout must work; `pip install -e .` for development.
5. **GitHub Action** (`action.yml` + `.github/workflows/actionguardian.yml` example):
   composite action per ARCHITECTURE.md §10, `permissions: contents: read` only,
   SARIF upload as a separate step in the example. The repo dogfoods itself:
   the example workflow scans the repo on every PR.
6. **`init` command**: writes a commented starter `actionguardian.yml`; refuses to
   overwrite without `--force`.

### S3 definition of done
- `actionguardian scan examples/vulnerable.yml` exits 1 with a readable terminal
  report; `--format json` exits 1 with schema-v1 JSON; `--format sarif` exits 1
  with valid SARIF 2.1.0; `actionguardian scan examples/clean.yml` exits 0.
- `actionguardian rules` lists 18 rules; `actionguardian version` prints version.
- `pip install .` in a fresh venv + `actionguardian --help` works with no repo
  checkout on `sys.path`.

## 4. Round 2 — Tests + docs

1. **Test suite**: parser, expressions, taint (incl. the env-indirection and
   sanitizer fixtures), every rule (vulnerable + clean + secure-example-scans-clean
   property), engine determinism, baseline/suppression behavior, CLI exit codes,
   SARIF structure, autofix idempotency + re-scan. Target: every rule has ≥3
   fixtures (fires / doesn't fire / edge case). No network in tests.
2. **Docs**: README (install, quickstart, example output, config reference,
   comparison paragraph pointing at COMPETITIVE_ANALYSIS.md), CONTRIBUTING (how to
   add a rule: one module + one registry line + fixtures + tests), SECURITY.md
   (how to report a vulnerability in ActionGuardian itself; scope statement —
   static analysis cannot prove safety), per-rule docs (generated from the
   registry by `actionguardian rules --format json` + a small docs script, never
   hand-maintained twice).
3. **Examples**: `examples/vulnerable.yml` (fires ≥10 rules, each labeled with a
   comment naming the rule), `examples/clean.yml` (scans 0 findings — the secure
   counterpart), `examples/actionguardian.yml`.
4. **Reference-link audit**: every `references` URL in every rule returns HTTP 200
   (checked once, in this round, and recorded with the check date).

## 5. Stage 9 — Audit (independent re-check)

- Re-run every rule fixture; confirm no vulnerable fixture is missed and no clean
  fixture fires. Deliberately try to produce a false positive and a false negative
  for each rule and record the result.
- Re-read every finding's remediation + secure example: the example must be valid
  YAML, must scan clean under its own rule, and must be a fix a maintainer would
  actually accept.
- Autofix: re-test the allowlist boundaries (multi-expression line refused;
  colliding env name refused; `--fix` without `--yes` on non-TTY errors).
- Check the report never contains a secret value (run the scanner over a fixture
  containing a fake secret and grep the outputs).
- Verify determinism (same input, two runs, byte-identical JSON) and offline
  behavior (no network syscalls during a scan — strace-level check if available,
  else a disabled-network run).
- Audit findings are filed as issues in the repo (or in the audit report), not
  silently fixed — S2/S3 fixes them in a follow-up pass.

## 6. Stage 10 — Final verification

1. Re-run the name checks from S1 (PyPI `actionguardian` 404, npm 404, GitHub
   repo search — no same-niche tool) and record the date/results.
2. Clean-checkout install: `git clone` (local) → `pip install .` → `actionguardian
   scan` on the repo itself (dogfood) → confirm exit code and findings are the
   expected ones (the repo's own workflows must scan clean, or every finding is
   documented).
3. Version: bump to the release version, tag, draft release notes (do **not**
   publish to PyPI/GitHub without the user's explicit go-ahead).
4. Final report to the user: rule count, severities, test counts, dogfood result,
   known limitations (ARCHITECTURE.md §6.2 "not modeled in v1" list), and the
   competitive position in one paragraph.

## 7. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Taint engine over- or under-taints; false positives destroy trust | Precision-first design (§6.4); confidence downgrades with stated assumptions; fixtures for every propagation path; Stage 9 adversarial review |
| PyYAML line numbers are awkward (`compose` API is unfamiliar) | S2 spikes the parser first (step 3) before writing any rule; if `compose` proves unworkable, fall back to a line-index built from the raw text + `safe_load` — but that fallback must be decided in S2 week 1, not mid-build |
| SARIF subtly invalid (GitHub rejects the upload) | Structural tests + validate against a vendored 2.1.0 schema in Round 2; test the upload in the dogfood workflow |
| Scope creep (online checks, HTML reports, 100 rules) | This plan is the scope. Anything else needs a plan change approved by the user; the "explicitly out of v1" list (§2) is the guardrail |
| Autofix breaks a user's workflow | Allowlist (§9), diff-first, atomic writes, re-scan, idempotency tests; `--fix` is never the default |

## 8. Open items for S2/S3 (carried from ARCHITECTURE.md)

- Baseline = JSON report vs. dedicated snapshot command (S3 decides).
- `--show-taint` debug output: default no (S3 decides).
- Terminal verbosity split (S3 decides; default must fit a CI log).
- Composite vs. Docker action (default composite; revisit after v1).
- License: MIT vs Apache-2.0 (S3 proposes; user decides before Stage 10).
- `refs.py` vs. `ActionRef` inside `expressions.py` (S2 decides).
- One module per rule vs. per family (S2 decides).
