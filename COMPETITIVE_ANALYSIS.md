# ActionGuardian — Competitive Analysis

> **Status:** S1 research deliverable, 2026-12-04. All claims below are sourced from the
> public documentation linked per tool. Where a claim is carried over from the prior
> Stage-1 pass and was not re-verified in this pass, it is marked **[carried]**.
> Nothing here was copied from any tool's source code; no repository was cloned.
> Versions are stated only where a source observed in this pass supports them.

## 1. zizmor (Rust, Trail of Bits / zizmorcore)

- **What it is:** A static analyzer for GitHub Actions workflows and `action.yml` files,
  written in Rust. Its audits cover template injection, unpinned `uses:`, dangerous
  triggers (`pull_request_target`, `workflow_run`), excessive permissions, `artipacked`
  (credentials left behind by `actions/checkout`), cache poisoning, `secrets: inherit`,
  self-hosted runners, and more. Third-party summaries describe "100+ audits";
  the project's own docs list audits by name with severity and confidence.
- **Sources:** https://github.com/zizmorcore/zizmor (repo moved from `woodruffw/zizmor`),
  https://docs.zizmor.sh; corroborated by https://ghtier.com/tooling/zizmor
  (latest release v1.31.1, 15 Oct 2026, per that page) and the ASH plugin docs.
- **Strengths**
  - Deepest rule depth in the space; audits understand Actions semantics (which
    triggers run with secrets, which expression contexts an outsider controls,
    what a `uses:` reference resolves to).
  - Offline mode (`--offline` / `--no-online-audits`): pure local analysis, no token.
    Online audits (impostor-commit, ref-confusion, known-vulnerable-actions) call
    the GitHub API with a token.
  - Findings carry severity **and** confidence; personas (`regular`, `pedantic`,
    `auditor`) control noise; `zizmor.yml` config and inline
    `# zizmor: ignore[audit]` suppressions.
  - Output: plain text, JSON, SARIF, GitHub annotations. Auto-fix exists
    (`--fix`) for selected audits.
- **Weaknesses / gaps**
  - Severity stops at High (no Critical tier) **[carried]** — a pwn-request chain
    and a missing `permissions:` block cannot be ranked apart at the top end.
  - Online audits need a GitHub token and network; offline audits cannot verify
    that a pinned SHA belongs to the action's own repository.
  - Rust implementation raises the contribution bar for a Python-first community.
  - No baseline / new-only diffing documented **[carried]** — CI gating is
    threshold-based, not "only fail on findings introduced by this change".
  - Per-finding remediation is terse: it names the problem and the audit, but does
    not ship a per-finding secure example with authoritative links as a first-class
    output field.
- **What ActionGuardian must do differently:** match zizmor's offline-first posture
  and SARIF output, but add a Critical severity, baseline/new-only gating, full
  per-finding remediation (explanation + why-it-matters + fix + secure example +
  links), cross-step taint tracking (see §8), and a Python codebase a Python
  contributor can extend in an afternoon.

## 2. actionlint (Go, rhysd/actionlint)

- **What it is:** A linter for GitHub Actions workflow files: workflow syntax and
  type checking, expression validation, and `shellcheck` / `pyflakes` on `run:` blocks.
- **Sources:** https://github.com/rhysd/actionlint. Version v1.7.12 **[carried]**.
- **Strengths**
  - Excellent at what it does: catches malformed workflows, bad expressions, and
    shell errors before CI runs them. Fast, single static binary, widely adopted.
  - Understands the expression grammar, so its template-injection-adjacent checks
    are precise where they exist.
- **Weaknesses / gaps**
  - A **linter, not a security analyzer**: no least-privilege analysis, no pinning
    policy, no secret-exposure rules, no SARIF output **[carried]**.
  - No notion of trust boundaries: it does not model which event data is
    attacker-controlled, which jobs hold secrets, or how data flows between steps.
  - No remediation guidance beyond the lint message; no baseline, no config-driven
    severity policy.
- **What ActionGuardian must do differently:** ActionGuardian is not a syntax linter
  and must not duplicate actionlint's job. Where the two overlap (e.g. an
  unparseable workflow), ActionGuardian reports a single parse diagnostic and
  continues with the files it can read; it does not re-implement shellcheck.
  The two tools are complementary — a repo can run both.

## 3. OpenSSF Scorecard (Go, OpenSSF)

- **What it is:** An automated tool that scores a repository against 19 supply-chain
  security checks, each 0–10, aggregated into a 0–10 score weighted by risk
  (Critical ×10, High ×7.5, Medium ×5, Low ×2.5).
- **Sources:** https://github.com/ossf/scorecard; version v5.5.0 (2026-04-23) is the
  latest release per https://www.hivebook.wiki/wiki/openssf-scorecard-v5-5-supply-chain-risk-scoring-for-oss
  (verified 2026-08-17 on that page). Check/risk table corroborated by
  https://nhimg.org/openssf-scorecard-guide.
- **Relevant checks:** Dangerous-Workflow (Critical — untrusted code checkout in
  privileged triggers, script injection from untrusted context), Token-Permissions
  (High — least privilege), Pinned-Dependencies (Medium — actions/Docker/`curl|sh`
  pinned to hashes), plus repo-level checks (Branch-Protection, Code-Review,
  Signed-Releases, Vulnerabilities, …).
- **Strengths**
  - Whole-repo supply-chain posture in one number; the score is a useful
    executive summary and a dependency-risk signal.
  - SARIF output; GitHub Action (`ossf/scorecard-action`); pre-computed scores
    served from `api.scorecard.dev`.
- **Weaknesses / gaps**
  - Coarse workflow findings: a check scores 0–10 for the whole repo with a reason
    string — no per-line location, no per-finding remediation, no secure example.
  - Scores practices, not code: it cannot tell you *which* `run:` line is injectable
    or *which* `uses:` line is unpinned with what fix.
  - Needs a GitHub token (CLI and Action authenticate to GitHub) and network access.
  - A single number invites gaming and misreading; a repo can score well while one
    workflow still contains a Critical injection.
- **What ActionGuardian must do differently:** per-file, per-line, per-rule findings
  with exact locations and fixes — the layer *under* Scorecard's number. A repo
  should be able to run Scorecard for posture and ActionGuardian for the actual
  defects. ActionGuardian must never emit a single aggregate "security score" that
  could be mistaken for a safety verdict.

## 4. pinact (Go, suzuki-shunsuke/pinact)

- **What it is:** A CLI that **edits** workflow and composite-action files to pin
  Actions and Reusable Workflows to full commit SHAs (keeping the version as a
  trailing comment), and can update pins and verify version comments.
- **Sources:** https://github.com/suzuki-shunsuke/pinact (README read 2026-12-04;
  1,269 stars, MIT, created 2023-04-13, Go). Feature list per README: pin, `--check`
  without editing, offline check (`--no-api`), update with minimum release age
  (cooldown), verify version comments, require a version comment on SHA-pinned
  actions, pin branches (opt-in), include/exclude actions, SARIF output
  (`--format sarif`, for reviewdog), GitHub token via keyring/ghtkn, pin only
  changed lines (`--diff-file`), GitHub Enterprise Server support, workflow
  lockfile (`.github/workflows/actions.lock`) interop, GitHub Action
  (`suzuki-shunsuke/pinact-action`). Exit codes 0/1/2/3 documented.
- **Strengths**
  - Does one thing completely: SHA pinning, including the hard parts — version
    comments, cooldowns, lockfiles, GHES, `--check` CI gating, SARIF for reviewdog.
  - The version-comment convention (`uses: …@<sha> # vX.Y.Z`) is the ecosystem
    standard that Dependabot/Renovate understand; pinact helped establish it.
  - Offline `--check` exists, so pinning can be gated without a token.
- **Weaknesses / gaps**
  - **A fixer, not a detector:** it pins what you tell it to pin. It does not
    assess whether a pin is *safe* (SHA belonging to a fork, typosquatted owner,
    known-vulnerable version), and it says nothing about permissions, secrets,
    triggers, injection, or runners.
  - Pinning requires resolving tags to SHAs via the GitHub API — the core operation
    is online and token-assisted (rate-limited without a token).
  - It *rewrites files by default* (`pinact run` edits in place). That is correct
    for its purpose, but it is the opposite of ActionGuardian's read-only default.
  - Go implementation; no Python API.
- **What ActionGuardian must do differently:** ActionGuardian **detects** unpinned /
  mutable / suspicious refs (AG001–AG003) and reports them with the fix; it must
  NOT try to out-pin pinact. Its autofix for pinning (if shipped at all) must be
  opt-in, network-gated, and diff-previewed — and the docs must point users at
  pinact (and Dependabot/Renovate) as the dedicated pinning tools. ActionGuardian
  should accept pinact-style version comments (`# vX.Y.Z`) when judging whether a
  SHA pin is annotated, and should treat a bare SHA without a version comment as
  a (low-severity) maintainability note, not a security finding — pinact's own
  "require a version comment" rule is the precedent.

## 5. Gato-X (Python, AdnaneKhan/gato-x — "Github Attack TOolkit, Extreme Edition")

- **What it is:** An **offensive** scanning and attack tool for GitHub Actions
  pipelines. It identifies Pwn Requests, Actions Injection, TOCTOU vulnerabilities,
  and self-hosted runner takeover at scale using a single API token; it also
  analyzes cross-repository workflows and reusable actions.
- **Sources:** https://github.com/AdnaneKhan/Gato-X (README read 2026-12-04;
  600 stars, Apache-2.0, Python ≥ 3.10, PyPI `gato-x`) and
  https://pypi.org/project/gato-x/0.5.5/. Accompanies the Black Hat USA 2024 talk
  *Self-Hosted GitHub CI/CD Runners: Continuous Integration, Continuous
  Destruction* and the DEF CON 32 talk *Grand Theft Actions*.
- **Strengths**
  - The only tool in this set that does **reachability analysis, cross-repository
    transitive workflow analysis, `if`-statement simulation, gate-check detection,
    and lightweight source–sink analysis for variables** — i.e. it asks "is this
    injection actually reachable and exploitable?", not just "does the pattern exist".
  - Fast at scale by its own account: 35–40k repositories in 1–2 hours with a
    single PAT (search + enumerate modes).
  - Honest about its tuning: operator-focused, tuned to avoid false negatives,
    with a higher false-positive rate than SAST tools; high-priority Pwn Request /
    Injection reports are stated to have a 70–80% true-positive rate (PyPI page).
    It gives the operator context to judge true positives quickly.
  - Python — the only other Python tool in this set besides workflow-sentry.
  - Its own README states its biggest weakness: identifying injection points that
    are outputs of steps that run arbitrary code.
- **Weaknesses / gaps**
  - **Offensive tool, not a developer tool.** Attack features (runner-on-runner
    takeover, secret dumping) require authorization and are for red teams / bug
    bounty hunters / security engineers — not for a maintainer scanning their own
    repo in CI. It needs a PAT with `repo` (and for attacks, `workflow`, `gist`)
    scopes; it is not offline and not token-free.
  - Tuned for recall over precision: a CI gate built on it would drown a team in
    false positives. No SARIF-first developer remediation story; JSON output is
    "intended for further machine analysis".
  - No autofix, no baseline/new-only gating, no per-finding secure examples, no
    least-privilege or pinning policy engine — exploitation analysis is the product,
    not remediation.
- **What ActionGuardian must do differently:** take Gato-X's *best idea* —
  reachability + source–sink analysis, cross-repository awareness, gate-check
  detection — and rebuild it as a **defensive, offline, precision-tuned** analyzer:
  ActionGuardian must be tuned to avoid false positives (never generate fake
  vulnerabilities to inflate counts), must need no token and no network for its
  core scan, must never include attack/exploitation features, and must turn every
  finding into remediation. Where Gato-X says "here is everything that *might* be
  exploitable, you judge", ActionGuardian must say "here is what is wrong, why it
  matters, and exactly how to fix it — and here is the evidence chain".
  Gato-X's stated weakness (injection via outputs of steps running arbitrary code)
  is a known hard case ActionGuardian must handle explicitly: any value produced by
  a step that executes untrusted input is tainted, and the taint analysis must say
  so rather than silently dropping the flow (see ARCHITECTURE.md §6).

## 6. step-security / Harden-Runner (TypeScript action + hosted SaaS)

- **What it is:** **Runtime** security, not static analysis. Harden-Runner is a
  CI/CD security agent ("like an EDR for GitHub Actions runners") added as the
  first step of a job: it monitors network, file, and process activity, enforces
  egress filtering (audit or block), detects tampering, determines minimum
  `GITHUB_TOKEN` permissions from observed API calls, and integrates with the
  StepSecurity Secure Registry (hosted SaaS) to apply a two-day cooldown to newly
  published package versions and block known compromised packages.
- **Sources:** https://github.com/step-security/harden-runner (README read 2026-12-04;
  1,314 stars, Apache-2.0, v2.24.0 in the README example, 78 releases). Claims in
  the README: "secures over 25 million CI/CD workflow runs every week"; detected
  the tj-actions/changed-files compromise (CVE-2025-30066), the Trivy v0.69.4
  compromise, the axios npm compromise, and others. Community tier free for public
  repos on GitHub-hosted runners; private repos and self-hosted runners (incl. ARC)
  require the Enterprise tier — and on self-hosted runners without a subscription
  the action is a **no-op** (step succeeds, nothing monitored).
- **Strengths**
  - Catches what static analysis cannot: a compromised action behaving badly *at
    runtime* (exfiltration, unexpected egress, tampering). This is genuine
    defense-in-depth and the tj-actions/changed-files detection is a real,
    documented catch.
  - Egress allowlisting + observed-permissions recommendation close two gaps static
    tools can only guess at.
  - Secure Registry's cooldown is a pragmatic answer to "newly published package
    version might be malicious".
- **Weaknesses / gaps**
  - **Runtime only:** it does nothing until the workflow runs, and it cannot tell
    you before merge that a workflow contains a pwn request, an injection, or a
    `write-all` token. It is a control, not a review.
  - Requires adding a third-party action (itself a supply-chain dependency) to
    every job, plus a hosted Insights/SaaS component. The free tier does not cover
    private repos or self-hosted runners — the highest-risk setups pay or get
    nothing (silently, as a no-op).
  - No static findings, no SARIF of workflow defects, no remediation text for
    workflow code, no offline mode.
- **What ActionGuardian must do differently:** ActionGuardian is the **static,
  pre-merge, offline** complement. It must never require a runtime agent, a SaaS
  account, or a per-job step. Where the two meet, ActionGuardian should *recommend*
  runtime controls as remediation where appropriate (e.g. "consider egress
  filtering / Harden-Runner for jobs that run untrusted tooling" as a
  defense-in-depth note on the relevant finding, with a link) — but it must not
  depend on them, bundle them, or present them as a substitute for fixing the
  workflow.

## 7. workflow-sentry (Python, loganpendragonmultiverse/workflow-sentry) — the closest incumbent

- **What it is:** A Python CLI + package + GitHub Action that checks local workflow
  files for risky settings and keeps a record of findings reviewed. MIT, Python
  3.10+, v1.4.1 released 2026-10-19. CLI `workflow-sentry`, rules WS001–WS014.
- **Sources:** https://github.com/loganpendragonmultiverse/workflow-sentry (README
  read 2026-12-04; 0 stars, 16 commits, 8 releases, created 2026-08-10) and
  https://www.loganpendragonforge.com/open-source/workflow-sentry/ (project page,
  "Gold Star Project — I consider this project complete").
- **Rule set (per README):** permissions, triggers, runners, actions, credentials,
  secrets, script injection; v1.2.0 added five rules (WS010–WS014) for privileged
  checkout/event/artifact chains, attacker-controlled checkout refs, unpinned
  container-action digests, remote scripts piped into interpreters, and
  workflow-run artifact review. WS009 is the untrusted event-text interpolation
  rule (deliberately narrow: only inside `${{ }}` delimiters; quoted strings inside
  expressions do not trigger it; dynamically computed index keys require manual
  review). WS011/WS014 flag trust-boundary reviews and "do not prove exploitation".
- **Outputs / workflow:** terminal, JSON, Markdown, standalone HTML (with review
  state + remediation), SARIF 2.1.0 (with source annotations, stable fingerprints,
  one-based YAML node line/column regions, `regionExact=false` for missing
  properties). `--list-rules`, `--root`, repeatable `--exclude`, `--baseline` +
  `--new-only` failure control, dated review exceptions bound to a
  `configuration_sha256` (a config change invalidates the exception; legacy
  unbound exceptions do not suppress), `--fail-on` (default `critical`).
  Explicitly: no network request, no GitHub token, no repo mutation, no telemetry,
  no workflow execution. Development: `ruff`, `mypy`, `pytest`.
- **Strengths**
  - The only other Python-native, offline-first analyzer in this set — and the
    closest to ActionGuardian's shape. Its baseline/exception model is thoughtful:
    baselines distinguish resolved from *unverified* findings (a file not scanned
    is not "fixed"), and exceptions are bound to the reviewed configuration so a
    changed workflow re-opens the finding.
  - Honest scope statement: "Static analysis cannot prove a workflow safe or
    determine whether referenced third-party code is trustworthy."
  - Fingerprints stable when unrelated lines move; SARIF regions use real YAML
    node positions.
- **Weaknesses / gaps**
  - **No cross-step taint analysis.** Its injection rule (WS009) is deliberately
    narrow and *per-expression*: it checks whether an untrusted reference appears
    directly inside a `run:` block. It does not track untrusted data that flows
    `event payload → env var → run block`, or `step output → job output →
    downstream job`, or through `GITHUB_ENV` / `GITHUB_OUTPUT` files. A workflow
    that launders attacker input through an intermediate variable is invisible to it.
  - 14 rules, and several are explicitly "trust-boundary review" flags rather than
    detections — the catalog is thin on secrets handling, cache/artifact risks,
    container digests beyond one rule, and dangerous shell patterns.
  - Remediation exists in HTML reports but the finding model is not documented as
    carrying a structured secure example + authoritative links per finding.
  - Small, single-author project marked "complete" by its author; 0 stars, 16
    commits — no community momentum to build on, and no reason to expect it to
    grow a taint engine.
- **What ActionGuardian must do differently — this is the decisive section:**
  - **Cross-step taint analysis is the headline differentiator.** ActionGuardian
    tracks untrusted event data across steps, jobs, `env:`, step/job outputs,
    `GITHUB_ENV`/`GITHUB_OUTPUT`, and `needs:` — and reports the full evidence
    chain (source → hops → sink) in the finding. workflow-sentry cannot do this.
  - **Rule IDs are `AG###`, never `WS###`.** No rule text, code, or test fixture is
    copied from workflow-sentry; ActionGuardian's rules are designed independently
    (see PLAN.md) and several cover ground WS001–WS014 do not (secrets in logs,
    cache poisoning, artifact trust boundaries, dangerous shell patterns,
    `secrets: inherit`, container image pinning beyond digests).
  - **Richer finding model:** every finding carries explanation, why-it-matters,
    remediation, a secure example, and authoritative links as structured fields —
    not only as HTML report prose.
  - **Keep what workflow-sentry got right:** offline-first, read-only, no token, no
    telemetry, deterministic output, stable fingerprints, baseline/new-only gating,
    config-bound suppressions (exceptions that expire and re-open on change).
    ActionGuardian adopts these as requirements, designed independently.
  - **Do not compete on breadth of output formats.** workflow-sentry already ships
    terminal/JSON/Markdown/SARIF/HTML. ActionGuardian ships terminal/JSON/SARIF in
    v1 (HTML is a later, optional addition) and wins on *detection depth*, not on
    having one more report format.

## 8. Synthesis — where ActionGuardian wins, and where it must not duplicate

| Capability | zizmor | actionlint | Scorecard | pinact | Gato-X | Harden-Runner | workflow-sentry | **ActionGuardian v1** |
|---|---|---|---|---|---|---|---|---|
| Offline, token-free core scan | ✓ | ✓ | ✗ | partial | ✗ | ✗ | ✓ | **✓ (requirement)** |
| Python, low contribution bar | ✗ (Rust) | ✗ (Go) | ✗ (Go) | ✗ (Go) | ✓ | ✗ (TS) | ✓ | **✓** |
| Critical severity tier | ✗ | — | ✓ (check-level) | — | — | — | ✓ | **✓** |
| Per-line findings + fix + secure example + links | partial | ✗ | ✗ | — | ✗ | — | partial | **✓ (requirement)** |
| Cross-step taint (env/outputs/run) | ✗ | ✗ | ✗ | — | lightweight* | — | ✗ | **✓ (headline)** |
| Reachability / gate-check awareness | partial | ✗ | ✗ | — | ✓ | — | ✗ | **✓ (taint-aware, precision-tuned)** |
| Baseline / new-only CI gating | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | **✓** |
| SARIF 2.1.0 | ✓ | ✗ | ✓ | ✓ | ✗ | ✗ | ✓ | **✓** |
| SHA pinning fix | ✗ | ✗ | ✗ | ✓ (the tool) | ✗ | ✗ | ✗ | detect only; defer fix to pinact |
| Runtime / egress protection | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | **✗ (out of scope; recommend only)** |
| Exploitation / attack features | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | ✗ | **✗ (never)** |
| Repo-wide posture score | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ | ✗ | **✗ (never a single score)** |

\* Gato-X has lightweight source–sink analysis for variables, tuned for operator
recall; ActionGuardian's taint engine is defensive and precision-tuned, and is a
different design (see ARCHITECTURE.md §6).

### Where ActionGuardian wins
1. **Cross-step taint analysis, offline, in Python** — no tool in this set combines
   all three. zizmor has the depth but not the taint engine or the Python path;
   Gato-X has the source–sink idea but as an offensive, token-gated, recall-tuned
   tool; workflow-sentry is Python and offline but per-expression only.
2. **Accuracy as a feature, not a slogan.** Precision-tuned rules, confidence on
   every finding, evidence chains on taint findings, and an explicit rule that the
   tool never invents vulnerabilities. A CI gate people trust is worth more than a
   long finding list people ignore.
3. **Developer-friendly remediation as structured data.** Explanation, why-it-matters,
   concrete fix, secure example, authoritative links — in the finding model, so
   every output format (terminal, JSON, SARIF) carries them, not just an HTML page.
4. **Baseline/new-only gating + config-bound suppressions**, learned from
   workflow-sentry's design, so ActionGuardian can gate PRs on *new* findings
   without punishing repos for pre-existing debt.

### Where ActionGuardian must not duplicate
- **Do not re-implement actionlint** (syntax/expression linting, shellcheck).
- **Do not re-implement pinact** (SHA resolution and file rewriting). Detect;
  point at pinact/Dependabot/Renovate for the fix.
- **Do not re-implement Scorecard** (repo posture scoring) or emit an aggregate score.
- **Do not re-implement Harden-Runner** (runtime EDR/egress) or Gato-X's attack
  features. Recommend runtime controls in remediation text where relevant; never
  ship exploitation code.
- **Do not clone zizmor's rule set.** Learn from its audit *categories*; write
  independent rules with independent IDs, thresholds, and tests.
- **Do not copy workflow-sentry's code, rule text, or fixtures.** Its *design
  lessons* (offline-first, fingerprints, baselines, bound exceptions) are adopted
  as requirements; its implementation is not a source.

### Open questions for S2/S3 (not decided here)
- Whether to ship a `--no-online-audits`-style split at all in v1: the core is
  offline-only, so there is no online tier to disable. Any future online check
  (e.g. verifying a SHA belongs to its repo) must be a separate, explicit,
  opt-in command, never part of the default scan.
- Whether Gato-X-style cross-repository analysis (following a reusable-workflow
  call into another repo) belongs in v1: **no** — it needs network + token.
  The taint engine must be designed so cross-repo edges can be added later
  without redesigning the graph (see ARCHITECTURE.md §6.5).
