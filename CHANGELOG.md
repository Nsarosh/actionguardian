# Changelog

All notable changes to ActionGuardian are documented here. The format is
based on Keep a Changelog, and the project adheres to Semantic Versioning
once 1.0.0 ships. Until then, `0.x` versions may change the finding model
and rule behavior without a major-version bump.

## Unreleased — 0.1.0

First public version. Unreleased: the package has not been published to
PyPI and the public repository does not exist yet.

> **⚠️ License decision pending maintainer confirmation.** `pyproject.toml`
> already declares `license = { text = "MIT" }`, and `LICENSE` in this repo
> is written as MIT to match it — but the plan (`PLAN.md` §3) left the
> license open as **MIT vs Apache-2.0**, with the user to decide before
> Stage 10. MIT is used here as the working default only. **Do not publish
> or tag a release until the maintainer confirms the license choice.**

### Added

- Engine: two-layer YAML parser (`yaml.compose_all` + typed model) with
  exact line/column locations, duplicate-key detection, malformed-YAML
  diagnostics (`AG000`, Informational), and a 1 MiB per-file cap.
- Cross-step taint analysis (`taint.py`): untrusted-event sources,
  propagation through `env:`, `GITHUB_ENV`/`GITHUB_OUTPUT`, step/job
  outputs, and `needs:` across jobs, with privilege annotation on sinks
  and allowlist sanitizers. Env indirection sanitizes the shell rule
  (AG007) but not the data taint.
- 18 rules, AG001–AG018: pinning (AG001–AG003), permissions
  (AG004–AG006), script injection (AG007–AG009), secrets (AG010–AG011),
  events & trust boundaries (AG012–AG015), execution & supply chain
  (AG016–AG018). Every finding carries explanation, why-it-matters,
  remediation, a secure example, authoritative references, confidence,
  and a stable fingerprint.
- CLI (`actionguardian`): `scan` (default), `check`, `rules`, `init`,
  `version`; exit codes 0/1/2/3 per `ARCHITECTURE.md` §5.2; `--fail-on`,
  `--format terminal|json|sarif`, `--output`, `--config`, `--new-only`
  with `--baseline`, `--verbose`/`--quiet`/`--no-color`.
- Reporters: terminal (grouped by file, severity first), JSON schema v1
  (also the baseline format), SARIF 2.1.0 with `codeFlows` for taint
  findings and `partialFingerprints`.
- Baselines: JSON report from a previous scan; comparison by fingerprint
  (`new` / `unchanged` / `resolved` / `unverified`); `--new-only` gates
  on new findings only.
- Suppressions: inline `# actionguardian: ignore AG### -- <reason>`
  (reason required) and config-file suppressions bound to finding
  fingerprints, with expiry enforced.
- Configuration: `actionguardian.yml` (`version: 1`, `fail_on`, per-rule
  `severity` overrides, `disable`/`enable`, `paths` include/exclude,
  `suppressions`, `baseline`); strict validation, unknown fields are an
  error; `actionguardian init` writes a commented starter file.
- Autofix (opt-in, narrow allowlist): interpolation-to-env rewrite for
  AG007/AG008 single-expression lines only, with diff preview
  (`--dry-run`), atomic writes, and a re-scan after fixing. SHA-pinning
  autofix (AG001/AG002) is **not implemented** in v1; the tool points at
  pinact instead.
- GitHub Action (`action.yml`, composite): `contents: read` only, no
  token, no network in the default scan; SARIF upload is a separate step
  in the calling workflow. Dogfood workflow
  (`.github/workflows/actionguardian.yml`) scans the repo's own workflows
  on every PR and push to `main`.
- Examples: `examples/vulnerable.yml` (11 findings: 3 critical, 6 high,
  1 medium, 1 low), `examples/clean.yml` (0 findings),
  `examples/actionguardian.yml`, `examples/github-action-sarif.yml`.
- Tests: 127 tests passing (parser, expressions, taint, rules, engine,
  CLI, reporters, autofix), fixtures for every rule
  (`tests/fixtures/workflows/agNNN_{vuln,clean}.yml`).
- Docs: README, CONTRIBUTING, SECURITY, Code of Conduct, per-rule docs
  (`docs/rules/AG001.md`–`AG018.md`), issue/PR templates, CI workflow.

### Known limitations (0.1.0)

- Cross-repository reusable workflows are not followed (unresolved edge).
- Action internals are opaque; tainted action inputs are marked
  `into-action (opaque)` at Medium confidence.
- Artifacts are treated as carriers, not flows (Medium findings, never
  Critical on file-content speculation).
- No online checks (impostor-commit, known-vulnerable-action advisories).
- No Markdown/HTML reports.
- AG013 and AG006 disagree on one shape: a workflow granting
  `security-events: write` per-job (for SARIF upload) while the
  workflow-level block does not list it trips AG006 Medium; listing the
  scope at workflow level instead trips AG013 High on jobs that narrow to
  read-only. See `examples/github-action-sarif.yml`.
- The SARIF report's `informationUri` points at the project's public
  repository URL, which does not exist yet (the public repository has not
  been created); it will resolve once the repository is public.
