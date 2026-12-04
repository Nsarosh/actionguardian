# ActionGuardian

> **Security intelligence for GitHub Actions.**

A production-grade, open-source GitHub Actions security analyzer — Python,
offline-first, read-only by default. Its headline feature is **cross-step taint
analysis**: tracking untrusted event data as it flows across steps, `env:`,
step/job outputs, and downstream jobs, and reporting the full evidence chain
when it reaches a dangerous sink.

**Status:** S1 (research + architecture) complete. The engine (S2) and CLI (S3)
build against the design in this repo.

## Docs

- [`COMPETITIVE_ANALYSIS.md`](COMPETITIVE_ANALYSIS.md) — how ActionGuardian
  differs from zizmor, actionlint, OpenSSF Scorecard, pinact, Gato-X,
  step-security/Harden-Runner, and workflow-sentry.
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — module layout, public API, finding
  model, rule engine interface, taint design, outputs, CLI surface, autofix rules.
- [`PLAN.md`](PLAN.md) — implementation plan and the 18-rule catalog (`AG001`–`AG018`).

## Principles

- Offline core: no network, no token, no secrets needed to scan.
- Read-only by default; fixes only under explicit `--fix`, from a narrow allowlist.
- Never invent a vulnerability: every finding cites its exact evidence.
- Deterministic output; scanned workflow files are untrusted input and are never executed.
- Python 3.12, stdlib + PyYAML only.

## Name

`ActionGuardian` — verified free 2026-12-04 (PyPI 404, npm 404, GitHub repo
search finds only unrelated repos). Never `WorkflowSentry`, `ActionShield`, or
`WorkflowGuard` — all taken in this niche.
