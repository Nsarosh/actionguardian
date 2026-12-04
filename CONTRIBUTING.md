# Contributing to ActionGuardian

Thank you for contributing. ActionGuardian is a Python static analyzer for
GitHub Actions workflows; the contribution path is deliberately short — a
new rule is one module + one registry line + fixtures + tests, no new
language, no build step beyond `pip install -e .`.

Please read [`SECURITY.md`](SECURITY.md) before reporting a vulnerability
in ActionGuardian itself (use the process there, not a public issue), and
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) for expected behavior.

## Development setup

Requires Python 3.12+.

```bash
git clone <repository-url>   # the public repository does not exist yet; use your checkout
cd actionguardian
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
actionguardian version        # actionguardian 0.1.0 / Python 3.12.3 / Rules: 18
```

The only runtime dependency is PyYAML. The only dev dependency is pytest.
There is no linter, formatter, or type checker configured in this repo
yet — if you add one, update `pyproject.toml` and this file in the same
change; do not assume `ruff` or `mypy` exists.

## Running the tests

```bash
pytest            # full suite (127 tests, ~1 s)
pytest -q tests/test_rules.py
pytest -k ag008   # one rule's tests
```

Rules:

- Every rule has ≥3 fixtures: fires / doesn't fire / edge case. Fixtures
  live in `tests/fixtures/workflows/` as `agNNN_vuln.yml` /
  `agNNN_clean.yml` and are the contract — a rule's behavior is defined by
  its fixtures. No rule without a test; no test without a fixture file on
  disk.
- Tests must not use the network. The default scan is offline; keep it
  that way.
- A rule's `secure_example` must be valid YAML and must itself scan clean
  under the rule that produced the finding — this is tested.
- Run the full suite before opening a PR, and run the dogfood scan
  (`actionguardian scan .github/workflows`) — the repo's own workflows
  must scan clean, or every finding must be documented.

## How to add a rule

1. **Pick an ID.** Rule IDs are `AG###`, never another tool's IDs, and
   numbering is stable — never renumber a rule once it ships; deprecate
   instead. The next free ID is AG019.
2. **Write the module** in `src/actionguardian/rules/` (one module per rule
   family, e.g. `pinning.py`, or a new module for a new family). Subclass
   `Rule`, fill in `RuleMetadata` (`id`, `name`, `title`,
   `default_severity`, `description`, `references`, `categories`), and
   implement `check(ctx)` yielding `Finding`s via `ctx.make_finding(...)`.
   Set `needs_taint=True` in the metadata if the rule needs the taint
   graph — it is built once per workflow and shared.
3. **Every finding must carry** explanation, why-it-matters, remediation,
   a secure example, and authoritative references
   (`docs.github.com`, GitHub Security Lab, OpenSSF, a CVE, or the
   affected action's own docs). No blogspam, no dead links — verify every
   reference returns HTTP 200 before the rule ships.
4. **Register it** — one line in `src/actionguardian/rules/__init__.py`
   (`_ALL_RULES`). Explicit imports, no filesystem auto-discovery.
5. **Add fixtures** (`tests/fixtures/workflows/agNNN_vuln.yml`,
   `agNNN_clean.yml`, plus edge cases) and tests in `tests/test_rules.py`
   (or a new test module for a new family). The vulnerable fixture must
   fire with the catalog severity and an exact line; the clean fixture —
   including the rule's own `secure_example` — must not fire.
6. **Document it** — one page in `docs/rules/AGNNN.md` (see "Per-rule docs"
   below for the format) and a row in the rule table in `README.md`.
7. **Severity guidance** (see `ARCHITECTURE.md` §3.2): Critical = directly
   exploitable as written with preconditions present in the same file;
   High = serious misconfiguration needing one plausible extra step;
   Medium = real risk needing a specific additional factor; Low = hygiene.
   A rule's default severity is fixed in the catalog; users can override
   it in `actionguardian.yml`, but the default should not be inflated to
   make the tool look more alarming. Precision over recall.

### Rule code conventions

- Rules receive model objects that already know their locations — never
  re-parse YAML inside a rule. If a location the rule needs is missing
  from the model, that is a model gap to fix in `model.py`.
- Rules are independent: never call another rule, never share mutable
  state, never depend on execution order. The engine runs rules in
  registry order (sorted by ID).
- Findings never contain secret values. If a value looks like a secret
  (matches `secrets.*` or a high-entropy token pattern), it is redacted
  to `<redacted>` before it enters a finding or a report.
- A finding fires under one rule only for one sink. In particular, a
  finding fires under AG007 *or* AG008, never both for the same sink —
  if a taint chain exists, AG008 owns it.
- Unknown `github.event.*` data is treated as untrusted (fail closed),
  never silently trusted. A heuristic rule is Medium confidence at best
  and must say what would confirm or refute it.

## Per-rule docs

One page per rule in `docs/rules/AGNNN.md`:

```markdown
# AGNNN — <title>

- **Severity:** <default severity (+ conditional notes)>
- **Confidence:** <High/Medium>
- **Categories:** <categories>
- **Needs taint analysis:** <yes/no>

## What it detects
## Why it matters
## Example — vulnerable
## Remediation
## Example — secure
## References
## Notes / known limits
```

Rule content must match the engine's actual behavior — read the rule code
in `src/actionguardian/rules/`; do not describe behavior the engine does
not have. The vulnerable example should be a minimal workflow that
actually fires the rule (ideally the rule's own test fixture); the secure
example should be the rule's own `secure_example` where it fits.

## Code style

- Python 3.12, stdlib + PyYAML only in the runtime package. Do not add a
  runtime dependency without a design note and a plan change.
- Type annotations on public functions; dataclasses frozen where the
  architecture says so.
- Keep modules focused: the parser, model, expressions, taint engine,
  findings, and rules must not import `cli.py` or `reporters/*`. Only
  `cli.py` reads `sys.argv` / writes stdout.
- Deterministic output is a product promise: sorted discovery, sorted
  findings, no timestamps in findings, relative paths only. If your change
  can affect output ordering, add a determinism test (run twice ⇒
  identical JSON bytes).
- Scanned code is untrusted input: parse it, never execute it; no `eval`,
  no shelling out to workflow contents, no following URLs in workflow
  files.

## PR process

1. Open an issue first for anything larger than a typo or a single-rule
   fix, so the design can be agreed before code is written.
2. Keep the change focused; one rule or one feature per PR.
3. Include: tests + fixtures for new behavior, per-rule docs for a new
   rule, and a `CHANGELOG.md` entry under `Unreleased`.
4. All tests must pass; the dogfood scan of the repo's own workflows must
   be clean (or every finding documented).
5. Do not submit a reworked entry, a renamed rule, or a scope change
   (online checks, HTML reports, new output formats) without a plan
   change — see `PLAN.md` §2, "Explicitly out of v1 scope".
6. By contributing, you agree your contributions are licensed under the
   project's license (MIT — see `LICENSE`; note the license choice is
   awaiting maintainer confirmation, see `CHANGELOG.md`).

## Release process (maintainers)

Releases are not automated yet. Do not publish to PyPI or tag a release
without the maintainer's explicit go-ahead. The release checklist lives
in `PLAN.md` §6 (Stage 10).
