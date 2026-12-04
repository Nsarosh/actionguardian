<!--
Thank you for contributing to ActionGuardian. Please read CONTRIBUTING.md
before opening a PR — in particular: one rule or one feature per PR, tests
+ fixtures for new behavior, per-rule docs for a new rule, and a CHANGELOG.md
entry under Unreleased.
-->

## Summary

<!-- What does this PR change, and why? Link the issue it closes, if any:
Fixes #NNN. -->

## Change type

- [ ] New rule (one module + registry line + fixtures + tests + `docs/rules/` page)
- [ ] Rule fix (false positive / false negative)
- [ ] Engine / CLI / reporter change
- [ ] Docs only
- [ ] Tests / CI only

## Checklist

- [ ] Tests pass (`pytest`).
- [ ] Every new/changed rule has fixtures (`tests/fixtures/workflows/agNNN_{vuln,clean}.yml`) and tests.
- [ ] Every reference link added returns HTTP 200 (checked, not assumed).
- [ ] A new rule has a `docs/rules/AGNNN.md` page and a README rule-table row.
- [ ] `CHANGELOG.md` updated under Unreleased.
- [ ] Dogfood scan is clean (`actionguardian scan .github/workflows`), or every finding is documented in the PR.
- [ ] No scope change (online checks, HTML reports, new output formats) without a plan change — see `PLAN.md` §2.
- [ ] No real secrets, tokens, or private repository contents in the diff.

## Test report

<!-- Commands run and their results, e.g. `pytest` output and the dogfood scan result. -->
