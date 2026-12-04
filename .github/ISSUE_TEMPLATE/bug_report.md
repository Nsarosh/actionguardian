---
name: Bug report
about: Report a wrong or missing finding, a crash, or incorrect behavior
title: "[bug] "
labels: bug
---

## Summary

<!-- One sentence: what went wrong. -->

## Version

<!-- Output of `actionguardian version`. -->

```
```

## Reproduction

<!-- Minimal workflow YAML that reproduces the problem. Use obviously fake
secret values (e.g. secrets.FAKE_TOKEN) — never paste a real secret. -->

```yaml
```

## What happened

<!-- The actual output, finding, or error. Paste the terminal output or
the relevant JSON/SARIF excerpt. -->

```
```

## What you expected

<!-- What the tool should have reported (or not reported), and why. For a
false negative, name the rule you expected to fire (e.g. AG007). For a
false positive, name the rule that fired wrongly and what makes the
workflow safe. -->

## Checklist

- [ ] I ran the latest version from `main`.
- [ ] The reproduction contains no real secrets or private repository contents.
- [ ] I checked the per-rule docs in `docs/rules/` for the rule involved.
