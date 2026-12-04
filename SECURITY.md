# Security policy

## What ActionGuardian is — and is not

ActionGuardian is a **static analyzer** for GitHub Actions workflow files.
It reads YAML, classifies expressions, tracks taint, and reports findings
with evidence. It does not execute workflows, does not fetch URLs found in
workflow files, does not need a GitHub token, and makes no network requests
in its default scan.

**A clean scan does not prove a workflow safe.** Static analysis cannot
determine whether referenced third-party code is trustworthy, cannot see
runtime behavior, and cannot see cross-repository reusable workflows. Do
not treat a zero-finding report as a safety verdict.

## Reporting a vulnerability in ActionGuardian itself

If you find a security issue in ActionGuardian (the analyzer, the GitHub
Action, or this repository), please report it **privately** through
GitHub's Private Vulnerability Reporting, so it can be fixed before it is
disclosed. **Do not open a public issue, pull request, or discussion for
a vulnerability, and do not post about it publicly (including on social
media) until a fix is available.** There is no email reporting channel
and no bug bounty program — Private Vulnerability Reporting is the only
supported channel.

### How to report privately

1. Go to the repository's **Security** tab.
2. Click **"Report a vulnerability"**. This opens a private security
   advisory that only you and the maintainers can see — nothing about it
   is public until the maintainers publish it.
3. Describe the issue in the advisory form:
   - What the issue is, what impact it could have, and which component
     it affects (analyzer, GitHub Action, or repository).
   - The version you tested with (`actionguardian version`).
   - A minimal workflow or input that reproduces the issue, and what you
     expected vs. what happened.
4. Submit. The report stays private while the maintainers confirm and
   fix it.

Do not include real secrets, tokens, or private repository contents in
the report. Use obviously fake values (`ghp_FAKE…`, `secrets.FAKE`).

### Responsible disclosure

- Give the maintainers a reasonable time to confirm, fix, and release
  the issue before any public disclosure. Disclosure is coordinated: a
  fix is released first, then a security advisory is published.
- The maintainers will acknowledge your report, keep you informed while
  the fix is in progress, and credit you in the release notes and the
  advisory unless you ask not to be named.

> **Maintainer note (pre-launch):** Private Vulnerability Reporting must
> be enabled in the repository settings (Settings → Code security and
> analysis → Private vulnerability reporting) **before the public launch**
> — the "Report a vulnerability" button does not appear until it is on.
> The public repository does not exist yet, so this setting cannot be
> verified until the repository is created.

## Scope

In scope for a security report:

- The analyzer producing a **false negative on a documented rule** (a
  workflow matching a rule's documented detection that does not fire).
- The analyzer producing a **false positive that could cause harm** (e.g.
  an autofix that breaks a workflow or introduces a vulnerability).
- **Autofix safety**: a fix that is applied outside the documented
  allowlist, a non-atomic write, a fix applied without `--fix`, or a fix
  that introduces a new finding the re-scan does not report.
- **Secret handling**: a secret value appearing in a finding, a report,
  a log line, or a SARIF file.
- **Parser safety**: a crafted workflow file that crashes the scanner
  with a traceback (exit 3 is for unexpected engine failures, but a single
  malformed file must never take down the whole scan), causes unbounded
  memory/CPU use, or executes code.
- The GitHub Action (`action.yml`) or the dogfood workflow granting more
  permission than documented (`contents: read` only), or making a network
  request during the default scan.

Out of scope (not vulnerabilities, by design):

- A rule **not firing on a pattern it does not document** — that is a
  feature request; open an issue.
- Findings on workflows that are intentionally insecure (the
  `examples/vulnerable.yml` demo, test fixtures).
- The tool's inability to verify what a third-party action does with its
  inputs, or to follow a reusable workflow into another repository —
  documented limitations, see `README.md` ("Current limitations").
- The SHA-pinning autofix not being implemented in v1 (documented;
  use pinact).

## What the tool does with your data

- **It reads workflow YAML only.** It never reads `.env`, `.git/config`,
  or any secrets store.
- **It never sends data anywhere.** The default scan is offline; the only
  network use in the tool is the SHA-pinning autofix, which is not
  implemented in v1 and, if ever shipped, will require an explicit
  `--allow-network` flag.
- **It never prints a secret value.** Evidence text is source structure
  (an expression, a `uses:` line, a permissions block); values that look
  like secrets are redacted to `<redacted>`.
- **It never modifies your files** unless you pass `--fix`, and then only
  from the documented allowlist, with a diff preview first.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.0 (unreleased) | Yes — current development version |
| — | No earlier release exists |

Security fixes are released as patch versions with a `CHANGELOG.md`
entry. There is no long-term-support branch.
