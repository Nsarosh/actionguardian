# Rule documentation

One page per rule. Each page states what the rule detects, its severity
and confidence, a vulnerable example (from the rule's own test fixture
where possible), why it matters, the remediation, a secure example, and
authoritative references. Rule content matches the engine's actual
behavior — read the rule code in `src/actionguardian/rules/` if a page
and the engine disagree; the engine wins, and the page should be fixed.

- [AG001 — Unpinned action (mutable tag)](AG001.md)
- [AG002 — Unpinned action (branch / no ref)](AG002.md)
- [AG003 — Suspicious or tainted action reference](AG003.md)
- [AG004 — Excessive token permissions](AG004.md)
- [AG005 — Missing permissions block](AG005.md)
- [AG006 — Permission inconsistency / `secrets: inherit`](AG006.md)
- [AG007 — Direct script injection](AG007.md)
- [AG008 — Cross-step taint to shell sink](AG008.md)
- [AG009 — Script injection via github-script / evaluated expression](AG009.md)
- [AG010 — Secret exposed in logs / output](AG010.md)
- [AG011 — Secret or tainted data exfiltrated](AG011.md)
- [AG012 — `pull_request_target` checks out PR code (pwn request)](AG012.md)
- [AG013 — Risky event + permission + execution combination](AG013.md)
- [AG014 — Untrusted checkout (attacker-controlled ref)](AG014.md)
- [AG015 — Workflow-run / artifact trust-boundary review](AG015.md)
- [AG016 — Remote script piped into an interpreter](AG016.md)
- [AG017 — Self-hosted runner on untrusted triggers / cache poisoning](AG017.md)
- [AG018 — Missing `timeout-minutes` / container not digest-pinned](AG018.md)
