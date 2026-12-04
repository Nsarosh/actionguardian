"""Command-line interface (ARCHITECTURE.md §8).

Commands: ``scan`` (default), ``check`` (CI gating — same engine, same
defaults; the distinction is intent), ``rules``, ``init``, ``version``.

Exit codes (ARCHITECTURE.md §5.2):

- 0 — no unsuppressed finding at or above ``--fail-on`` (default: ``high``).
- 1 — at least one unsuppressed finding at or above ``--fail-on``.
- 2 — usage/config error (bad config, no files found, unknown rule, bad flag).
- 3 — internal error (unexpected exception; traceback on stderr, never 0).

The engine (``actionguardian.engine``) and rule registry
(``actionguardian.rules``) are imported lazily, inside the commands that need
them, so ``actionguardian version`` and ``actionguardian init`` work even
without the engine — and a missing engine is reported as exit 3 with a clear
message rather than an import-time traceback.
"""
from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path

from actionguardian import __version__
from actionguardian.config import (
    STARTER_CONFIG,
    ConfigError,
    find_config_for_paths,
    load_config_file,
    parse_config_dict,
)
from actionguardian.reporters import (
    render_json_report,
    render_sarif,
    render_terminal,
)
from actionguardian.reporters._common import at_or_above

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INTERNAL = 3

SEVERITIES = ("critical", "high", "medium", "low", "informational")
FAIL_ON_CHOICES = SEVERITIES + ("never",)
FORMATS = ("terminal", "json", "sarif")
_SUBCOMMANDS = ("scan", "check", "rules", "init", "version")


class EngineUnavailableError(RuntimeError):
    """The engine or rule registry is not importable (S2 not yet landed)."""


def _load_scan_paths():
    try:
        from actionguardian.engine import scan_paths
    except ImportError as exc:
        raise EngineUnavailableError(
            "the scan engine (actionguardian.engine) is not installed yet; "
            "the engine is built by S2 against ARCHITECTURE.md §5 — "
            f"import failed with: {exc}"
        ) from exc
    return scan_paths


def _load_registry():
    try:
        from actionguardian.rules import REGISTRY
    except ImportError as exc:
        raise EngineUnavailableError(
            "the rule registry (actionguardian.rules) is not installed yet; "
            f"import failed with: {exc}"
        ) from exc
    return REGISTRY


def _registry_rule_dicts(registry) -> list[dict]:
    """Normalize REGISTRY values (Rule or RuleMetadata) to plain dicts."""
    out = []
    for rule_id in sorted(registry):
        rule = registry[rule_id]
        meta = getattr(rule, "metadata", rule)
        severity = getattr(meta, "default_severity", "medium")
        out.append({
            "id": getattr(meta, "id", rule_id),
            "name": getattr(meta, "name", ""),
            "title": getattr(meta, "title", ""),
            "default_severity": str(getattr(severity, "value", severity)).lower(),
            "description": getattr(meta, "description", ""),
            "references": list(getattr(meta, "references", ()) or ()),
            "categories": list(getattr(meta, "categories", ()) or ()),
            "needs_taint": bool(getattr(meta, "needs_taint", False)),
        })
    return out


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def _add_global_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", metavar="FILE",
                        help="path to actionguardian.yml (default: discover in scan root)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--verbose", action="store_true",
                       help="print full remediation, secure example, and evidence")
    group.add_argument("--quiet", action="store_true",
                       help="print only the one-line summary")
    parser.add_argument("--no-color", action="store_true",
                        help="never emit ANSI color codes")


def _add_scan_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("paths", nargs="*", default=[".github/workflows"],
                        help="files or directories to scan (default: .github/workflows)")
    parser.add_argument("--format", choices=FORMATS, default="terminal",
                        help="report format (default: terminal)")
    parser.add_argument("--output", metavar="FILE",
                        help="write the report to FILE instead of stdout")
    parser.add_argument("--fail-on", choices=FAIL_ON_CHOICES, default=None,
                        help="severity that fails the build (default: high, or fail_on from config)")
    parser.add_argument("--new-only", action="store_true",
                        help="only new findings (vs --baseline) can fail the build")
    parser.add_argument("--baseline", metavar="FILE",
                        help="baseline JSON report (default: baseline from config)")
    parser.add_argument("--fix", action="store_true",
                        help="apply autofixes from the §9 allowlist (opt-in only)")
    parser.add_argument("--dry-run", action="store_true",
                        help="preview autofix diffs without changing any file")
    parser.add_argument("--yes", action="store_true",
                        help="apply --fix without asking (required on non-TTY)")
    parser.add_argument("--allow-network", action="store_true",
                        help="allow network use for SHA pinning (v1: pinning autofix "
                             "is not implemented; this flag is accepted and noted)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="actionguardian",
        description="Security intelligence for GitHub Actions.",
    )
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="scan workflows for security findings")
    _add_global_flags(scan_p)
    _add_scan_flags(scan_p)

    check_p = sub.add_parser(
        "check", help="scan and gate CI (same as scan; intent is gating)")
    _add_global_flags(check_p)
    _add_scan_flags(check_p)

    rules_p = sub.add_parser("rules", help="list the rule catalog")
    _add_global_flags(rules_p)
    rules_p.add_argument("--format", choices=("terminal", "json"), default="terminal")
    rules_p.add_argument("--rule", metavar="AG###",
                         help="print one rule's full metadata")

    init_p = sub.add_parser("init", help="write a starter actionguardian.yml")
    _add_global_flags(init_p)
    init_p.add_argument("--force", action="store_true",
                        help="overwrite an existing actionguardian.yml")

    version_p = sub.add_parser("version", help="print version information")
    _add_global_flags(version_p)
    version_p.add_argument("--format", choices=("terminal", "json"), default="terminal")
    return parser


# ---------------------------------------------------------------------------
# Config resolution
# ---------------------------------------------------------------------------

def _resolve_config(args, registry) -> tuple[object, str | None]:
    """Load config: --config, else discovery in the scan root, else defaults."""
    known_ids = set(registry) if registry is not None else None
    source = None
    if getattr(args, "config", None):
        config = load_config_file(args.config, known_ids)
        source = args.config
    else:
        paths = getattr(args, "paths", [".github/workflows"])
        found = find_config_for_paths(paths)
        if found is not None:
            config = load_config_file(found, known_ids)
            source = found
        else:
            config = parse_config_dict({}, "<defaults>", known_ids)
    return config, source


def _config_note(config) -> str | None:
    """One-line echo of active overrides/disables for report headers."""
    parts = []
    severity = getattr(config, "severity", {}) or {}
    if severity:
        parts.append("Severity overrides: " + ", ".join(
            f"{k}→{v}" for k, v in sorted(severity.items())))
    disable = getattr(config, "disable", ()) or ()
    if disable:
        parts.append("Disabled rules: " + ", ".join(sorted(disable)))
    enable = getattr(config, "enable", ()) or ()
    if enable:
        parts.append("Only these rules run: " + ", ".join(sorted(enable)))
    return "; ".join(parts) if parts else None


# ---------------------------------------------------------------------------
# Baseline (ARCHITECTURE.md §5.3) — the JSON report itself is the baseline.
# ---------------------------------------------------------------------------

def _load_baseline(path: str) -> dict:
    """Validate a baseline file (must be an actionguardian JSON report).

    The engine does the actual comparison (per-finding baseline_status +
    result.baseline_info); this only fails fast with exit 2 when the user
    pointed at a missing or malformed baseline.
    """
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"{path}: cannot read baseline file: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path}: invalid baseline JSON: {exc}") from exc
    if not isinstance(data, dict) or "findings" not in data:
        raise ConfigError(f"{path}: not an actionguardian JSON report (no findings[])")
    out = {}
    for entry in data.get("findings", []) + data.get("suppressed", []):
        fp = entry.get("fingerprint")
        if fp:
            out[fp] = entry
    return out


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def _check_paths_exist(paths: list[str]) -> None:
    missing = [p for p in paths if not Path(p).exists()]
    if missing:
        raise ConfigError(f"no such file or directory: {', '.join(missing)}")


def _failing_findings(result, fail_on: str, new_only: bool) -> list:
    findings = list(getattr(result, "findings", ()) or ())
    failing = [f for f in findings if at_or_above(getattr(f, "severity", "informational"), fail_on)]
    if new_only:
        # The engine marks baseline_status when a baseline is loaded
        # (--new-only requires one); only findings the engine marked "new"
        # can fail the build.
        failing = [f for f in failing
                   if getattr(f, "baseline_status", "new") == "new"]
    return failing


def _emit(text: str, output: str | None, fmt: str, count: int) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        print(f"Wrote {fmt} report to {output} ({count} finding(s))")
    else:
        sys.stdout.write(text)
        sys.stdout.flush()


def cmd_scan(args, *, command: str) -> int:
    # --yes / --allow-network without --fix are meaningless; fail fast on --yes.
    if getattr(args, "yes", False) and not getattr(args, "fix", False) \
            and not getattr(args, "dry_run", False):
        print("actionguardian: error: --yes requires --fix", file=sys.stderr)
        return EXIT_USAGE
    if getattr(args, "new_only", False) and not getattr(args, "baseline", None):
        # The config may still supply a baseline; checked after config load.
        pass

    paths = list(getattr(args, "paths", [".github/workflows"]))
    _check_paths_exist(paths)

    try:
        registry = _load_registry()
    except EngineUnavailableError:
        registry = None  # config validation falls back to AG### shape checks

    config, _source = _resolve_config(args, registry)
    # argparse choices + config validation guarantee a str here; the `or`
    # chain only fills in the default when the flag is absent (None), so
    # str() is a no-op at runtime and only pins the type for mypy.
    fail_on: str = str(getattr(args, "fail_on", None) or getattr(config, "fail_on", "high"))
    baseline_path = getattr(args, "baseline", None) or getattr(config, "baseline", None)
    if getattr(args, "new_only", False) and not baseline_path:
        print("actionguardian: error: --new-only requires --baseline FILE "
              "(or baseline: in actionguardian.yml)", file=sys.stderr)
        return EXIT_USAGE

    if baseline_path:
        # Validate early: a --baseline the user pointed at must be a readable
        # actionguardian JSON report; the engine then does the comparison
        # itself (per-finding baseline_status + result.baseline_info).
        # Return value unused — the engine reloads the baseline itself.
        _load_baseline(baseline_path)

    scan_paths = _load_scan_paths()
    try:
        result = scan_paths(paths, config=config, baseline_path=baseline_path)
    except ConfigError:
        raise
    except Exception:
        traceback.print_exc()
        return EXIT_INTERNAL

    stats = getattr(result, "stats", None)
    files_scanned = getattr(stats, "files_scanned", None) if stats is not None else None
    if files_scanned == 0:
        print("actionguardian: error: no workflow files found under: "
              + ", ".join(paths), file=sys.stderr)
        return EXIT_USAGE

    # Baseline status comes from the engine (result.baseline_info); it is
    # only meaningful when a baseline was actually used.
    engine_baseline = getattr(result, "baseline_info", None) or {}
    baseline_info = engine_baseline if engine_baseline.get("used") else None

    config_note = _config_note(config)

    # ---- Autofix (ARCH §9) ----
    fix_section: list[str] = []
    if getattr(args, "fix", False) or getattr(args, "dry_run", False):
        from actionguardian.fix import PINNING_NOT_IMPLEMENTED, apply_fixes, plan_fixes
        if getattr(args, "allow_network", False):
            print(f"actionguardian: note: {PINNING_NOT_IMPLEMENTED}", file=sys.stderr)
        findings = list(getattr(result, "findings", ()) or ())
        plans = plan_fixes(findings, Path.cwd())
        n_fixed = sum(len(p.fixed_rules) for p in plans)
        n_skipped = sum(len(p.skipped) for p in plans)
        diffs = "\n".join(p.diff() for p in plans if p.new_lines != p.old_lines)
        if getattr(args, "dry_run", False) or not getattr(args, "fix", False):
            fix_section.append("Autofix preview (--dry-run; nothing changed):")
            fix_section.append(diffs if diffs else "  No autofixable findings.")
        elif not getattr(args, "yes", False) and not sys.stdin.isatty():
            print("actionguardian: error: --fix without --yes on a non-TTY is "
                  "refused; add --yes or use --dry-run to preview", file=sys.stderr)
            return EXIT_USAGE
        else:
            if not getattr(args, "yes", False):
                # TTY: show the diff, ask once.
                print("Autofix diff:\n" + (diffs or "  No autofixable findings."))
                try:
                    answer = input("Apply these fixes? [y/N] ").strip().lower()
                except EOFError:
                    answer = ""
                if answer not in ("y", "yes"):
                    print("Autofix aborted; no files changed.")
                    fix_section.append("Autofix aborted by user; no files changed.")
                    plans = []
                    n_fixed = 0
            if plans and n_fixed:
                apply_fixes(plans, Path.cwd())
                applied = [p for p in plans if p.applied]
                fix_section.append(
                    f"Autofix applied to {len(applied)} file(s) "
                    f"({n_fixed} finding(s) fixed, {n_skipped} skipped).")
                # Re-scan after fix (§9.5): report whether each fixed finding
                # is gone and whether any *new* finding appeared.
                old_fps = {getattr(f, "fingerprint", "") for f in findings}
                result = scan_paths(paths, config=config, baseline_path=baseline_path)
                new_fps = {getattr(f, "fingerprint", "")
                           for f in getattr(result, "findings", ()) or ()}
                gone = [fp for fp in old_fps if fp not in new_fps and fp]
                appeared = [fp for fp in new_fps if fp not in old_fps and fp]
                fix_section.append(
                    f"Re-scan after fix: {len(gone)} previous finding(s) gone, "
                    f"{len(appeared)} new finding(s) appeared.")
                if appeared:
                    fix_section.append(
                        "WARNING: the fix introduced new findings — review the diff.")
                engine_baseline = getattr(result, "baseline_info", None) or {}
                baseline_info = engine_baseline if engine_baseline.get("used") else None
        for s in plans:
            for skipped in s.skipped:
                fix_section.append(
                    f"  Skipped {skipped.rule_id} {skipped.path}:{skipped.line}: "
                    f"{skipped.reason}")
        if getattr(args, "allow_network", False):
            fix_section.append(f"  Note: {PINNING_NOT_IMPLEMENTED}")

    # ---- Report ----
    fmt = getattr(args, "format", "terminal")
    findings = list(getattr(result, "findings", ()) or ())
    # Effective config echo: prefer the engine's own record of what it used.
    echo = getattr(result, "config_echo", None)
    if echo is not None and not isinstance(echo, dict):
        import dataclasses
        if dataclasses.is_dataclass(echo) and not isinstance(echo, type):
            config_echo = dataclasses.asdict(echo)
        else:
            config_echo = {}
    elif isinstance(echo, dict):
        config_echo = echo
    else:
        config_echo = config.echo() if hasattr(config, "echo") else {}
    if fmt == "json":
        text = render_json_report(result, tool_version=__version__,
                                  baseline_info=baseline_info, config_echo=config_echo)
    elif fmt == "sarif":
        rules_meta = None
        if registry is not None:
            rules_meta = _registry_rule_dicts(registry)
        text = render_sarif(result, tool_version=__version__, rules=rules_meta)
    else:
        color = sys.stdout.isatty() and not getattr(args, "no_color", False)
        text = render_terminal(result, verbose=getattr(args, "verbose", False),
                               color=color, quiet=getattr(args, "quiet", False),
                               fail_on=fail_on, baseline_info=baseline_info,
                               config_note=config_note)
        if fix_section:
            text = "\n".join(fix_section) + "\n" + text
    if fix_section and fmt in ("json", "sarif"):
        print("\n".join(fix_section), file=sys.stderr)
    _emit(text, getattr(args, "output", None), fmt, len(findings))

    failing = _failing_findings(result, fail_on, getattr(args, "new_only", False))
    return EXIT_FINDINGS if failing else EXIT_OK


def cmd_rules(args) -> int:
    try:
        registry = _load_registry()
    except EngineUnavailableError as exc:
        print(f"actionguardian: error: {exc}", file=sys.stderr)
        return EXIT_INTERNAL
    rules = _registry_rule_dicts(registry)
    wanted = getattr(args, "rule", None)
    if wanted:
        match = [r for r in rules if r["id"].upper() == wanted.upper()]
        if not match:
            print(f"actionguardian: error: unknown rule {wanted!r}", file=sys.stderr)
            return EXIT_USAGE
        rule = match[0]
        if getattr(args, "format", "terminal") == "json":
            print(json.dumps(rule, indent=2))
        else:
            print(f"{rule['id']} {rule['name']} [{rule['default_severity'].upper()}]")
            print(f"Title: {rule['title']}")
            print(f"Description: {rule['description']}")
            print(f"Categories: {', '.join(rule['categories']) or '—'}")
            print(f"Needs taint analysis: {'yes' if rule['needs_taint'] else 'no'}")
            if rule["references"]:
                print("References:")
                for ref in rule["references"]:
                    print(f"  {ref}")
        return EXIT_OK
    if getattr(args, "format", "terminal") == "json":
        print(json.dumps(rules, indent=2))
    else:
        for r in rules:
            print(f"{r['id']}  {r['name']}  [{r['default_severity'].upper()}]  {r['description']}")
        print(f"\n{len(rules)} rule(s). Use --rule AG### for full metadata.")
    return EXIT_OK


def cmd_init(args) -> int:
    target = Path.cwd() / "actionguardian.yml"
    if target.exists() and not getattr(args, "force", False):
        print("actionguardian: error: actionguardian.yml already exists; "
              "use --force to overwrite", file=sys.stderr)
        return EXIT_USAGE
    target.write_text(STARTER_CONFIG, encoding="utf-8")
    print(f"Wrote {target}")
    return EXIT_OK


def cmd_version(args) -> int:
    python_version = sys.version.split()[0]
    try:
        registry = _load_registry()
        rule_count: int | None = len(registry)
    except EngineUnavailableError:
        rule_count = None
    if getattr(args, "format", "terminal") == "json":
        print(json.dumps({
            "tool": "actionguardian",
            "version": __version__,
            "python": python_version,
            "rules": rule_count,
        }, indent=2))
    else:
        print(f"actionguardian {__version__}")
        print(f"Python {python_version}")
        if rule_count is None:
            print("Rules: unavailable (engine not installed)")
        else:
            print(f"Rules: {rule_count}")
    return EXIT_OK


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    # `scan` is the default command: bare `actionguardian [PATH...]` == `scan`.
    if argv and argv[0] not in _SUBCOMMANDS and argv[0] not in ("-h", "--help"):
        argv = ["scan"] + argv
    elif not argv:
        argv = ["scan"]
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command in ("scan", "check"):
            return cmd_scan(args, command=args.command)
        if args.command == "rules":
            return cmd_rules(args)
        if args.command == "init":
            return cmd_init(args)
        if args.command == "version":
            return cmd_version(args)
        parser.print_help()
        return EXIT_USAGE
    except ConfigError as exc:
        print(f"actionguardian: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except EngineUnavailableError as exc:
        print(f"actionguardian: error: {exc}", file=sys.stderr)
        return EXIT_INTERNAL
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except Exception:
            pass
        return EXIT_OK
    except Exception:
        traceback.print_exc()
        return EXIT_INTERNAL
