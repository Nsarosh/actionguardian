"""Engine (ARCHITECTURE.md §5) — scan orchestration.

``scan_paths(paths, config) -> ScanResult``:
  1. Discover files (sorted, globs, symlink guard).
  2. Parse each file (§2); collect Workflows + ParseDiagnostics.
  3. Build the taint graph once per workflow; share it with taint rules.
  4. Run every enabled rule (registry order, sorted by ID) over every workflow.
  5. Attach fingerprints; apply severity overrides (done in RuleContext).
  6. Apply suppressions — mark findings suppressed, keep them in the result.
  7. Apply baseline comparison — new/unchanged/resolved/unverified.
  8. Sort findings deterministically: (path, line, column, rule_id).
"""
from __future__ import annotations

import fnmatch
import os
import time
from dataclasses import dataclass, field

from actionguardian.baseline import Baseline
from actionguardian.config import (
    Config,
    discover_config,
    load_config_file,
    resolve,
)
from actionguardian.findings import Finding
from actionguardian.fingerprints import compute_fingerprint
from actionguardian.model import ParseDiagnostic
from actionguardian.parser import parse_workflow_text
from actionguardian.rules import REGISTRY
from actionguardian.rules.base import RuleContext
from actionguardian.suppressions import SuppressionSet, parse_inline_suppressions
from actionguardian.taint import build_taint_graph

MAX_FILE_BYTES = 1_048_576


@dataclass
class ScanStats:
    files_scanned: int = 0
    files_skipped: int = 0
    rules_run: int = 0
    duration_ms: int = 0
    findings: int = 0
    suppressed: int = 0
    diagnostics: int = 0


@dataclass
class ConfigEcho:
    fail_on: str = "high"
    severity_overrides: dict = field(default_factory=dict)
    disabled: list = field(default_factory=list)
    enabled_only: list = field(default_factory=list)
    baseline: str | None = None
    source: str | None = None


@dataclass
class ScanResult:
    findings: tuple[Finding, ...]
    suppressed: tuple[Finding, ...]
    diagnostics: tuple[ParseDiagnostic, ...]
    stats: ScanStats
    config_echo: ConfigEcho
    baseline_info: dict = field(default_factory=dict)

    def counts_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts


def sort_findings(findings):
    """Deterministic order: (path, line, column, rule_id). Kept local so the
    engine never imports reporters (ARCHITECTURE.md §1 dependency rule)."""
    return sorted(findings, key=lambda f: (f.path, f.location.line, f.location.column, f.rule_id))


def _matches_any(path: str, patterns) -> bool:
    for pattern in patterns:
        if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(path, pattern.lstrip("./")):
            return True
        # "**" globs should also match at the top level.
        if "**/" in pattern and fnmatch.fnmatch(path, pattern.replace("**/", "")):
            return True
    return False


def discover_files(paths: list[str], config: Config) -> tuple[list[str], list[ParseDiagnostic]]:
    """Expand scan paths to sorted relative workflow files, applying
    include/exclude globs. Symlinks resolving outside the scan root are
    skipped with a diagnostic."""
    found: list[str] = []
    diagnostics: list[ParseDiagnostic] = []
    roots: list[str] = []
    for p in paths:
        if os.path.isdir(p):
            roots.append(os.path.abspath(p))
            for dirpath, dirnames, filenames in os.walk(p, followlinks=False):
                dirnames.sort()
                for name in sorted(filenames):
                    if name.endswith((".yml", ".yaml")):
                        found.append(os.path.join(dirpath, name))
        elif os.path.isfile(p):
            roots.append(os.path.abspath(os.path.dirname(p) or "."))
            found.append(p)
        else:
            diagnostics.append(ParseDiagnostic(
                rule_id="AG000", severity="informational", path=p,
                message=f"Scan path does not exist: {p}"))
    out: list[str] = []
    seen: set[str] = set()
    for f in sorted(set(found)):
        ap = os.path.abspath(f)
        if os.path.islink(f) or os.path.islink(ap):
            real = os.path.realpath(f)
            if not any(real.startswith(r + os.sep) or real == r for r in roots):
                diagnostics.append(ParseDiagnostic(
                    rule_id="AG000", severity="informational", path=f,
                    message="Symlink resolves outside the scan root; skipped."))
                continue
        rel = os.path.relpath(ap, os.getcwd())
        if not _matches_any(rel, config.include):
            # Directories scanned explicitly: only include workflow paths.
            if not (rel.startswith(".github/workflows/") or rel.endswith((".yml", ".yaml"))):
                continue
        if _matches_any(rel, config.exclude):
            continue
        if rel not in seen:
            seen.add(rel)
            out.append(rel)
    return sorted(out), diagnostics


def _scan_workflows(workflows, config: Config, resolved,
                    suppression_set: SuppressionSet,
                    baseline: Baseline | None,
                    scanned_paths: set[str]) -> tuple[list[Finding], list[Finding]]:
    findings: list[Finding] = []
    suppressed: list[Finding] = []
    for workflow in workflows:
        taint = None
        needs_taint = any(r.metadata.needs_taint and resolved.is_enabled(r.metadata.id)
                          for r in REGISTRY.values())
        if needs_taint:
            try:
                taint = build_taint_graph(workflow)
            except Exception as exc:  # per-workflow failure must not kill the scan
                workflow.parse_diagnostics.append(ParseDiagnostic(
                    rule_id="AG000", severity="informational", path=workflow.path,
                    message=f"Taint analysis failed for this file ({exc}); taint rules skipped."))
        for rule_id in sorted(REGISTRY):
            rule = REGISTRY[rule_id]
            if not resolved.is_enabled(rule_id):
                continue
            if rule.metadata.needs_taint and taint is None:
                continue
            ctx = RuleContext(workflow=workflow, config=resolved, taint=taint)
            try:
                for finding in rule.check(ctx):
                    fp = compute_fingerprint(
                        finding.path, finding.rule_id, finding.logical_location,
                        _evidence_key(finding))
                    finding = _replace(finding, fingerprint=fp)
                    reason = suppression_set.match(finding)
                    if reason:
                        suppressed.append(_replace(
                            finding, suppression_reason=reason))
                    else:
                        findings.append(finding)
            except Exception as exc:
                workflow.parse_diagnostics.append(ParseDiagnostic(
                    rule_id="AG000", severity="informational", path=workflow.path,
                    message=f"Rule {rule_id} failed on this file ({exc}); skipped."))
    return findings, suppressed


def _evidence_key(finding: Finding) -> str:
    parts = [e.text for e in finding.evidence]
    return "|".join(parts)


def _replace(finding: Finding, **changes) -> Finding:
    from dataclasses import replace
    return replace(finding, **changes)


def _apply_baseline(findings: list[Finding], suppressed: list[Finding],
                    baseline: Baseline | None, scanned_paths: set[str]) -> dict:
    info: dict = {"used": False, "new": 0, "unchanged": 0, "resolved": 0, "unverified": 0}
    if baseline is None:
        return info
    info["used"] = True
    all_current = list(findings) + list(suppressed)
    statuses = baseline.compare(all_current, scanned_paths)
    resolved_map = baseline.resolved_and_unverified(
        {f.fingerprint for f in all_current}, scanned_paths)
    info["resolved"] = sum(1 for s in resolved_map.values() if s == "resolved")
    info["unverified"] = sum(1 for s in resolved_map.values() if s == "unverified")
    updated: list[Finding] = []
    for f in findings:
        status = statuses.get(f.fingerprint, "new")
        info[status] = info.get(status, 0) + 1
        updated.append(_replace(f, baseline_status=status))
    findings[:] = updated
    updated_sup: list[Finding] = []
    for f in suppressed:
        updated_sup.append(_replace(f, baseline_status=statuses.get(f.fingerprint, "new")))
    suppressed[:] = updated_sup
    return info


def scan_paths(paths: list[str], config: Config | None = None,
               baseline_path: str | None = None) -> ScanResult:
    """Scan files/directories. ``config`` may be None (defaults)."""
    started = time.monotonic()
    if config is None:
        config = Config()
    resolved = resolve(config)
    files, diagnostics = discover_files(paths, config)
    workflows = []
    inline: list = []
    for rel in files:
        try:
            with open(rel, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            diagnostics.append(ParseDiagnostic(
                rule_id="AG000", severity="informational", path=rel,
                message=f"Cannot read file: {exc}"))
            continue
        if len(text.encode("utf-8")) > MAX_FILE_BYTES:
            diagnostics.append(ParseDiagnostic(
                rule_id="AG000", severity="informational", path=rel,
                message=f"File exceeds {MAX_FILE_BYTES} bytes; skipped."))
            continue
        workflow, parse_diags = parse_workflow_text(text, rel)
        diagnostics.extend(parse_diags)
        if workflow is None:
            continue
        supps, supp_diags = parse_inline_suppressions(workflow.lines, rel)
        inline.extend(supps)
        for d in supp_diags:
            diagnostics.append(ParseDiagnostic(
                rule_id="AG000", severity="informational", path=d.path,
                line=d.line, message=d.message))
        workflows.append(workflow)
    suppression_set = SuppressionSet(config=config, inline=inline)
    baseline = None
    baseline_file = baseline_path or config.baseline
    if baseline_file:
        try:
            baseline = Baseline.load(baseline_file)
        except (OSError, ValueError) as exc:
            diagnostics.append(ParseDiagnostic(
                rule_id="AG000", severity="informational", path=baseline_file,
                message=f"Baseline could not be loaded ({exc}); treated as absent."))
    findings, suppressed = _scan_workflows(
        workflows, config, resolved, suppression_set, baseline,
        {w.path for w in workflows})
    for workflow in workflows:
        diagnostics.extend(workflow.parse_diagnostics)
    # De-duplicate diagnostics (parse diagnostics are collected twice: once
    # from parse_workflow_text, once from the workflow object).
    seen_diag: set[tuple[str, int, str]] = set()
    unique_diags: list[ParseDiagnostic] = []
    for diag in diagnostics:
        key = (diag.path, diag.line, diag.message)
        if key not in seen_diag:
            seen_diag.add(key)
            unique_diags.append(diag)
    diagnostics = unique_diags
    scanned_paths = {w.path for w in workflows}
    baseline_info = _apply_baseline(findings, suppressed, baseline, scanned_paths)
    findings = sort_findings(findings)
    suppressed = sort_findings(suppressed)
    duration_ms = int((time.monotonic() - started) * 1000)
    stats = ScanStats(
        files_scanned=len(workflows),
        files_skipped=len(files) - len(workflows),
        rules_run=sum(1 for r in REGISTRY if resolved.is_enabled(r)),
        duration_ms=duration_ms,
        findings=len(findings), suppressed=len(suppressed),
        diagnostics=len(diagnostics))
    echo = ConfigEcho(
        fail_on=config.fail_on,
        severity_overrides=dict(config.severity),
        disabled=list(config.disable),
        enabled_only=list(config.enable),
        baseline=baseline_file, source=config.source_path)
    return ScanResult(findings=tuple(findings), suppressed=tuple(suppressed),
                      diagnostics=tuple(diagnostics), stats=stats,
                      config_echo=echo, baseline_info=baseline_info)


def scan_text(text: str, path: str = "<stdin>", config: Config | None = None) -> ScanResult:
    """Library entry point for tests and embeddings."""
    if config is None:
        config = Config()
    resolved = resolve(config)
    workflow, parse_diags = parse_workflow_text(text, path)
    diagnostics: list[ParseDiagnostic] = list(parse_diags)
    workflows = []
    inline: list = []
    if workflow is not None:
        supps, supp_diags = parse_inline_suppressions(workflow.lines, path)
        inline.extend(supps)
        for d in supp_diags:
            diagnostics.append(ParseDiagnostic(
                rule_id="AG000", severity="informational", path=d.path,
                line=d.line, message=d.message))
        workflows.append(workflow)
    suppression_set = SuppressionSet(config=config, inline=inline)
    findings, suppressed = _scan_workflows(
        workflows, config, resolved, suppression_set, None, {path})
    for workflow in workflows:
        diagnostics.extend(workflow.parse_diagnostics)
    seen_diag: set[tuple[str, int, str]] = set()
    unique_diags: list[ParseDiagnostic] = []
    for diag in diagnostics:
        key = (diag.path, diag.line, diag.message)
        if key not in seen_diag:
            seen_diag.add(key)
            unique_diags.append(diag)
    findings = sort_findings(findings)
    suppressed = sort_findings(suppressed)
    stats = ScanStats(files_scanned=len(workflows), files_skipped=0,
                      rules_run=sum(1 for r in REGISTRY if resolved.is_enabled(r)),
                      duration_ms=0, findings=len(findings),
                      suppressed=len(suppressed), diagnostics=len(unique_diags))
    echo = ConfigEcho(fail_on=config.fail_on,
                      severity_overrides=dict(config.severity),
                      disabled=list(config.disable),
                      enabled_only=list(config.enable),
                      baseline=None, source=config.source_path)
    return ScanResult(findings=tuple(findings), suppressed=tuple(suppressed),
                      diagnostics=tuple(unique_diags), stats=stats,
                      config_echo=echo, baseline_info={"used": False})


def load_config_for_scan(config_path: str | None, scan_root: str = ".") -> Config:
    """Resolve the config for a scan: explicit path, else discovery in root."""
    if config_path:
        return load_config_file(config_path, known_rule_ids=set(REGISTRY))
    found = discover_config(scan_root)
    if found:
        return load_config_file(found, known_rule_ids=set(REGISTRY))
    return Config()


__all__ = [
    "ConfigEcho",
    "ScanResult",
    "ScanStats",
    "discover_files",
    "load_config_for_scan",
    "scan_paths",
    "scan_text",
]
