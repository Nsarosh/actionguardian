"""Configuration loading and validation (ARCHITECTURE.md §4.3).

File: ``actionguardian.yml`` (or ``.actionguardian.yml``) in the scan root,
or ``--config <path>``. All fields optional; unknown fields are an error, not
ignored. Severity overrides and disables are echoed in every report header so
a suppressed Critical is visible, not hidden.

NOTE (S2/S3 overlap): PLAN.md §1.1 step 8 also lists ``config.py`` under S2
(engine orchestration). This module is written here because the CLI needs it
now; it follows the ARCHITECTURE.md §4.3 contract exactly, including the
:class:`ResolvedConfig` shape the engine's ``RuleContext`` consumes. If S2
lands its own ``config.py``, the two must be reconciled — the CLI must keep
working against whichever one ships.
"""
from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import NoReturn

import yaml

VALID_SEVERITIES = ("critical", "high", "medium", "low", "informational")
VALID_FAIL_ON = VALID_SEVERITIES + ("never",)
_CONFIG_KEYS = {
    "version", "fail_on", "severity", "disable", "enable",
    "paths", "suppressions", "baseline",
}
_PATHS_KEYS = {"include", "exclude"}
_SUPPRESSION_KEYS = {"rule", "path", "reason", "expires", "fingerprint"}
_RULE_ID_RE = re.compile(r"^AG\d{3}$")

DEFAULT_INCLUDE = [".github/workflows/**/*.yml", ".github/workflows/**/*.yaml"]
DEFAULT_FAIL_ON = "high"

# Starter config written by ``actionguardian init`` (see also cli.py).
STARTER_CONFIG = '''\
# actionguardian.yml — ActionGuardian configuration.
# All fields are optional. Unknown fields are an error, not ignored.
# See ARCHITECTURE.md §4.3 for the full reference.
version: 1

# Severity at or above which the scan fails (exit 1).
# One of: critical | high | medium | low | informational | never.
fail_on: high

# Per-rule severity overrides (shown in every report header).
# severity:
#   AG003: medium

# Rules disabled entirely for this repo.
# disable:
#   - AG012

# Allowlist mode: if non-empty, ONLY these rules run.
# enable:
#   - AG001

# Which files to scan (globs, relative to this file).
# paths:
#   include:
#     - ".github/workflows/**/*.yml"
#   exclude:
#     - ".github/workflows/fixtures/**"

# Config-file suppressions. Require a reason and an expiry date; a
# fingerprint binding is computed at suppression-creation time and recorded
# here — an unbound suppression is recorded as unbound and NEVER suppresses.
# suppressions:
#   - rule: AG005
#     path: ".github/workflows/release.yml"
#     reason: "Release job intentionally needs contents:write; reviewed 2026-12-04."
#     expires: 2027-03-01

# Default baseline file (JSON report from a previous scan).
# baseline: ".actionguardian/baseline.json"
'''


class ConfigError(ValueError):
    """A configuration problem: bad file, bad value, or ambiguous discovery."""


@dataclass(frozen=True)
class Suppression:
    rule: str
    path: str
    reason: str
    expires: _dt.date
    fingerprint: str = ""  # empty => unbound; an unbound suppression never suppresses


@dataclass(frozen=True)
class Config:
    version: int = 1
    fail_on: str = DEFAULT_FAIL_ON
    severity: dict[str, str] = field(default_factory=dict)
    disable: tuple[str, ...] = ()
    enable: tuple[str, ...] = ()
    include: tuple[str, ...] = tuple(DEFAULT_INCLUDE)
    exclude: tuple[str, ...] = ()
    suppressions: tuple[Suppression, ...] = ()
    baseline: str | None = None
    source_path: str | None = None  # file this config was loaded from, if any

    def echo(self) -> dict:
        """Effective-config summary for report headers."""
        return {
            "fail_on": self.fail_on,
            "severity_overrides": dict(self.severity),
            "disabled": list(self.disable),
            "enabled_only": list(self.enable),
            "baseline": self.baseline,
            "source": self.source_path,
        }


@dataclass(frozen=True)
class ResolvedConfig:
    """Per-rule effective severity/enablement after config merge.

    This is what the engine hands to rules as ``RuleContext.config``.
    """

    fail_on: str = DEFAULT_FAIL_ON
    severity_overrides: dict[str, str] = field(default_factory=dict)
    disabled: frozenset[str] = frozenset()
    enabled_only: frozenset[str] | None = None  # None => all non-disabled run
    baseline: str | None = None

    def severity_for(self, rule_id: str, default: str) -> str:
        return self.severity_overrides.get(rule_id, default)

    def is_enabled(self, rule_id: str) -> bool:
        if rule_id in self.disabled:
            return False
        if self.enabled_only is not None:
            return rule_id in self.enabled_only
        return True


def resolve(config: Config) -> ResolvedConfig:
    """Merge a loaded :class:`Config` into the engine-facing resolved form."""
    return ResolvedConfig(
        fail_on=config.fail_on,
        severity_overrides=dict(config.severity),
        disabled=frozenset(config.disable),
        enabled_only=frozenset(config.enable) if config.enable else None,
        baseline=config.baseline,
    )


def _fail(path: str, msg: str) -> NoReturn:
    raise ConfigError(f"{path}: {msg}")


def _check_rule_id(path: str, rule_id: object, known_rule_ids=None) -> str:
    if not isinstance(rule_id, str) or not _RULE_ID_RE.match(rule_id):
        _fail(path, f"invalid rule ID {rule_id!r} (expected e.g. 'AG007')")
    if known_rule_ids is not None and rule_id not in known_rule_ids:
        _fail(path, f"unknown rule ID {rule_id!r}")
    return rule_id


def _check_severity(path: str, value: object, key: str) -> str:
    if not isinstance(value, str) or value.lower() not in VALID_SEVERITIES:
        _fail(path, f"{key} must be one of {', '.join(VALID_SEVERITIES)}, got {value!r}")
    return value.lower()


def _check_str_list(path: str, value: object, key: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        _fail(path, f"{key} must be a list of strings, got {value!r}")
    return tuple(value)


def parse_config_dict(data: object, path: str, known_rule_ids=None) -> Config:
    """Validate a parsed YAML mapping and build a :class:`Config`.

    ``known_rule_ids`` (e.g. the engine registry keys) enables unknown-rule
    detection; without it only the ``AG###`` shape is checked.
    """
    if data is None:
        return Config(source_path=path)
    if not isinstance(data, dict):
        _fail(path, "top level must be a mapping")
    non_str = [k for k in data if not isinstance(k, str)]
    if non_str:
        # A workflow file (e.g. `on:` parses as boolean True in YAML 1.1)
        # is not a config file; report it cleanly instead of crashing.
        _fail(path, f"top-level keys must be strings, got {non_str!r}")
    unknown = sorted(set(data) - _CONFIG_KEYS)
    if unknown:
        _fail(path, f"unknown key(s): {', '.join(unknown)}")
    version = data.get("version", 1)
    if version != 1:
        _fail(path, f"unsupported config version {version!r} (expected 1)")
    fail_on = data.get("fail_on", DEFAULT_FAIL_ON)
    if not isinstance(fail_on, str) or fail_on.lower() not in VALID_FAIL_ON:
        _fail(path, f"fail_on must be one of {', '.join(VALID_FAIL_ON)}, got {fail_on!r}")
    fail_on = fail_on.lower()

    severity: dict[str, str] = {}
    raw_severity = data.get("severity", {})
    if not isinstance(raw_severity, dict):
        _fail(path, "severity must be a mapping of rule ID to severity")
    for rule_id, level in raw_severity.items():
        _check_rule_id(path, rule_id, known_rule_ids)
        severity[rule_id] = _check_severity(path, level, f"severity.{rule_id}")

    disable = tuple(
        _check_rule_id(path, r, known_rule_ids) for r in _check_str_list(path, data.get("disable", []), "disable")
    )
    enable = tuple(
        _check_rule_id(path, r, known_rule_ids) for r in _check_str_list(path, data.get("enable", []), "enable")
    )
    if set(disable) & set(enable):
        _fail(path, f"rule(s) in both disable and enable: {sorted(set(disable) & set(enable))}")

    include = tuple(DEFAULT_INCLUDE)
    exclude: tuple[str, ...] = ()
    raw_paths = data.get("paths", {})
    if not isinstance(raw_paths, dict):
        _fail(path, "paths must be a mapping with include/exclude")
    non_str_paths = [k for k in raw_paths if not isinstance(k, str)]
    if non_str_paths:
        _fail(path, f"paths keys must be strings, got {non_str_paths!r}")
    unknown_paths = sorted(set(raw_paths) - _PATHS_KEYS)
    if unknown_paths:
        _fail(path, f"unknown paths key(s): {', '.join(unknown_paths)}")
    if "include" in raw_paths:
        include = _check_str_list(path, raw_paths["include"], "paths.include")
    if "exclude" in raw_paths:
        exclude = _check_str_list(path, raw_paths["exclude"], "paths.exclude")

    suppressions: list[Suppression] = []
    raw_supp = data.get("suppressions", [])
    if not isinstance(raw_supp, list):
        _fail(path, "suppressions must be a list")
    for i, item in enumerate(raw_supp):
        where = f"{path} suppressions[{i}]"
        if not isinstance(item, dict):
            _fail(where, "suppression must be a mapping")
        non_str_s = [k for k in item if not isinstance(k, str)]
        if non_str_s:
            _fail(where, f"suppression keys must be strings, got {non_str_s!r}")
        unknown_s = sorted(set(item) - _SUPPRESSION_KEYS)
        if unknown_s:
            _fail(where, f"unknown key(s): {', '.join(unknown_s)}")
        for key in ("rule", "path", "reason", "expires"):
            if key not in item:
                _fail(where, f"missing required key {key!r}")
        _check_rule_id(where, item["rule"], known_rule_ids)
        if not isinstance(item["path"], str) or not item["path"]:
            _fail(where, "path must be a non-empty string")
        if not isinstance(item["reason"], str) or not item["reason"].strip():
            _fail(where, "reason is required and must be non-empty")
        expires = item["expires"]
        if isinstance(expires, _dt.datetime):
            expires = expires.date()
        if isinstance(expires, str):
            try:
                expires = _dt.date.fromisoformat(expires)
            except ValueError:
                _fail(where, f"expires must be a YYYY-MM-DD date, got {expires!r}")
        if not isinstance(expires, _dt.date):
            _fail(where, f"expires must be a YYYY-MM-DD date, got {expires!r}")
        fingerprint = item.get("fingerprint", "")
        if not isinstance(fingerprint, str):
            _fail(where, "fingerprint must be a string")
        suppressions.append(
            Suppression(
                rule=item["rule"], path=item["path"], reason=item["reason"],
                expires=expires, fingerprint=fingerprint,
            )
        )

    baseline = data.get("baseline")
    if baseline is not None and not isinstance(baseline, str):
        _fail(path, f"baseline must be a string path, got {baseline!r}")

    return Config(
        version=1, fail_on=fail_on, severity=severity, disable=disable,
        enable=enable, include=include, exclude=exclude,
        suppressions=tuple(suppressions), baseline=baseline, source_path=path,
    )


def load_config_file(path: str | Path, known_rule_ids=None) -> Config:
    """Load and strictly validate a config file."""
    path = Path(path)
    if not path.is_file():
        raise ConfigError(f"{path}: config file not found")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"{path}: cannot read config file: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    return parse_config_dict(data, str(path), known_rule_ids)


def discover_config(scan_root: str | Path) -> str | None:
    """Find ``actionguardian.yml`` / ``.actionguardian.yml`` in ``scan_root``.

    Returns the path, or None if neither exists. It is an error if both exist.
    """
    root = Path(scan_root)
    plain = root / "actionguardian.yml"
    dotted = root / ".actionguardian.yml"
    if plain.is_file() and dotted.is_file():
        raise ConfigError(
            f"{root}: both actionguardian.yml and .actionguardian.yml exist; "
            "keep only one (ambiguity is an error, not a silent pick)"
        )
    if plain.is_file():
        return str(plain)
    if dotted.is_file():
        return str(dotted)
    return None


def find_config_for_paths(paths: list[str]) -> str | None:
    """Discover a config file for a scan.

    Per ARCHITECTURE.md §4.3, discovery looks in the *scan root* — the
    current working directory (the repo root when run in a repo). It does
    NOT search inside scanned subdirectories: ``.github/workflows/`` itself
    contains a workflow file named ``actionguardian.yml`` (the dogfood
    workflow), and treating that workflow as a config file would be wrong.
    Use ``--config`` to point at a config file elsewhere.
    """
    return discover_config(Path.cwd())
