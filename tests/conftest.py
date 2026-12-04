"""Shared test helpers."""
from __future__ import annotations

import pathlib

import pytest

from actionguardian.engine import scan_paths, scan_text

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "workflows"


def fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def scan_fixture(name: str):
    return scan_text(fixture_text(name), path=f".github/workflows/{name}")


def rule_findings(result, rule_id: str):
    return [f for f in result.findings if f.rule_id == rule_id]


def marker_line(text: str, marker: str) -> int:
    for i, line in enumerate(text.splitlines(), start=1):
        if marker in line:
            return i
    raise AssertionError(f"marker {marker!r} not found in fixture")
