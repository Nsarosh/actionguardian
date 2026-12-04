"""Stable finding fingerprints (ARCHITECTURE.md §3.4).

``fingerprint = sha256("{path}\\0{rule_id}\\0{logical_location}\\0{evidence_key}")``.
The logical location is structural (``jobs.build.steps[2].run``), not a line
number, so the fingerprint survives unrelated line moves; the evidence key is
the normalized evidence, so a *changed* finding gets a new fingerprint.
"""
from __future__ import annotations

import hashlib


def compute_fingerprint(path: str, rule_id: str, logical_location: str, evidence_key: str) -> str:
    material = "\0".join([path, rule_id, logical_location, evidence_key])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def display_fingerprint(full: str) -> str:
    """16-hex display form of a full fingerprint."""
    return full[:16]
