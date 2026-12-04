"""Rule framework (ARCHITECTURE.md §4): the ``Rule`` contract, metadata,
and :class:`RuleContext`. Rules are independent, read the workflow model
(+ the shared taint graph if they asked for one), and yield findings. The
engine runs them in registry order (sorted by rule ID) for determinism.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Iterable

from actionguardian.config import ResolvedConfig
from actionguardian.findings import Confidence, Evidence, Finding, Severity
from actionguardian.model import SourceRange, Workflow
from actionguardian.taint import TaintGraph


@dataclass(frozen=True)
class RuleMetadata:
    id: str  # "AG007"
    name: str  # "script-injection"
    title: str
    default_severity: Severity
    description: str
    references: tuple[str, ...]
    needs_taint: bool = False
    categories: tuple[str, ...] = ()


class Rule(ABC):
    metadata: RuleMetadata

    @abstractmethod
    def check(self, ctx: "RuleContext") -> Iterable[Finding]:
        ...

    @property
    def id(self) -> str:
        return self.metadata.id


@dataclass
class RuleContext:
    workflow: Workflow
    config: ResolvedConfig
    taint: TaintGraph | None = None

    def severity_for(self, rule: Rule) -> Severity:
        # S3's ResolvedConfig returns severity as a lowercase string.
        raw = self.config.severity_for(rule.metadata.id, rule.metadata.default_severity.value)
        return Severity.from_str(raw) if isinstance(raw, str) else raw

    def make_finding(self, rule: Rule, *, title: str, severity: Severity | None,
                     confidence: Confidence, location: SourceRange,
                     evidence: list[Evidence], explanation: str, why_it_matters: str,
                     remediation: str, secure_example: str,
                     logical_location: str, evidence_key: str,
                     assumptions: tuple[str, ...] = (), fixable: bool = False,
                     suggested_fix: str = "") -> Finding:
        """Build a Finding; the engine fills in the fingerprint."""
        return Finding(
            rule_id=rule.metadata.id, rule_name=rule.metadata.name,
            title=title,
            severity=severity if severity is not None else self.severity_for(rule),
            confidence=confidence, path=self.workflow.path, location=location,
            evidence=tuple(evidence), explanation=explanation,
            why_it_matters=why_it_matters, remediation=remediation,
            secure_example=secure_example, references=rule.metadata.references,
            assumptions=assumptions, fixable=fixable, suggested_fix=suggested_fix,
            logical_location=logical_location,
        )

    def evidence(self, kind: str, text: str, location: SourceRange, note: str = "") -> Evidence:
        return Evidence(kind=kind, text=text, location=location, note=note)
