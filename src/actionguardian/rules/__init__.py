"""Rule registry (ARCHITECTURE.md §4.2): explicit imports, no filesystem
auto-discovery. Adding a rule = one module + one registry line + one test file.
"""
from __future__ import annotations

from actionguardian.rules.base import Rule
from actionguardian.rules.events import (
    AG012PullRequestTargetCheckout,
    AG013RiskyCombo,
    AG014UntrustedCheckout,
    AG015WorkflowRunArtifact,
)
from actionguardian.rules.execution import (
    AG016CurlPipeShell,
    AG017SelfHostedCache,
    AG018MissingTimeout,
)
from actionguardian.rules.injection import (
    AG007DirectInjection,
    AG008CrossStepTaint,
    AG009GithubScript,
)
from actionguardian.rules.permissions import (
    AG004ExcessivePermissions,
    AG005MissingPermissions,
    AG006PermissionInconsistency,
)
from actionguardian.rules.pinning import (
    AG001UnpinnedTag,
    AG002UnpinnedBranch,
    AG003SuspiciousRef,
)
from actionguardian.rules.secrets import AG010SecretExposed, AG011Exfiltration

_ALL_RULES: tuple[Rule, ...] = (
    AG001UnpinnedTag(),
    AG002UnpinnedBranch(),
    AG003SuspiciousRef(),
    AG004ExcessivePermissions(),
    AG005MissingPermissions(),
    AG006PermissionInconsistency(),
    AG007DirectInjection(),
    AG008CrossStepTaint(),
    AG009GithubScript(),
    AG010SecretExposed(),
    AG011Exfiltration(),
    AG012PullRequestTargetCheckout(),
    AG013RiskyCombo(),
    AG014UntrustedCheckout(),
    AG015WorkflowRunArtifact(),
    AG016CurlPipeShell(),
    AG017SelfHostedCache(),
    AG018MissingTimeout(),
)

REGISTRY: dict[str, Rule] = {rule.metadata.id: rule for rule in _ALL_RULES}

assert len(REGISTRY) == 18, f"registry must hold 18 rules, has {len(REGISTRY)}"
assert sorted(REGISTRY) == [f"AG{i:03d}" for i in range(1, 19)], "rule IDs must be AG001-AG018"

__all__ = ["REGISTRY", "_ALL_RULES"]
