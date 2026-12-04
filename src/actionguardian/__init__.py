"""ActionGuardian — security intelligence for GitHub Actions.

Offline, read-only, deterministic static analysis of workflow files.
Public library API: :func:`actionguardian.engine.scan_paths` and
:func:`actionguardian.engine.scan_text`.
"""

__version__ = "0.1.0"

from actionguardian.findings import Confidence, Evidence, Finding, Severity

__all__ = ["__version__", "Confidence", "Evidence", "Finding", "Severity"]
