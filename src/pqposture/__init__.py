"""pqposture: live post-quantum TLS posture prober and downgrade-surface guard.

pqposture probes live TLS 1.3 endpoints with a controlled offer matrix
(classical-only, hybrid-only, pure-PQ-only, default), reads the negotiated
key-exchange group from raw wire bytes, classifies it from IANA codepoints
and certificate signature OIDs, annotates classical components with NIST IR
8547 deadlines, and guards a recorded posture baseline in CI.
"""

from .classifier import (
    TABLE_VERSION,
    Category,
    GroupEntry,
    SignatureEntry,
    UnknownIdentifierError,
)
from .probe import AuthResult, ProbeSummary, probe_auth, run_matrix
from .report import build_report, diff_baseline
from .verdict import TargetPosture, assess_target, compute_verdict

__version__ = "0.2.0"

__all__ = [
    "TABLE_VERSION",
    "AuthResult",
    "Category",
    "GroupEntry",
    "ProbeSummary",
    "SignatureEntry",
    "TargetPosture",
    "UnknownIdentifierError",
    "__version__",
    "assess_target",
    "build_report",
    "compute_verdict",
    "diff_baseline",
    "probe_auth",
    "run_matrix",
]
