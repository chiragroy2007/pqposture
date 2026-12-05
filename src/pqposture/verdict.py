"""Downgrade-surface verdicts and per-target posture assembly.

The verdict vocabulary is the defensible novelty: no supplied repository or
issue in the research brief indicates anything like it exists in this
ecosystem.

* ENFORCED-PQ      -- the endpoint rejects classical-only offers; an active
                      on-path attacker cannot force classical key exchange.
* PREFERRED-PQ     -- hybrid is accepted when offered, but a classical
                      fallback exists, so an active attacker can downgrade.
* CLASSICAL-ONLY   -- classical accepted, hybrid rejected: full downgrade
                      surface today.
* PQ-UNAVAILABLE   -- no offered group accepted at all (all TLS alerts).
* INCONCLUSIVE     -- the offer matrix was inconsistent (e.g. every
                      single-group offer refused yet the full default offer
                      accepted) or a decisive probe network-errored while
                      other probes responded. The posture is unknown; the
                      guard treats INCONCLUSIVE as a regression (fail-safe).
* UNREACHABLE      -- network-level failure on every probe.
"""

from __future__ import annotations

from dataclasses import dataclass

from .classifier import GroupEntry, UnknownIdentifierError, classify_group
from .probe import AuthResult, ProbeSummary, probe_auth, run_matrix

VERDICT_RANK = {
    "ENFORCED-PQ": 3,
    "PREFERRED-PQ": 2,
    "CLASSICAL-ONLY": 1,
    "PQ-UNAVAILABLE": 0,
    "INCONCLUSIVE": -1,
    "UNREACHABLE": -1,
}

AUTH_RANK = {
    "PQ-SIGNED": 2,
    "COMPOSITE-SIGNED": 1,
    "CLASSICAL-SIGNED": 0,
    "UNVERIFIED": -1,
}

CATEGORY_RANK = {"pure-pq": 3, "hybrid": 2, "classical": 1}


def _confidence(probes: dict[str, ProbeSummary]) -> str:
    if any(p.variance for p in probes.values()):
        return "LOW"
    return "HIGH"


def compute_verdict(
    probes: dict[str, ProbeSummary],
) -> tuple[str, str]:
    """Compute the (verdict, confidence) for one offer-matrix result."""
    classical = probes["classical_only"]
    hybrid = probes["hybrid_only"]
    pure = probes["pure_pq_only"]
    default = probes["default"]
    responded = [p for p in probes.values() if p.accepted or p.alert is not None]
    if not responded:
        return "UNREACHABLE", "LOW"
    if classical.accepted:
        if hybrid.accepted:
            return "PREFERRED-PQ", _confidence(probes)
        if hybrid.alert is not None:
            return "CLASSICAL-ONLY", _confidence(probes)
        # Hybrid probe inconclusive (network error) but the server speaks
        # classical: report the finding with reduced confidence.
        return "CLASSICAL-ONLY", "LOW"
    if classical.alert is not None:
        # The server actively refused every offered classical group.
        if hybrid.accepted or pure.accepted:
            return "ENFORCED-PQ", _confidence(probes)
        if default.accepted:
            # Inconsistent matrix: every single-group offer was refused yet
            # the full default offer was accepted. Do not claim
            # PQ-UNAVAILABLE against the default probe's own evidence.
            return "INCONCLUSIVE", "LOW"
        return "PQ-UNAVAILABLE", _confidence(probes)
    # The classical probe network-errored while other probes responded; the
    # decisive cell is missing, so the posture is unknown. INCONCLUSIVE (not
    # UNREACHABLE, which is reserved for total network failure) and the
    # guard still fails on it (fail-safe).
    return "INCONCLUSIVE", "LOW"


@dataclass
class TargetPosture:
    """Everything pqposture knows about one endpoint's PQ posture."""

    name: str
    host: str
    port: int
    verdict: str
    confidence: str
    probes: dict[str, ProbeSummary]
    auth: AuthResult
    default_group: GroupEntry | None
    default_group_unknown: int | None  # negotiated codepoint missing from the table


def assess_target(
    host: str,
    port: int,
    timeout: float = 10.0,
    repeats: int = 1,
    verify_chain: bool = True,
) -> TargetPosture:
    """Run the offer matrix and authentication probe for one endpoint."""
    probes = run_matrix(host, port, timeout, repeats)
    verdict, confidence = compute_verdict(probes)
    auth = probe_auth(host, port, timeout, verify_chain=verify_chain)
    codepoint = probes["default"].negotiated_group
    entry: GroupEntry | None = None
    unknown: int | None = None
    if codepoint is not None:
        try:
            entry = classify_group(codepoint)
        except UnknownIdentifierError:
            unknown = codepoint
    return TargetPosture(
        name=f"{host}:{port}",
        host=host,
        port=port,
        verdict=verdict,
        confidence=confidence,
        probes=probes,
        auth=auth,
        default_group=entry,
        default_group_unknown=unknown,
    )
