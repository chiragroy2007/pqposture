"""Verdict tests: offer-matrix outcome combinations must map onto the exact
downgrade-surface vocabulary, and variance must lower confidence."""

import pytest

from pqposture.probe import ProbeSummary
from pqposture.verdict import compute_verdict


def _summary(kind: str, group: int | None = None, variance: bool = False) -> ProbeSummary:
    if kind == "accept":
        return ProbeSummary(True, group, None, "server selected group", variance)
    if kind == "reject":
        return ProbeSummary(False, None, 40, "fatal alert: handshake_failure", variance)
    return ProbeSummary(False, None, None, "timed out", variance)


def probes(
    classical: str = "accept",
    hybrid: str = "reject",
    pure: str = "reject",
    default: str = "accept",
    variance: bool = False,
) -> dict:
    return {
        "classical_only": _summary(classical, 29, variance),
        "hybrid_only": _summary(hybrid, 4588, variance),
        "pure_pq_only": _summary(pure, 4589, variance),
        "default": _summary(default, 4588, variance),
    }


def test_enforced_pq_when_classical_offer_is_refused():
    verdict, confidence = compute_verdict(probes(classical="reject", hybrid="accept"))
    assert verdict == "ENFORCED-PQ"
    assert confidence == "HIGH"


def test_enforced_pq_via_pure_pq_acceptance():
    verdict, _ = compute_verdict(probes(classical="reject", pure="accept"))
    assert verdict == "ENFORCED-PQ"


def test_preferred_pq_when_hybrid_accepted_but_classical_fallback_exists():
    verdict, confidence = compute_verdict(probes(classical="accept", hybrid="accept"))
    assert verdict == "PREFERRED-PQ"
    assert confidence == "HIGH"


def test_classical_only_when_hybrid_is_refused():
    verdict, confidence = compute_verdict(probes(classical="accept", hybrid="reject"))
    assert verdict == "CLASSICAL-ONLY"
    assert confidence == "HIGH"


def test_pq_unavailable_when_no_offer_is_accepted():
    verdict, _ = compute_verdict(probes(classical="reject", hybrid="reject", pure="reject", default="reject"))
    assert verdict == "PQ-UNAVAILABLE"


def test_unreachable_when_every_probe_errors():
    verdict, confidence = compute_verdict(
        probes(classical="error", hybrid="error", pure="error", default="error")
    )
    assert verdict == "UNREACHABLE"
    assert confidence == "LOW"


def test_inconclusive_when_decisive_probe_network_errors():
    """A classical-probe network error while other probes responded must not
    be labeled UNREACHABLE (the server clearly responded); it is
    INCONCLUSIVE, which the guard still treats as a failure (fail-safe)."""
    verdict, confidence = compute_verdict(probes(classical="error", hybrid="accept"))
    assert verdict == "INCONCLUSIVE"
    assert confidence == "LOW"


def test_inconclusive_when_matrix_is_inconsistent():
    """Every single-group offer refused yet the full default offer accepted:
    the matrix contradicts itself, so PQ-UNAVAILABLE ("no offered group
    accepted at all") would contradict the default probe's evidence."""
    verdict, _ = compute_verdict(
        probes(classical="reject", hybrid="reject", pure="reject", default="accept")
    )
    assert verdict == "INCONCLUSIVE"


def test_inconclusive_hybrid_lowers_confidence_but_keeps_finding():
    verdict, confidence = compute_verdict(probes(classical="accept", hybrid="error"))
    assert verdict == "CLASSICAL-ONLY"
    assert confidence == "LOW"


def test_variance_across_repeats_lowers_confidence():
    verdict, confidence = compute_verdict(
        probes(classical="accept", hybrid="accept", variance=True)
    )
    assert verdict == "PREFERRED-PQ"
    assert confidence == "LOW"


def test_missing_probe_key_is_a_programming_error():
    with pytest.raises(KeyError):
        compute_verdict({"classical_only": _summary("accept")})
