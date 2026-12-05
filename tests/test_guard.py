"""Guard-diff tests: the baseline-vs-live diff must flag exactly the posture
movements that constitute regressions and nothing else."""

from pqposture.report import diff_baseline


def baseline(verdict="PREFERRED-PQ", auth="CLASSICAL-SIGNED", category="hybrid"):
    return {
        "targets": {
            "example.test:443": {
                "verdict": verdict,
                "auth": auth,
                "default_group_category": category,
            }
        }
    }


def live(verdict="PREFERRED-PQ", auth="CLASSICAL-SIGNED", category="hybrid"):
    return {
        "targets": [
            {
                "target": "example.test:443",
                "verdict": verdict,
                "authentication": {"verdict": auth},
                "key_exchange": {"default_negotiated": {"category": category}},
            }
        ]
    }


def kinds(regressions):
    return sorted(r["kind"] for r in regressions)


def test_matching_posture_has_no_regressions():
    assert diff_baseline(baseline(), live()) == []


def test_improvement_is_not_a_regression():
    assert diff_baseline(baseline(verdict="CLASSICAL-ONLY"), live(verdict="ENFORCED-PQ")) == []


def test_verdict_downgrade_is_detected():
    regressions = diff_baseline(baseline(), live(verdict="CLASSICAL-ONLY"))
    assert kinds(regressions) == ["verdict-downgrade"]
    assert regressions[0]["target"] == "example.test:443"
    assert "PREFERRED-PQ -> CLASSICAL-ONLY" in regressions[0]["detail"]


def test_auth_downgrade_is_detected():
    regressions = diff_baseline(
        baseline(auth="PQ-SIGNED"), live(auth="CLASSICAL-SIGNED")
    )
    assert kinds(regressions) == ["auth-downgrade"]


def test_composite_auth_ranks_between_pq_and_classical():
    # COMPOSITE-SIGNED (hybrid signature) sits strictly between PQ-SIGNED and
    # CLASSICAL-SIGNED in the guard's auth ranking.
    assert kinds(diff_baseline(
        baseline(auth="PQ-SIGNED"), live(auth="COMPOSITE-SIGNED")
    )) == ["auth-downgrade"]
    assert kinds(diff_baseline(
        baseline(auth="COMPOSITE-SIGNED"), live(auth="CLASSICAL-SIGNED")
    )) == ["auth-downgrade"]
    assert diff_baseline(
        baseline(auth="COMPOSITE-SIGNED"), live(auth="PQ-SIGNED")
    ) == []


def test_kex_category_downgrade_is_detected():
    regressions = diff_baseline(baseline(), live(category="classical"))
    assert kinds(regressions) == ["kex-downgrade"]


def test_unreachable_live_target_fails_guard_fail_safe():
    regressions = diff_baseline(baseline(), live(verdict="UNREACHABLE"))
    assert kinds(regressions) == ["verdict-downgrade"]


def test_inconclusive_live_target_fails_guard_fail_safe():
    regressions = diff_baseline(baseline(), live(verdict="INCONCLUSIVE"))
    assert kinds(regressions) == ["verdict-downgrade"]


def test_missing_live_target_is_a_regression():
    empty_live = {"targets": []}
    regressions = diff_baseline(baseline(), empty_live)
    assert kinds(regressions) == ["target-missing"]


def test_new_live_target_is_not_a_regression():
    report = live()
    report["targets"].append(
        {
            "target": "new.example.test:443",
            "verdict": "CLASSICAL-ONLY",
            "authentication": {"verdict": "CLASSICAL-SIGNED"},
            "key_exchange": {"default_negotiated": {"category": "classical"}},
        }
    )
    assert diff_baseline(baseline(), report) == []


def test_multiple_regressions_are_all_reported():
    regressions = diff_baseline(
        baseline(verdict="ENFORCED-PQ", auth="PQ-SIGNED", category="hybrid"),
        live(verdict="CLASSICAL-ONLY", auth="CLASSICAL-SIGNED", category="classical"),
    )
    assert kinds(regressions) == ["auth-downgrade", "kex-downgrade", "verdict-downgrade"]
