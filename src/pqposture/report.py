"""Human/JSON/baseline reporting and the CI guard diff.

Implements the baseline-record + CI-guard workflow requested by operators
(Rekenraam issue #122: "record and guard the post-quantum TLS posture").
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .classifier import (
    NIST_IR_8547,
    TABLE_VERSION,
    UnknownIdentifierError,
    classify_group,
    classify_signature_oid,
    group_to_dict,
    signature_to_dict,
)
from .verdict import (
    AUTH_RANK,
    CATEGORY_RANK,
    VERDICT_RANK,
    TargetPosture,
)

SCHEMA_VERSION = 1


class BaselineError(ValueError):
    """A posture baseline file is missing, malformed, or of the wrong shape."""


def _unknown_group(codepoint: int) -> dict:
    return {
        "codepoint": codepoint,
        "name": None,
        "category": "unknown",
        "note": "codepoint not in classification table",
    }


def target_to_dict(p: TargetPosture) -> dict:
    probes: dict[str, dict] = {}
    for name, s in p.probes.items():
        d = {
            "accepted": s.accepted,
            "alert": s.alert,
            "detail": s.detail,
            "variance": s.variance,
        }
        if s.negotiated_group is None:
            d["negotiated_group"] = None
        else:
            try:
                d["negotiated_group"] = group_to_dict(classify_group(s.negotiated_group))
            except UnknownIdentifierError:
                d["negotiated_group"] = _unknown_group(s.negotiated_group)
        probes[name] = d

    if p.default_group is not None:
        default = group_to_dict(p.default_group)
    elif p.default_group_unknown is not None:
        default = _unknown_group(p.default_group_unknown)
    else:
        default = None

    auth: dict = {
        "verdict": p.auth.verdict,
        "signature_oid": p.auth.signature_oid,
        "signature_name": p.auth.signature_name,
        "detail": p.auth.detail,
        "chain_validated": p.auth.chain_validated,
    }
    if p.auth.signature_oid:
        try:
            auth["signature"] = signature_to_dict(
                classify_signature_oid(p.auth.signature_oid)
            )
        except UnknownIdentifierError:
            pass

    return {
        "target": p.name,
        "verdict": p.verdict,
        "confidence": p.confidence,
        "key_exchange": {"probes": probes, "default_negotiated": default},
        "authentication": auth,
    }


def build_report(postures: list[TargetPosture]) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "classifier_table_version": TABLE_VERSION,
        "nist_ir_8547": dict(NIST_IR_8547),
        "targets": [target_to_dict(p) for p in postures],
    }


def _deadline_notes(target: dict) -> list[str]:
    notes: list[str] = []
    kex = target["key_exchange"]["default_negotiated"]
    if kex and kex.get("category") == "classical":
        notes.append(
            f"NIST IR 8547: {kex['name']} is quantum-vulnerable -- "
            f"deprecated after 2030, disallowed after 2035"
        )
    sig = target["authentication"].get("signature")
    if sig and sig.get("category") == "classical":
        notes.append(
            f"NIST IR 8547: certificate signed with {sig['name']} is "
            f"quantum-vulnerable -- deprecated after 2030, disallowed after 2035"
        )
    if sig and sig.get("category") == "hybrid":
        notes.append(
            f"NIST IR 8547: composite signature {sig['name']} includes a "
            f"quantum-vulnerable classical component -- deprecated after "
            f"2030, disallowed after 2035"
        )
    return notes


def render_table(report: dict) -> str:
    header = (
        f"{'TARGET':<40} {'VERDICT':<16} {'DEFAULT KEX':<34} "
        f"{'AUTH':<17} {'CONF':<5}"
    )
    lines = [header, "-" * len(header)]
    for t in report["targets"]:
        kex = t["key_exchange"]["default_negotiated"]
        if kex and kex.get("name"):
            kex_str = f"{kex['name']} ({kex['category']})"
        else:
            kex_str = "n/a"
        lines.append(
            f"{t['target']:<40} {t['verdict']:<16} {kex_str:<34} "
            f"{t['authentication']['verdict']:<17} {t['confidence']:<5}"
        )
        for note in _deadline_notes(t):
            lines.append(f"    {note}")
    return "\n".join(lines)


def _write_json(path: str, data: dict) -> None:
    Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def write_json(report: dict, path: str) -> None:
    _write_json(path, report)


def write_baseline(report: dict, path: str) -> None:
    """Write the compact, guard-comparable posture baseline."""
    baseline = {
        "schema_version": SCHEMA_VERSION,
        "classifier_table_version": report["classifier_table_version"],
        "recorded_utc": report["generated_utc"],
        "targets": {},
    }
    for t in report["targets"]:
        kex = t["key_exchange"]["default_negotiated"]
        baseline["targets"][t["target"]] = {
            "verdict": t["verdict"],
            "auth": t["authentication"]["verdict"],
            "default_group_category": kex.get("category") if kex else None,
        }
    _write_json(path, baseline)


def load_baseline(path: str) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BaselineError(f"baseline {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("targets"), dict):
        raise BaselineError(
            f"baseline {path} must be a JSON object with a 'targets' mapping "
            f"(write one with `pqposture probe --baseline-out FILE`)"
        )
    return data


def diff_baseline(baseline: dict, live: dict) -> list[dict]:
    """Diff a stored baseline against a live report; return regressions.

    A regression is any posture movement *away* from post-quantum security:
    verdict rank drop, authentication downgrade, or the default offer
    negotiating a weaker-group category than at baseline time. Improvements
    and newly-seen targets are not regressions. Unreachable and INCONCLUSIVE
    live targets rank below everything, so they fail the guard (fail-safe).
    """
    live_by_name = {t["target"]: t for t in live["targets"]}
    regressions: list[dict] = []
    for name, base in baseline["targets"].items():
        cur = live_by_name.get(name)
        if cur is None:
            regressions.append({
                "target": name,
                "kind": "target-missing",
                "detail": "baseline target absent from live posture",
            })
            continue
        base_verdict = base.get("verdict")
        cur_verdict = cur["verdict"]
        if VERDICT_RANK.get(cur_verdict, -1) < VERDICT_RANK.get(base_verdict, -1):
            regressions.append({
                "target": name,
                "kind": "verdict-downgrade",
                "detail": f"{base_verdict} -> {cur_verdict}",
            })
        base_auth = base.get("auth")
        cur_auth = cur["authentication"]["verdict"]
        if AUTH_RANK.get(cur_auth, -1) < AUTH_RANK.get(base_auth, -1):
            regressions.append({
                "target": name,
                "kind": "auth-downgrade",
                "detail": f"{base_auth} -> {cur_auth}",
            })
        base_cat = base.get("default_group_category")
        cur_kex = cur["key_exchange"]["default_negotiated"]
        cur_cat = cur_kex.get("category") if cur_kex else None
        if (
            base_cat is not None
            and cur_cat is not None
            and CATEGORY_RANK.get(cur_cat, 0) < CATEGORY_RANK.get(base_cat, 0)
        ):
            regressions.append({
                "target": name,
                "kind": "kex-downgrade",
                "detail": f"default offer negotiated {base_cat} at baseline, now {cur_cat}",
            })
    return regressions
