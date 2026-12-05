"""CLI tests with fully mocked probes (no network): exit-code semantics for
probe and guard, target parsing, the minimal-YAML/JSON target loader, and
flag forwarding."""

import json

import pytest

from pqposture import cli
from pqposture.classifier import GROUPS, X25519
from pqposture.probe import AuthResult
from pqposture.verdict import TargetPosture


def make_posture(verdict="CLASSICAL-ONLY", auth="CLASSICAL-SIGNED") -> TargetPosture:
    return TargetPosture(
        name="example.test:443",
        host="example.test",
        port=443,
        verdict=verdict,
        confidence="HIGH",
        probes={},
        auth=AuthResult(auth, "1.2.840.113549.1.1.11", "sha256WithRSAEncryption", "test"),
        default_group=GROUPS[X25519],
        default_group_unknown=None,
    )


def write_baseline(tmp_path, verdict="PREFERRED-PQ", auth="CLASSICAL-SIGNED", category="hybrid"):
    data = {
        "schema_version": 1,
        "targets": {
            "example.test:443": {
                "verdict": verdict,
                "auth": auth,
                "default_group_category": category,
            }
        },
    }
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(data))
    return str(path)


def test_guard_exits_nonzero_on_regression(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "assess_target", lambda host, port, **kw: make_posture())
    rc = cli.main(["guard", "--baseline", write_baseline(tmp_path)])
    assert rc == 1


def test_guard_exits_zero_when_posture_matches(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "assess_target", lambda host, port, **kw: make_posture())
    rc = cli.main(
        ["guard", "--baseline", write_baseline(tmp_path, verdict="CLASSICAL-ONLY", category="classical")]
    )
    assert rc == 0


def test_probe_writes_json_report_and_baseline(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "assess_target", lambda host, port, **kw: make_posture())
    report_path = tmp_path / "report.json"
    baseline_path = tmp_path / "baseline.json"
    rc = cli.main(
        [
            "probe", "example.test:443",
            "--json", str(report_path),
            "--baseline-out", str(baseline_path),
        ]
    )
    assert rc == 0
    report = json.loads(report_path.read_text())
    assert report["schema_version"] == 1
    assert report["targets"][0]["verdict"] == "CLASSICAL-ONLY"
    assert report["targets"][0]["authentication"]["verdict"] == "CLASSICAL-SIGNED"
    baseline = json.loads(baseline_path.read_text())
    assert baseline["targets"]["example.test:443"]["verdict"] == "CLASSICAL-ONLY"


def test_probe_reports_classical_deadlines_in_json(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "assess_target", lambda host, port, **kw: make_posture())
    report_path = tmp_path / "report.json"
    cli.main(["probe", "example.test:443", "--json", str(report_path)])
    target = json.loads(report_path.read_text())["targets"][0]
    assert target["key_exchange"]["default_negotiated"]["nist_ir_8547"] == {
        "deprecated_after": 2030,
        "disallowed_after": 2035,
    }
    assert target["authentication"]["signature"]["nist_ir_8547"]


def test_probe_requires_targets(monkeypatch):
    rc = cli.main(["probe"])
    assert rc == 3


def test_probe_rejects_bad_port(monkeypatch):
    rc = cli.main(["probe", "example.test:0"])
    assert rc == 3


def test_guard_rejects_missing_baseline_file(tmp_path, monkeypatch):
    rc = cli.main(["guard", "--baseline", str(tmp_path / "nope.json")])
    assert rc == 3


def test_probe_defaults_to_chain_verification(monkeypatch):
    captured = {}

    def fake_assess(host, port, **kw):
        captured["verify_chain"] = kw.get("verify_chain")
        return make_posture()

    monkeypatch.setattr(cli, "assess_target", fake_assess)
    assert cli.main(["probe", "example.test:443"]) == 0
    assert captured["verify_chain"] is True


def test_probe_no_chain_verify_flag_is_forwarded(monkeypatch):
    captured = {}

    def fake_assess(host, port, **kw):
        captured["verify_chain"] = kw.get("verify_chain")
        return make_posture()

    monkeypatch.setattr(cli, "assess_target", fake_assess)
    assert cli.main(["probe", "example.test:443", "--no-chain-verify"]) == 0
    assert captured["verify_chain"] is False


def test_guard_no_chain_verify_flag_is_forwarded(tmp_path, monkeypatch):
    captured = {}

    def fake_assess(host, port, **kw):
        captured["verify_chain"] = kw.get("verify_chain")
        return make_posture()

    monkeypatch.setattr(cli, "assess_target", fake_assess)
    assert cli.main([
        "guard", "--baseline", write_baseline(tmp_path, verdict="CLASSICAL-ONLY", category="classical"),
        "--no-chain-verify",
    ]) == 0
    assert captured["verify_chain"] is False


def test_parse_target_forms():
    assert cli.parse_target("example.com") == ("example.com", 443)
    assert cli.parse_target("example.com:8443") == ("example.com", 8443)
    assert cli.parse_target("[2001:db8::1]:443") == ("2001:db8::1", 443)
    with pytest.raises(cli.TargetError):
        cli.parse_target("example.com:notaport")
    with pytest.raises(cli.TargetError):
        cli.parse_target(":443")
    with pytest.raises(cli.TargetError):
        cli.parse_target("example.com:99999")


def test_load_targets_yaml_subset(tmp_path):
    path = tmp_path / "targets.yaml"
    path.write_text(
        "# pqposture targets\n\n- example.com:443\n- mail.example.org:993\n"
    )
    assert cli.load_targets(str(path)) == ["example.com:443", "mail.example.org:993"]


def test_load_targets_rejects_richer_yaml(tmp_path):
    path = tmp_path / "targets.yaml"
    path.write_text("targets:\n  - example.com\n")
    with pytest.raises(cli.TargetError):
        cli.load_targets(str(path))


def test_load_targets_json_list(tmp_path):
    path = tmp_path / "targets.json"
    path.write_text('["example.com:443"]')
    assert cli.load_targets(str(path)) == ["example.com:443"]


def test_list_groups_runs(capsys):
    rc = cli.main(["list-groups"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "classification table: pqposture-classifier-2" in out
    assert "X25519MLKEM768" in out
    assert "hybrid" in out
