"""Localhost ground-truth harness: end-to-end probe and guard against a real
TLS 1.3 server with a self-signed fixture certificate.

This is the evaluation the research plan calls for: a local server whose
behaviour is exercised through the real raw-socket wire path (hand-built
ClientHello, ServerHello/HelloRetryRequest parsing), with the verdict
asserted against the observed wire outcomes, the authentication
classification path exercised end-to-end via --no-chain-verify (the fixture
certificate is self-signed, so this is exactly the mode the flag exists
for), and the guard proven to detect a simulated downgrade. Everything runs
on 127.0.0.1; no external network is touched. The test skips itself when the
environment cannot generate a fixture certificate or serve TLS 1.3.

Ground truth note: the host TLS stack determines whether hybrid groups are
offered by the fixture server, so the harness asserts (a) the invariant that
holds for every TLS 1.3-capable stack (a classical-only offer is accepted
with a classical group) and (b) that the verdict exactly matches what the
observed wire outcomes imply via the documented verdict rules.

Downgrade-simulation note: neither the Python standard library nor the
openssl CLI can currently stand up a genuinely PQ-*enforcing* TLS 1.3
server, so the downgrade is simulated by editing the stored baseline to
claim ENFORCED-PQ (see README, "Deviations from the research brief"). The
guard's rank-diff regression path is fully exercised over the real wire
path.
"""

from __future__ import annotations

import http.server
import json
import socket
import ssl
import subprocess
import threading

import pytest

from pqposture import cli


def _make_cert(tmp_path):
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    try:
        result = subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(key), "-out", str(cert),
                "-days", "1", "-nodes", "-subj", "/CN=localhost",
            ],
            capture_output=True,
            timeout=60,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pytest.skip("openssl binary not available for fixture-certificate generation")
    if result.returncode != 0:
        pytest.skip(
            "fixture-certificate generation failed: "
            f"{result.stderr.decode(errors='replace')!r}"
        )
    return str(cert), str(key)


class _QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # aborted probe connections are expected and not interesting


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_error(404)


@pytest.fixture()
def tls_server(tmp_path):
    cert, key = _make_cert(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server = _QuietServer(("127.0.0.1", 0), _Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def _serves_tls13(port: int) -> bool:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with context.wrap_socket(raw) as tls:
                return tls.version() == "TLSv1.3"
    except OSError:
        return False


def test_ground_truth_server_probe_and_guard(tmp_path, tls_server):
    if not _serves_tls13(tls_server):
        pytest.skip("environment cannot serve TLS 1.3 on loopback")
    target = f"127.0.0.1:{tls_server}"
    baseline_path = tmp_path / "baseline.json"
    report_path = tmp_path / "report.json"

    # 1. Record the live posture through the real wire path. The fixture
    #    certificate is self-signed, so chain validation is deliberately
    #    disabled: --no-chain-verify is the explicit classification mode for
    #    exactly this kind of endpoint, and the report must record that.
    rc = cli.main([
        "probe", target, "--no-chain-verify",
        "--baseline-out", str(baseline_path),
        "--json", str(report_path),
        "--timeout", "5",
    ])
    assert rc == 0
    report = json.loads(report_path.read_text())
    entry = report["targets"][0]
    assert entry["target"] == target

    # 2. Wire-level ground truth: a TLS 1.3 server always accepts a
    #    classical-only offer, and the group is read from wire bytes.
    probes = entry["key_exchange"]["probes"]
    assert probes["classical_only"]["accepted"] is True
    assert probes["classical_only"]["negotiated_group"]["category"] == "classical"

    # 3. Authentication classification exercised end-to-end: the fixture
    #    certificate is RSA-signed, so the presented chain must classify as
    #    CLASSICAL-SIGNED with an RSA-family OID and IR 8547 deadlines.
    auth = entry["authentication"]
    assert auth["verdict"] == "CLASSICAL-SIGNED"
    assert auth["chain_validated"] is False
    assert auth["signature_oid"].startswith("1.2.840.113549.1.1.")  # RSA family
    assert auth["signature"]["category"] == "classical"
    assert auth["signature"]["nist_ir_8547"] == {
        "deprecated_after": 2030,
        "disallowed_after": 2035,
    }

    # 4. The verdict must match exactly what the observed outcomes imply.
    if probes["hybrid_only"]["accepted"]:
        assert entry["verdict"] in ("PREFERRED-PQ", "ENFORCED-PQ")
    else:
        assert entry["verdict"] == "CLASSICAL-ONLY"

    # 5. The default offer negotiated a classified group, classical or hybrid
    #    depending on the host stack's group support, never unknown.
    default_kex = entry["key_exchange"]["default_negotiated"]
    assert default_kex is not None
    assert default_kex["category"] in ("classical", "hybrid")
    if default_kex["category"] == "classical":
        assert default_kex["nist_ir_8547"] == {
            "deprecated_after": 2030,
            "disallowed_after": 2035,
        }

    # 6. Guard passes against the posture just recorded (same flags so the
    #    auth dimension is comparable).
    assert cli.main([
        "guard", "--baseline", str(baseline_path),
        "--no-chain-verify", "--timeout", "5",
    ]) == 0

    # 7. Simulate a downgrade of the endpoint (the baseline now claims PQ
    #    enforcement the live server does not meet) and require guard to
    #    fail with exit code 1. This is safe on every host stack: the live
    #    verdict can never be ENFORCED-PQ here because the classical-only
    #    offer is always accepted.
    baseline = json.loads(baseline_path.read_text())
    baseline["targets"][target]["verdict"] = "ENFORCED-PQ"
    baseline_path.write_text(json.dumps(baseline))
    assert cli.main([
        "guard", "--baseline", str(baseline_path),
        "--no-chain-verify", "--timeout", "5",
    ]) == 1
