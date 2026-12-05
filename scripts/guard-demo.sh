#!/usr/bin/env bash
#
# pqposture end-to-end guard demo.
#
# Starts a local TLS 1.3 server on 127.0.0.1, records a posture baseline with
# `probe`, shows `guard` passing against the untampered baseline, simulates a
# downgrade of the endpoint, and proves `guard` exits nonzero (exit code 1).
#
# Downgrade-simulation note: neither the Python standard library nor the
# openssl CLI can currently stand up a genuinely PQ-*enforcing* TLS 1.3
# server as a fixture, so the downgrade is simulated by editing the stored
# baseline to claim ENFORCED-PQ (see README, "Deviations from the research
# brief"). The guard's rank-diff regression path is fully exercised over the
# real wire path. The fixture certificate is self-signed, so --no-chain-verify
# (the explicit classification mode for such endpoints) is used throughout.
#
# This is the CI guard demonstration referenced in the README. It lives as a
# portable script (rather than a committed workflow file) so it runs from any
# CI system; the README documents the equivalent GitHub Actions workflow.
#
# Requirements: python3 with pqposture installed (pip install -e .) and an
# openssl binary for fixture-certificate generation. No external network.
#
# Usage: bash scripts/guard-demo.sh

set -euo pipefail
cd "$(dirname "$0")/.."

command -v openssl >/dev/null 2>&1 || { echo "openssl binary is required" >&2; exit 1; }
command -v pqposture >/dev/null 2>&1 || {
    echo "pqposture must be installed (pip install -e .)" >&2
    exit 1
}

WORK="$(mktemp -d)"
SERVER_PID=""
cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -keyout "$WORK/key.pem" -out "$WORK/cert.pem" \
    -days 1 -nodes -subj "/CN=localhost" >/dev/null 2>&1

# Pick a free loopback port to avoid collisions on shared CI runners.
PORT="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"

cat > "$WORK/server.py" <<'PY'
import http.server
import ssl
import sys

port, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3]


class Quiet(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # aborted probe connections are expected


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_error(404)


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
httpd = Quiet(("127.0.0.1", port), Handler)
httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
PY

python3 "$WORK/server.py" "$PORT" "$WORK/cert.pem" "$WORK/key.pem" >/dev/null 2>&1 &
SERVER_PID=$!

TARGET="127.0.0.1:$PORT"
for _ in $(seq 1 50); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
        exec 3>&- 3<&-
        break
    fi
    sleep 0.2
done

echo "== Recording posture baseline for $TARGET =="
pqposture probe "$TARGET" --no-chain-verify --baseline-out "$WORK/baseline.json" --timeout 5

echo "== Guard against the untampered baseline (must pass) =="
pqposture guard --baseline "$WORK/baseline.json" --no-chain-verify --timeout 5

echo "== Simulating a downgrade of the endpoint =="
python3 - "$WORK/baseline.json" "$TARGET" <<'PY'
import json
import sys

path, target = sys.argv[1], sys.argv[2]
with open(path) as fh:
    baseline = json.load(fh)
# The baseline now claims the endpoint enforces PQ key exchange, which the
# live (classical-accepting) server does not meet. See the header comment for
# why the downgrade is simulated on the baseline side.
baseline["targets"][target]["verdict"] = "ENFORCED-PQ"
with open(path, "w") as fh:
    json.dump(baseline, fh)
print(f"baseline now claims ENFORCED-PQ for {target}")
PY

echo "== Guard must detect the regression and exit 1 =="
set +e
pqposture guard --baseline "$WORK/baseline.json" --no-chain-verify --timeout 5
rc=$?
set -e
if [ "$rc" -ne 1 ]; then
    echo "guard exited $rc, expected 1 (posture regression)" >&2
    exit 1
fi
echo "OK: guard detected the simulated downgrade and exited 1."
