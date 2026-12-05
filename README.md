# pqposture

**Live post-quantum TLS posture prober and downgrade-surface guard.**

pqposture answers the question operators currently cannot: *is this live
connection actually post-quantum -- and does the endpoint enforce that, or
merely prefer it?* It probes real endpoints with controlled TLS 1.3 offers,
reads the negotiated key-exchange group from raw wire bytes, classifies it
from IANA codepoints and certificate signature OIDs (never name strings),
annotates every classical component with NIST IR 8547 deadlines, and guards
the recorded posture in CI so a silent downgrade fails the build.

## The problem

Post-quantum migration has reached the protocol layer: TLS stacks now expose
distinct classical, hybrid, and pure-PQ key-exchange groups (e.g. X25519MLKEM768
hybrid, opt-in MLKEM768/MLKEM1024, opt-in ML-DSA authentication), and NIST IR
8547 sets hard dates: quantum-vulnerable public-key algorithms are **deprecated
after 2030 and disallowed after 2035**. Yet the ecosystem evidence shows nobody
can verify what a *live* endpoint actually negotiates:

- Operators explicitly ask to "record and guard the post-quantum TLS posture"
  ([Rekenraam #122](https://github.com/Rekenraam/rekenraam/issues/122)).
- nginx's mail component does not log them
  ([nginx #1781](https://github.com/nginx/nginx/issues/1781) asks for exactly
  that), so negotiated TLS parameters must be verified externally for such
  servers.
- An open feature request for namedGroups/supportedGroups control in
  ConnectionSpec ([okhttp #9497](https://github.com/lysine-dev/okhttp/issues/9497))
  shows HTTP clients lack explicit control over offered PQ key-exchange groups.
- Teams want their security docs to "say what is post-quantum"
  ([brev #401](https://github.com/henrikogaard/brev/issues/401)).
- A readiness report's classification of ML-DSA is disputed
  ([certmate #1587](https://github.com/fabriziosalmi/certmate/issues/1587)) --
  which is precisely why pqposture classifies from wire identifiers, not
  display names.
- Existing PQC tooling covers primitives and *static* inventory (CBOM), catalogued
  in [Awesome-PQC-Resources](https://github.com/bro256/Awesome-PQC-Resources) --
  but not live, negotiated-handshake verification of the supplied repositories.

That live-verification gap is what pqposture fills.

## Quickstart

```bash
pip install -e .

# Probe one or more endpoints (host defaults to port 443)
pqposture probe example.com mail.example.org:993

# Endpoints with self-signed or private-CA certificates: classify the
# presented chain's signature algorithm without implying chain validation
pqposture probe internal.example:8443 --no-chain-verify

# Record a versioned baseline
pqposture probe example.com --baseline-out posture.json

# Guard in CI: re-probe and diff against the stored baseline
pqposture guard --baseline posture.json

# Inspect the classification table
pqposture list-groups
```

Targets can also come from a file (`--targets FILE`): a JSON list of
`host[:port]` strings, or a minimal YAML subset -- one `- host:port` item per
line, `#` comments and blank lines allowed:

```yaml
# pqposture targets
- example.com:443
- mail.example.org:993
```

For anything richer than that subset, use the JSON list form
(`["example.com:443", "mail.example.org:993"]`). Machine-readable output:
`--json report.json`.

### Exit codes (documented for CI)

| Command | Code | Meaning |
|---|---|---|
| `probe` | 0 | success |
| `probe` | 2 | one or more targets unreachable |
| `probe`/`guard` | 3 | usage, target-spec, or baseline-file error |
| `guard` | 0 | posture matches baseline; no regressions |
| `guard` | 1 | posture regression detected -- **including** live targets that are unreachable or whose offer matrix came back `INCONCLUSIVE` (fail-safe: unknown posture fails the guard) |

## Method: offer-matrix handshake differencing

A single handshake only shows an endpoint's *best case*. pqposture probes the
same endpoint with controlled offers and differences the results to measure the
policy the server **enforces**:

| Probe | Offer |
|---|---|
| `hybrid_only` | X25519MLKEM768 only |
| `classical_only` | X25519, P-256, P-384 (all classical table groups) |
| `pure_pq_only` | MLKEM768 only |
| `default` | full offer (all table groups) |

Each probe writes a hand-built ClientHello on a raw socket offering a
ccontrolled set of groups with an **empty `key_share` list**, which RFC 8446
permits. The server must then either reply with a HelloRetryRequest whose
`key_share` extension names the group it selected (proof of acceptance), or
abort with a fatal alert (proof of rejection). No key material is generated,
so the identical code path works for classical, hybrid, and pure-PQ groups
without implementing ML-KEM -- and the negotiated group is always read from
**wire bytes**, never from a TLS-stack API surface (which many stacks, per
okhttp #9497, do not expose). The `classical_only` cell offers *all* classical
groups so a server that supports P-256 but not X25519 is still correctly
recognized as classical-accepting.

### Verdict vocabulary

| Verdict | Meaning |
|---|---|
| `ENFORCED-PQ` | classical-only offer rejected; the server *enforces* PQ key exchange |
| `PREFERRED-PQ` | hybrid accepted when offered, but a classical fallback exists |
| `CLASSICAL-ONLY` | classical accepted, hybrid rejected -- full downgrade surface |
| `PQ-UNAVAILABLE` | no offered group accepted at all (all TLS alerts) |
| `INCONCLUSIVE` | the matrix was inconsistent or a decisive probe network-errored; posture unknown, treated as a guard failure (fail-safe) |
| `UNREACHABLE` | network-level failure on every probe |

A separate **authentication verdict** (`PQ-SIGNED` / `COMPOSITE-SIGNED` /
`CLASSICAL-SIGNED` / `UNVERIFIED`) is derived from the peer certificate's
signature-algorithm OID. By default the TLS handshake validates the chain and
hostname against the system trust store; endpoints with self-signed or
private-CA certificates -- the primary CI-guard audience -- should use
`--no-chain-verify`, which reads and classifies the *presented* chain without
implying any chain validation. Every report records which mode was used
(`chain_validated`), and the auth detail string says so explicitly.

### Classification

Classification is keyed on wire identifiers -- IANA Supported Groups codepoints
and certificate signature OIDs -- never name strings, directly addressing the
classification-dispute risk seen in certmate #1587. The table is versioned
in-repo (`src/pqposture/classifier.py`, printed by `list-groups`) and maps each
identifier to classical / hybrid / pure-PQ with FIPS 203/204 references.
Every classical entry carries the NIST IR 8547 dates (deprecated after 2030,
disallowed after 2035) in every report.

Signature-algorithm ground truth (authoritative sources, pinned by
independent known-value tests):

- ML-DSA-44/65/87: OIDs `2.16.840.1.101.3.4.3.17` / `.18` / `.19`
  (NIST CSOR; draft-ietf-lamps-dilithium-certificates, as implemented in
  OpenSSL/BoringSSL) -- pure-PQ.
- `2.16.840.1.101.3.4.3.1` / `.2` / `.3` are **dsaWithSHA224/256/384** --
  quantum-vulnerable *classical* DSA that shares the CSOR signature arc with
  ML-DSA. They are classified classical; conflating them with ML-DSA is the
  exact misclassification failure mode this tool exists to prevent.
- Composite ML-DSA-65 + Ed25519 (`2.16.840.1.114029.2.2.1`) and
  ML-DSA-65 + ECDSA P-256 (`2.16.840.1.114029.2.2.3`)
  (draft-ietf-lamps-pq-composite-sigs) -- hybrid; reported as
  `COMPOSITE-SIGNED`, ranked between PQ-SIGNED and CLASSICAL-SIGNED.
- RSA, ECDSA-with-SHA2, and Ed25519 certificate OIDs -- classical.

## Guard semantics

`guard` re-probes the baseline's targets and exits 1 on any regression:
verdict rank drop (`ENFORCED-PQ` > `PREFERRED-PQ` > `CLASSICAL-ONLY` >
`PQ-UNAVAILABLE` > `INCONCLUSIVE`/`UNREACHABLE`), authentication downgrade
(`PQ-SIGNED` > `COMPOSITE-SIGNED` > `CLASSICAL-SIGNED` > `UNVERIFIED`), or a
default-offer negotiation that moved from PQ/hybrid to classical. Unreachable
or inconclusive live targets fail the guard (fail-safe). This literally
implements the "record and guard the post-quantum TLS posture" request
(Rekenraam #122).

## Threat model (what an on-path attacker can do per verdict)

- `ENFORCED-PQ`: an active on-path attacker **cannot** force classical key
  exchange (the server rejects it); they can still DoS and attack classical
  authentication if the chain is classically signed.
- `PREFERRED-PQ`: an active attacker can strip the hybrid group from the
  ClientHello and downgrade to the classical fallback. PQ confidentiality is
  **not** guaranteed against active attackers.
- `CLASSICAL-ONLY`: fully downgradeable today; quantum-vulnerable per IR 8547.
- `PQ-UNAVAILABLE` / `INCONCLUSIVE` / `UNREACHABLE`: no assurance either way.

## Deviations from the research brief

- **Language and packaging.** The brief sketched a Go CLI shipped as a single
  static binary. The deliverable is a Python package with a single
  `pqposture` console entry point, standard-library only, no daemon. Rationale:
  the core of the method is a hand-built ClientHello on a raw socket with an
  empty `key_share` list; the Python standard library is sufficient for that
  and keeps the tool dependency-free and auditable, while Go's `crypto/tls`
  does not expose per-handshake group restriction without the same kind of
  custom ClientHello construction the raw-socket path already provides. The
  functional criteria (probe/guard/list-groups commands, offer matrix, guard
  semantics, no daemon) are met; the "static binary" packaging criterion is
  not, and `pip install -e .` replaces it.
- **Guard-demo downgrade simulation.** The brief described flipping a live
  server to classical-only. Neither the Python standard library nor the
  `openssl` CLI can currently stand up a genuinely PQ-*enforcing* TLS 1.3
  server as a fixture, so the demo and the integration harness simulate the
downgrade  by editing the stored baseline to claim `ENFORCED-PQ` the live
  classical-accepting server does not meet. The guard's rank-diff regression
  path is fully exercised over the real wire path; the server-side downgrade
  scenario is approximated, and this is stated wherever it is done.

## Open evaluation items

- **Real-world public-endpoint scan.** The evaluation plan called for an
  in-repo scan of a small set of public endpoints as a reproducible dataset.
  No such scan has been performed, so none is shipped -- fabricating scan
  results would be worse than omitting them. `examples/posture.sample.json`
  is a clearly-labelled format illustration, not a captured scan. To deliver
  this item, run `pqposture probe host... --json report.json` with network
  access (e.g. from CI) and commit the raw report.

## Limitations

- TLS 1.3 over TCP only. Tunnel-PSK probing (Mullvad-style quantum-resistant
tunnels)  is the corpus-anchored extension point; SSH kex probing is an
  unevidenced future-work idea with no corpus anchor. Neither is implemented.
- The empty-`key_share` method observes which group the server *selects and
  acknowledges* (via HelloRetryRequest); it does not complete a full key
  exchange. A server that acknowledges a group but later aborts is not
  distinguished.
- The CertificateVerify signature scheme travels inside TLS 1.3's encrypted
  handshake; pqposture instead classifies the end-entity certificate's
  signature algorithm (what the issuing CA used).
- `--no-chain-verify` classifies the presented chain without validating it;
  the auth verdict then says nothing about chain validity, and the report
  records `chain_validated: false`.
- Middleboxes/load balancers can make handshakes inconsistent; use `--repeats N`
  and read the per-probe results and `confidence` field rather than trusting a
  single pass.
- Most endpoints today reject pure-PQ offers; that is reported as a finding,
  not a tool failure.
- The classification table will drift as new hybrid groups appear; it is
  versioned data with unit tests -- extend it and bump `TABLE_VERSION`.
  Composite-signature OID assignments come from a draft; re-verify them
  against the published RFC when it lands.

## Reproducibility and evaluation

- All unit tests run offline against hand-crafted wire fixtures and mocked
  probes (`pytest -q`). No live-endpoint scan results are claimed anywhere in
  this repository.
- Independent known-value tests pin the ML-DSA, DSA-with-SHA2, composite,
  RSA/ECDSA/Ed25519 OIDs and the group codepoints as literals sourced from the
  authoritative specifications -- they are not derived from the implementation
  table, so a wrong table entry fails them.
- `tests/test_integration.py` is a localhost-only ground-truth harness: it
  starts a real TLS 1.3 server with a self-signed fixture certificate, runs the
  full offer matrix against it over the loopback interface through the real
  raw-socket wire path, asserts the wire-level probe outcomes, exercises the
  authentication classification path end-to-end via `--no-chain-verify`, and
  proves `guard` exits 1 after a simulated downgrade. It skips itself when the
  environment cannot generate a certificate or serve TLS 1.3.
- `scripts/guard-demo.sh` is the same end-to-end demonstration as a standalone
  script for any CI system: start local TLS 1.3 server -> record baseline ->
  guard passes -> simulate downgrade -> guard must exit 1.

## CI

This repository's hosting platform rejects commits under `.github/`, so the
workflow is documented here rather than committed as a file. On GitHub (or
any Actions-compatible host), place the following at
`.github/workflows/ci.yml`:

```yaml
name: ci
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install -e .[test]
      - run: pytest -q          # offline unit tests + localhost integration harness
  guard-demo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install -e .
      - run: bash scripts/guard-demo.sh
```

## License

MIT -- see `LICENSE`.
