"""Offer-matrix handshake differencing engine.

A single handshake can only show an endpoint's best case. pqposture probes the
same endpoint several times with controlled offers -- classical-only,
hybrid-only, pure-PQ-only and a default full offer -- to measure the policy the
server *enforces*, which is what a downgrade-surface verdict needs.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass

from . import wire
from .classifier import (
    MLKEM1024,
    MLKEM768,
    P256,
    P384,
    SECP256R1MLKEM768,
    SECP384R1MLKEM1024,
    X25519,
    X25519MLKEM768,
    Category,
    UnknownIdentifierError,
    classify_signature_oid,
)

OFFER_MATRIX: dict[str, tuple[int, ...]] = {
    "hybrid_only": (X25519MLKEM768,),
    # All classical table groups, not just X25519: a server that supports
    # P-256 but not X25519 must still be recognisable as classical-accepting,
    # otherwise it could be mislabeled PQ-UNAVAILABLE.
    "classical_only": (X25519, P256, P384),
    "pure_pq_only": (MLKEM768,),
    "default": (
        X25519MLKEM768,
        SECP256R1MLKEM768,
        SECP384R1MLKEM1024,
        MLKEM768,
        MLKEM1024,
        X25519,
        P256,
        P384,
    ),
}


@dataclass
class ProbeSummary:
    """Aggregated result of one offer-matrix cell across all repeats."""

    accepted: bool
    negotiated_group: int | None
    alert: int | None
    detail: str
    variance: bool = False  # outcomes differed across repeats


@dataclass
class AuthResult:
    verdict: str  # "PQ-SIGNED" | "COMPOSITE-SIGNED" | "CLASSICAL-SIGNED" | "UNVERIFIED"
    signature_oid: str | None
    signature_name: str | None
    detail: str = ""
    chain_validated: bool = True


def _summarize(outcomes: list[wire.ProbeOutcome]) -> ProbeSummary:
    accepted = [o for o in outcomes if o.outcome == "accepted"]
    rejected = [o for o in outcomes if o.outcome == "rejected"]
    negotiated = {o.negotiated_group for o in accepted}
    variance = len({o.outcome for o in outcomes}) > 1 or len(negotiated) > 1
    if accepted:
        group = next(iter(negotiated)) if len(negotiated) == 1 else None
        return ProbeSummary(True, group, None, accepted[0].detail, variance)
    if rejected:
        return ProbeSummary(False, None, rejected[0].alert, rejected[0].detail, variance)
    return ProbeSummary(False, None, None, outcomes[0].detail, variance)


def run_matrix(
    host: str, port: int, timeout: float = 10.0, repeats: int = 1
) -> dict[str, ProbeSummary]:
    """Run the full offer matrix against one endpoint."""
    if repeats < 1:
        raise ValueError("repeats must be >= 1")
    summaries: dict[str, ProbeSummary] = {}
    for name, groups in OFFER_MATRIX.items():
        outcomes = [
            wire.probe_groups(host, port, groups, timeout) for _ in range(repeats)
        ]
        summaries[name] = _summarize(outcomes)
    return summaries


def probe_auth(
    host: str, port: int, timeout: float = 10.0, verify_chain: bool = True
) -> AuthResult:
    """Complete a real TLS handshake and classify the peer certificate.

    Two explicit modes:

    * verify_chain=True (default): the chain and hostname are validated
      against the system trust store. Self-signed and private-CA endpoints
      fail the handshake and report UNVERIFIED.
    * verify_chain=False (CLI: --no-chain-verify): the *presented* chain is
      read and its signature algorithm classified without implying any
      chain validation. This is the classification mode for private-CA and
      self-signed endpoints -- the primary CI-guard audience -- and every
      report records it via chain_validated=False.

    Limitation (documented in the README): the CertificateVerify signature
    scheme travels inside TLS 1.3's encrypted handshake, so pqposture
    classifies the signature algorithm of the end-entity certificate (what
    the issuing CA used) rather than the on-the-wire CertificateVerify
    scheme.
    """
    if verify_chain:
        context = ssl.create_default_context()
        mode_note = "chain and hostname validated"
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        mode_note = (
            "chain validation skipped at operator request; the verdict "
            "reflects the signature algorithm only, not chain validity"
        )
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            with context.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                tls_version = tls.version() or "unknown"
    except (ssl.SSLError, socket.timeout, OSError) as exc:
        detail = f"TLS handshake failed: {exc}"
        if verify_chain:
            detail += (
                " (chain/hostname validation failed; --no-chain-verify "
                "classifies the presented chain without validating it)"
            )
        return AuthResult("UNVERIFIED", None, None, detail, chain_validated=verify_chain)
    try:
        oid = wire.extract_signature_oid(der)
    except wire.WireError as exc:
        return AuthResult(
            "UNVERIFIED", None, None, f"unparseable certificate: {exc}",
            chain_validated=verify_chain,
        )
    try:
        entry = classify_signature_oid(oid)
    except UnknownIdentifierError:
        return AuthResult(
            "UNVERIFIED", oid, None,
            f"signature OID {oid} is not in the classification table",
            chain_validated=verify_chain,
        )
    if entry.category is Category.PURE_PQ:
        verdict = "PQ-SIGNED"
    elif entry.category is Category.HYBRID:
        verdict = "COMPOSITE-SIGNED"
    else:
        verdict = "CLASSICAL-SIGNED"
    return AuthResult(
        verdict, oid, entry.name,
        f"peer certificate signed with {entry.name}; {tls_version}; {mode_note}",
        chain_validated=verify_chain,
    )
