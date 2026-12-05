"""Versioned, identifier-based classification table for TLS key-exchange
groups and certificate signature algorithms.

Classification is keyed on wire codepoints (IANA TLS Supported Groups values)
and certificate signature-algorithm OIDs -- never on display name strings.
Readiness reports that label algorithms by name are error-prone (the ML-DSA
classification dispute in certmate issue #1587 is a direct example); this
table is the single source of truth for every pqposture verdict.

Signature-algorithm ground truth (table version 2):

* ML-DSA-44/65/87 are OIDs 2.16.840.1.101.3.4.3.17/.18/.19 (NIST CSOR;
  draft-ietf-lamps-dilithium-certificates, as implemented in
  OpenSSL/BoringSSL). The OIDs 2.16.840.1.101.3.4.3.1/.2/.3 that share the
  CSOR signature arc are dsaWithSHA224/256/384 -- *classical, quantum-
  vulnerable DSA* -- and are classified as such here. Conflating the two
  families would make a DSA-signed certificate look post-quantum, which is
  exactly the failure mode this tool exists to prevent.
* Composite ML-DSA-65 + Ed25519 and ML-DSA-65 + ECDSA P-256 are OIDs under
  2.16.840.1.114029.2.2 (draft-ietf-lamps-pq-composite-sigs); they are
  hybrid (a PQ and a classical component) and yield a COMPOSITE-SIGNED
  authentication verdict.

NIST IR 8547 ("Transition to Post-Quantum Cryptography Standards"):
quantum-vulnerable public-key algorithms are deprecated after 2030 and
disallowed after 2035. Every classical entry carries those dates so reports can
annotate deadlines without hard-coding them elsewhere.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterator

TABLE_VERSION = "pqposture-classifier-2"

NIST_IR_8547 = {"deprecated_after": 2030, "disallowed_after": 2035}


class Category(str, Enum):
    CLASSICAL = "classical"
    HYBRID = "hybrid"
    PURE_PQ = "pure-pq"
    UNKNOWN = "unknown"


class UnknownIdentifierError(ValueError):
    """A wire identifier is missing from the classification table."""


@dataclass(frozen=True)
class GroupEntry:
    codepoint: int
    name: str
    category: Category
    fips_ref: str | None
    note: str = ""


@dataclass(frozen=True)
class SignatureEntry:
    oid: str
    name: str
    category: Category
    fips_ref: str | None
    note: str = ""


# IANA TLS Supported Groups codepoints.
X25519MLKEM768 = 4588
MLKEM768 = 4589
SECP256R1MLKEM768 = 4590
SECP384R1MLKEM1024 = 4591
MLKEM1024 = 4592
X25519 = 29
P256 = 23
P384 = 24

GROUPS: dict[int, GroupEntry] = {
    X25519MLKEM768: GroupEntry(
        X25519MLKEM768, "X25519MLKEM768", Category.HYBRID,
        "FIPS 203 (ML-KEM-768) + RFC 7748 (X25519)",
    ),
    SECP256R1MLKEM768: GroupEntry(
        SECP256R1MLKEM768, "SecP256r1MLKEM768", Category.HYBRID,
        "FIPS 203 (ML-KEM-768) + NIST SP 800-186 (P-256)",
    ),
    SECP384R1MLKEM1024: GroupEntry(
        SECP384R1MLKEM1024, "SecP384r1MLKEM1024", Category.HYBRID,
        "FIPS 203 (ML-KEM-1024) + NIST SP 800-186 (P-384)",
    ),
    MLKEM768: GroupEntry(
        MLKEM768, "MLKEM768", Category.PURE_PQ, "FIPS 203 (ML-KEM-768)",
    ),
    MLKEM1024: GroupEntry(
        MLKEM1024, "MLKEM1024", Category.PURE_PQ, "FIPS 203 (ML-KEM-1024)",
    ),
    X25519: GroupEntry(X25519, "X25519", Category.CLASSICAL, "RFC 7748"),
    P256: GroupEntry(P256, "P-256", Category.CLASSICAL, "NIST SP 800-186"),
    P384: GroupEntry(P384, "P-384", Category.CLASSICAL, "NIST SP 800-186"),
}

# Certificate signature-algorithm OIDs (what the issuing CA used).
SIGNATURES: dict[str, SignatureEntry] = {
    "1.2.840.113549.1.1.11": SignatureEntry(
        "1.2.840.113549.1.1.11", "sha256WithRSAEncryption", Category.CLASSICAL,
        "RFC 8017 (RSA)",
    ),
    "1.2.840.113549.1.1.12": SignatureEntry(
        "1.2.840.113549.1.1.12", "sha384WithRSAEncryption", Category.CLASSICAL,
        "RFC 8017 (RSA)",
    ),
    "1.2.840.113549.1.1.13": SignatureEntry(
        "1.2.840.113549.1.1.13", "sha512WithRSAEncryption", Category.CLASSICAL,
        "RFC 8017 (RSA)",
    ),
    "1.2.840.10045.4.3.2": SignatureEntry(
        "1.2.840.10045.4.3.2", "ecdsa-with-SHA256", Category.CLASSICAL,
        "ANSI X9.62 / NIST SP 800-186",
    ),
    "1.2.840.10045.4.3.3": SignatureEntry(
        "1.2.840.10045.4.3.3", "ecdsa-with-SHA384", Category.CLASSICAL,
        "ANSI X9.62 / NIST SP 800-186",
    ),
    "1.3.101.112": SignatureEntry(
        "1.3.101.112", "Ed25519", Category.CLASSICAL, "RFC 8032",
    ),
    # NIST CSOR DSA-with-SHA2 family. These share the 2.16.840.1.101.3.4.3
    # arc with ML-DSA but are quantum-vulnerable classical DSA.
    "2.16.840.1.101.3.4.3.1": SignatureEntry(
        "2.16.840.1.101.3.4.3.1", "dsaWithSHA224", Category.CLASSICAL,
        "NIST CSOR (DSA with SHA-2)",
        "classical DSA; NOT ML-DSA -- the ML-DSA OIDs are .17/.18/.19 in "
        "this same CSOR arc",
    ),
    "2.16.840.1.101.3.4.3.2": SignatureEntry(
        "2.16.840.1.101.3.4.3.2", "dsaWithSHA256", Category.CLASSICAL,
        "NIST CSOR (DSA with SHA-2)",
        "classical DSA; NOT ML-DSA -- the ML-DSA OIDs are .17/.18/.19 in "
        "this same CSOR arc",
    ),
    "2.16.840.1.101.3.4.3.3": SignatureEntry(
        "2.16.840.1.101.3.4.3.3", "dsaWithSHA384", Category.CLASSICAL,
        "NIST CSOR (DSA with SHA-2)",
        "classical DSA; NOT ML-DSA -- the ML-DSA OIDs are .17/.18/.19 in "
        "this same CSOR arc",
    ),
    # ML-DSA certificate signatures (NIST CSOR;
    # draft-ietf-lamps-dilithium-certificates, as in OpenSSL/BoringSSL).
    "2.16.840.1.101.3.4.3.17": SignatureEntry(
        "2.16.840.1.101.3.4.3.17", "ML-DSA-44", Category.PURE_PQ, "FIPS 204",
        "certificate OID per NIST CSOR / draft-ietf-lamps-dilithium-certificates",
    ),
    "2.16.840.1.101.3.4.3.18": SignatureEntry(
        "2.16.840.1.101.3.4.3.18", "ML-DSA-65", Category.PURE_PQ, "FIPS 204",
        "certificate OID per NIST CSOR / draft-ietf-lamps-dilithium-certificates",
    ),
    "2.16.840.1.101.3.4.3.19": SignatureEntry(
        "2.16.840.1.101.3.4.3.19", "ML-DSA-87", Category.PURE_PQ, "FIPS 204",
        "certificate OID per NIST CSOR / draft-ietf-lamps-dilithium-certificates",
    ),
    # Composite ML-DSA signatures (draft-ietf-lamps-pq-composite-sigs):
    # a PQ and a classical component in one signature; hybrid by category.
    "2.16.840.1.114029.2.2.1": SignatureEntry(
        "2.16.840.1.114029.2.2.1", "ML-DSA-65 + Ed25519 (composite)",
        Category.HYBRID,
        "FIPS 204 (ML-DSA-65) + RFC 8032 (Ed25519)",
        "OID assignment from draft-ietf-lamps-pq-composite-sigs; re-verify "
        "against the published RFC when it lands",
    ),
    "2.16.840.1.114029.2.2.3": SignatureEntry(
        "2.16.840.1.114029.2.2.3", "ML-DSA-65 + ECDSA P-256 (composite)",
        Category.HYBRID,
        "FIPS 204 (ML-DSA-65) + ANSI X9.62 / NIST SP 800-186 (ECDSA P-256)",
        "OID assignment from draft-ietf-lamps-pq-composite-sigs; re-verify "
        "against the published RFC when it lands",
    ),
}


def classify_group(codepoint: int) -> GroupEntry:
    """Classify a TLS Supported Groups codepoint. Raises on unknown values."""
    try:
        return GROUPS[codepoint]
    except KeyError:
        raise UnknownIdentifierError(
            f"unknown TLS group codepoint {codepoint} (0x{codepoint:04X}); not in "
            f"classification table {TABLE_VERSION} -- run `pqposture list-groups` "
            f"and extend src/pqposture/classifier.py"
        ) from None


def classify_signature_oid(oid: str) -> SignatureEntry:
    """Classify a certificate signature-algorithm OID. Raises on unknown OIDs."""
    try:
        return SIGNATURES[oid]
    except KeyError:
        raise UnknownIdentifierError(
            f"unknown signature algorithm OID {oid}; not in classification "
            f"table {TABLE_VERSION} -- run `pqposture list-groups` and extend "
            f"src/pqposture/classifier.py"
        ) from None


def deadline_annotation(category: Category) -> dict | None:
    """NIST IR 8547 dates for classical components, else None."""
    if category is Category.CLASSICAL:
        return dict(NIST_IR_8547)
    return None


def iter_groups() -> Iterator[GroupEntry]:
    """Iterate all classified key-exchange groups."""
    return iter(GROUPS.values())


def group_to_dict(entry: GroupEntry) -> dict:
    d = {
        "codepoint": entry.codepoint,
        "name": entry.name,
        "category": entry.category.value,
        "fips_ref": entry.fips_ref,
    }
    if entry.note:
        d["note"] = entry.note
    ann = deadline_annotation(entry.category)
    if ann:
        d["nist_ir_8547"] = ann
    return d


def signature_to_dict(entry: SignatureEntry) -> dict:
    d = {
        "oid": entry.oid,
        "name": entry.name,
        "category": entry.category.value,
        "fips_ref": entry.fips_ref,
    }
    if entry.note:
        d["note"] = entry.note
    ann = deadline_annotation(entry.category)
    if ann:
        d["nist_ir_8547"] = ann
    return d
