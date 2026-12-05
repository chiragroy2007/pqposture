"""Classifier table tests.

Two kinds of tests live here:

1. Independent known-value regression tests: the OIDs and codepoints below
   are written as literals sourced from the authoritative specifications
   (NIST CSOR, draft-ietf-lamps-dilithium-certificates,
   draft-ietf-lamps-pq-composite-sigs, IANA), NOT from the in-repo table.
   They exist precisely so that a wrong table entry -- like the historical
   bug that mapped ML-DSA onto the DSA-with-SHA2 OIDs -- fails the suite.

2. Round-trip and consistency tests over the table itself.
"""

import pytest

from pqposture.classifier import (
    GROUPS,
    SIGNATURES,
    TABLE_VERSION,
    Category,
    UnknownIdentifierError,
    classify_group,
    classify_signature_oid,
    deadline_annotation,
    group_to_dict,
    iter_groups,
    signature_to_dict,
)

# ---------------------------------------------------------------------------
# Independent known values (authoritative sources, not the in-repo table).
# ---------------------------------------------------------------------------

# NIST CSOR / draft-ietf-lamps-dilithium-certificates (as in OpenSSL/BoringSSL):
ML_DSA_44_OID = "2.16.840.1.101.3.4.3.17"
ML_DSA_65_OID = "2.16.840.1.101.3.4.3.18"
ML_DSA_87_OID = "2.16.840.1.101.3.4.3.19"
# NIST CSOR DSA-with-SHA2 family (classical, quantum-vulnerable DSA):
DSA_SHA224_OID = "2.16.840.1.101.3.4.3.1"
DSA_SHA256_OID = "2.16.840.1.101.3.4.3.2"
DSA_SHA384_OID = "2.16.840.1.101.3.4.3.3"
# draft-ietf-lamps-pq-composite-sigs composite ML-DSA OIDs:
COMPOSITE_MLDSA65_ED25519_OID = "2.16.840.1.114029.2.2.1"
COMPOSITE_MLDSA65_ECDSAP256_OID = "2.16.840.1.114029.2.2.3"


def test_ml_dsa_oids_map_to_pure_pq():
    """The authoritative ML-DSA certificate OIDs must classify as ML-DSA,
    pure-PQ. This is the regression test for the historical bug that mapped
    ML-DSA onto the DSA-with-SHA2 OIDs .1/.2/.3."""
    assert classify_signature_oid(ML_DSA_44_OID).name == "ML-DSA-44"
    assert classify_signature_oid(ML_DSA_65_OID).name == "ML-DSA-65"
    assert classify_signature_oid(ML_DSA_87_OID).name == "ML-DSA-87"
    for oid in (ML_DSA_44_OID, ML_DSA_65_OID, ML_DSA_87_OID):
        entry = classify_signature_oid(oid)
        assert entry.category is Category.PURE_PQ
        assert "FIPS 204" in entry.fips_ref


def test_dsa_with_sha2_oids_are_classical_not_ml_dsa():
    """The CSOR DSA-with-SHA2 OIDs that share the ML-DSA arc are classical
    DSA. They must never be classified pure-PQ: a DSA-signed certificate
    producing PQ-SIGNED is the exact misclassification (certmate #1587
    failure mode) this tool exists to prevent."""
    for oid in (DSA_SHA224_OID, DSA_SHA256_OID, DSA_SHA384_OID):
        entry = classify_signature_oid(oid)
        assert entry.category is Category.CLASSICAL
        assert "ML-DSA" not in entry.name
        assert "DSA" in entry.name


def test_ml_dsa_oids_are_distinct_from_dsa_oids_in_the_table():
    ml_dsa = {
        classify_signature_oid(o).name
        for o in (ML_DSA_44_OID, ML_DSA_65_OID, ML_DSA_87_OID)
    }
    dsa = {
        classify_signature_oid(o).name
        for o in (DSA_SHA224_OID, DSA_SHA256_OID, DSA_SHA384_OID)
    }
    assert ml_dsa.isdisjoint(dsa)


def test_composite_ml_dsa_oids_are_hybrid():
    """Composite ML-DSA-65 signatures (PQ + classical component) classify as
    hybrid per draft-ietf-lamps-pq-composite-sigs."""
    ed = classify_signature_oid(COMPOSITE_MLDSA65_ED25519_OID)
    ec = classify_signature_oid(COMPOSITE_MLDSA65_ECDSAP256_OID)
    assert ed.category is Category.HYBRID
    assert "ML-DSA-65" in ed.name and "Ed25519" in ed.name
    assert ec.category is Category.HYBRID
    assert "ML-DSA-65" in ec.name and "ECDSA" in ec.name


def test_classical_signature_oids_known_values():
    # RSA PKCS#1, ANSI X9.62 ECDSA, Ed25519 (RFC 8032):
    assert classify_signature_oid("1.2.840.113549.1.1.11").name == \
        "sha256WithRSAEncryption"
    assert classify_signature_oid("1.2.840.113549.1.1.11").category is Category.CLASSICAL
    assert classify_signature_oid("1.2.840.10045.4.3.2").category is Category.CLASSICAL
    assert classify_signature_oid("1.3.101.112").name == "Ed25519"
    assert classify_signature_oid("1.3.101.112").category is Category.CLASSICAL


def test_group_codepoints_known_values():
    # IANA TLS Supported Groups registry:
    assert classify_group(4588).name == "X25519MLKEM768"
    assert classify_group(4588).category is Category.HYBRID
    assert classify_group(4590).category is Category.HYBRID   # SecP256r1MLKEM768
    assert classify_group(4591).category is Category.HYBRID   # SecP384r1MLKEM1024
    assert classify_group(4589).category is Category.PURE_PQ   # MLKEM768
    assert classify_group(4592).category is Category.PURE_PQ   # MLKEM1024
    assert classify_group(29).category is Category.CLASSICAL   # X25519
    assert classify_group(23).category is Category.CLASSICAL   # P-256
    assert classify_group(24).category is Category.CLASSICAL   # P-384


# ---------------------------------------------------------------------------
# Table-internal consistency.
# ---------------------------------------------------------------------------

def test_all_group_entries_round_trip():
    for entry in GROUPS.values():
        assert classify_group(entry.codepoint) == entry


def test_all_signature_entries_round_trip():
    for entry in SIGNATURES.values():
        assert classify_signature_oid(entry.oid) == entry


def test_table_entries_are_well_formed():
    for entry in iter_groups():
        assert entry.name, "group entries must have names"
        assert entry.category is not Category.UNKNOWN
        assert entry.codepoint > 0
    for entry in SIGNATURES.values():
        assert entry.name
        assert entry.category is not Category.UNKNOWN


def test_unknown_group_raises_with_hint():
    with pytest.raises(UnknownIdentifierError) as excinfo:
        classify_group(0x9999)
    message = str(excinfo.value)
    assert "0x9999" in message
    assert TABLE_VERSION in message
    assert "list-groups" in message


def test_unknown_signature_oid_raises_with_hint():
    with pytest.raises(UnknownIdentifierError) as excinfo:
        classify_signature_oid("1.2.3.999")
    assert "1.2.3.999" in str(excinfo.value)


def test_deadline_annotation_only_for_classical():
    assert deadline_annotation(Category.CLASSICAL) == {
        "deprecated_after": 2030,
        "disallowed_after": 2035,
    }
    assert deadline_annotation(Category.HYBRID) is None
    assert deadline_annotation(Category.PURE_PQ) is None


def test_group_dict_carries_ir_8547_for_classical_only():
    classical = group_to_dict(classify_group(29))
    hybrid = group_to_dict(classify_group(4588))
    assert classical["nist_ir_8547"] == {"deprecated_after": 2030, "disallowed_after": 2035}
    assert "nist_ir_8547" not in hybrid


def test_signature_dict_carries_ir_8547_for_classical_only():
    classical = signature_to_dict(classify_signature_oid("1.2.840.113549.1.1.11"))
    pq = signature_to_dict(classify_signature_oid(ML_DSA_65_OID))
    assert "nist_ir_8547" in classical
    assert "nist_ir_8547" not in pq
