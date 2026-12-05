"""Wire-codec tests against hand-crafted fixtures: ClientHello construction,
ServerHello/HelloRetryRequest parsing, alert parsing, and DER signature-OID
extraction. No network is involved."""

import struct

import pytest

from pqposture import wire
from pqposture.classifier import MLKEM768, X25519, X25519MLKEM768


def _parse_hello(hs: bytes):
    """Minimal ClientHello parser used only to verify build_client_hello."""
    assert hs[0] == 1
    length = int.from_bytes(hs[1:4], "big")
    body = hs[4:4 + length]
    pos = 0
    assert body[pos:pos + 2] == b"\x03\x03"
    pos += 2 + 32  # legacy_version + random
    sid_len = body[pos]
    pos += 1 + sid_len
    cs_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    suites = [
        int.from_bytes(body[pos + 2 * i: pos + 2 * i + 2], "big")
        for i in range(cs_len // 2)
    ]
    pos += cs_len
    comp_len = body[pos]
    pos += 1 + comp_len
    ext_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    exts = {}
    end = pos + ext_len
    while pos < end:
        etype = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        elen = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        exts[etype] = body[pos:pos + elen]
        pos += elen
    return suites, exts


def test_build_client_hello_offers_exactly_the_requested_groups():
    suites, exts = _parse_hello(wire.build_client_hello((X25519MLKEM768,)))
    assert suites == [0x1301, 0x1302]
    assert exts[10] == struct.pack(">H", 2) + struct.pack(">H", X25519MLKEM768)
    assert exts[43] == b"\x02\x03\x04"  # supported_versions: TLS 1.3
    assert exts[51] == b""  # empty key_share forces a HelloRetryRequest


def test_build_client_hello_default_offer_lists_all_groups():
    _, exts = _parse_hello(wire.build_client_hello((4588, 4589, 29)))
    offered = struct.unpack(">H", exts[10][:2])[0]
    assert offered == 3


def test_build_client_hello_sni_for_names_not_ips():
    _, exts = _parse_hello(wire.build_client_hello((29,), server_name="example.com"))
    assert b"example.com" in exts[0]
    _, exts = _parse_hello(wire.build_client_hello((29,), server_name="127.0.0.1"))
    assert 0 not in exts


def test_build_client_hello_requires_groups():
    with pytest.raises(ValueError):
        wire.build_client_hello(())


def test_build_record_framing():
    record = wire.build_record(b"\x01\x02\x03")
    assert record == b"\x16\x03\x01\x00\x03\x01\x02\x03"


def _server_hello(random_bytes: bytes, extensions: bytes) -> bytes:
    body = (
        struct.pack(">H", 0x0303)
        + random_bytes
        + b"\x00"  # empty session id
        + struct.pack(">H", 0x1301)
        + b"\x00"  # compression
        + struct.pack(">H", len(extensions))
        + extensions
    )
    return b"\x02" + len(body).to_bytes(3, "big") + body


def test_parse_hello_retry_request_names_selected_group():
    ks = struct.pack(">HH", wire.EXT_KEY_SHARE, 2) + struct.pack(">H", X25519MLKEM768)
    msg = _server_hello(wire.HRR_RANDOM, ks)
    is_hrr, group, cipher = wire.parse_server_hello(msg[4:])
    assert is_hrr is True
    assert group == X25519MLKEM768
    assert cipher == 0x1301


def test_parse_server_hello_key_share_entry():
    entry = struct.pack(">HH", X25519, 32) + b"\xAA" * 32
    ks = struct.pack(">HH", wire.EXT_KEY_SHARE, len(entry)) + entry
    msg = _server_hello(b"\x11" * 32, ks)
    is_hrr, group, _ = wire.parse_server_hello(msg[4:])
    assert is_hrr is False
    assert group == X25519


def test_parse_server_hello_rejects_garbage():
    with pytest.raises(wire.WireError):
        wire.parse_server_hello(b"\x03\x03")


def test_parse_server_hello_rejects_overrunning_session_id():
    # 38-byte body where the session-id length byte claims 255 bytes.
    body = (
        struct.pack(">H", 0x0303)
        + b"\x11" * 32
        + b"\xff"
        + struct.pack(">H", 0x1301)
        + b"\x00"
        + struct.pack(">H", 0)
    )
    with pytest.raises(wire.WireError):
        wire.parse_server_hello(body)


def test_parse_alert():
    assert wire.parse_alert(b"\x02\x28") == (2, 40)
    with pytest.raises(wire.WireError):
        wire.parse_alert(b"\x02")


# --- DER helpers -----------------------------------------------------------

def _der(tag: int, content: bytes) -> bytes:
    if len(content) < 128:
        return bytes([tag, len(content)]) + content
    length = len(content).to_bytes(2, "big")
    return bytes([tag, 0x80 | len(length)]) + length + content


def _oid_bytes(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        if p == 0:
            out.append(0)
            continue
        stack = []
        while p:
            stack.append(p & 0x7F)
            p >>= 7
        for i, b in enumerate(reversed(stack)):
            out.append(b | (0x80 if i < len(stack) - 1 else 0))
    return bytes(out)


def _fake_cert(oid: str) -> bytes:
    return _der(
        0x30,
        _der(0x30, b"")                      # tbsCertificate (skipped)
        + _der(0x30, _der(0x06, _oid_bytes(oid)))  # signatureAlgorithm
        + _der(0x03, b"\x00\x01\x02"),        # signatureValue BIT STRING
    )


def test_extract_signature_oid_rsa():
    assert wire.extract_signature_oid(_fake_cert("1.2.840.113549.1.1.11")) == \
        "1.2.840.113549.1.1.11"


def test_extract_signature_oid_ml_dsa_large_first_arc():
    # ML-DSA-65's authoritative OID (2.16.840.1.101.3.4.3.18) encodes with a
    # first byte >= 0x50, exercising the OID decoder's >=80 first-arc branch.
    assert wire.extract_signature_oid(_fake_cert("2.16.840.1.101.3.4.3.18")) == \
        "2.16.840.1.101.3.4.3.18"


def test_extract_signature_oid_composite_arc():
    # Composite ML-DSA-65 + Ed25519 (draft-ietf-lamps-pq-composite-sigs):
    # 2.16.840.1.114029.2.2.1 -- long arcs exercise multi-byte OID encoding.
    assert wire.extract_signature_oid(_fake_cert("2.16.840.1.114029.2.2.1")) == \
        "2.16.840.1.114029.2.2.1"


def test_extract_signature_oid_rejects_non_sequence():
    with pytest.raises(wire.WireError):
        wire.extract_signature_oid(b"\x04\x00")
