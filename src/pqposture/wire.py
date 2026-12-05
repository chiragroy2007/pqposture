"""Minimal TLS 1.3 wire codec for the offer-matrix prober.

pqposture never asks the host TLS stack which group was negotiated -- many
stacks do not expose that (okhttp issue #9497 asks for namedGroups control to
this day). Instead each probe writes a hand-built ClientHello on a raw socket
offering a controlled set of key-exchange groups with an empty key_share
list, which RFC 8446 section 4.2.8 permits. The server must then either:

* reply with a HelloRetryRequest whose key_share extension names the group it
  selected -- proof the server accepts that group; or
* abort with a fatal alert (typically handshake_failure) -- proof it does not.

No key material is generated, so the same code path works for classical,
hybrid and pure-PQ groups without implementing ML-KEM. The negotiated group
is therefore always read from wire bytes, not from a TLS-stack API surface.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
from dataclasses import dataclass

EXT_SERVER_NAME = 0
EXT_SUPPORTED_GROUPS = 10
EXT_SIGNATURE_ALGORITHMS = 13
EXT_SUPPORTED_VERSIONS = 43
EXT_KEY_SHARE = 51

CIPHER_SUITES = (0x1301, 0x1302)  # TLS_AES_128_GCM_SHA256 / TLS_AES_256_GCM_SHA384
SIGNATURE_SCHEMES = (0x0403, 0x0503, 0x0804, 0x0401, 0x0807)

# RFC 8446 section 4.1.3: the special ServerHello random that marks a
# HelloRetryRequest.
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

ALERT_NAMES = {
    0: "close_notify",
    40: "handshake_failure",
    47: "illegal_parameter",
    50: "decode_error",
    51: "internal_error",
    120: "no_application_protocol",
}

MAX_RECORDS = 8


class WireError(ValueError):
    """Malformed or unexpected TLS wire data."""


@dataclass(frozen=True)
class ProbeOutcome:
    outcome: str  # "accepted" | "rejected" | "error"
    negotiated_group: int | None = None
    alert: int | None = None
    detail: str = ""


def _u16(value: int) -> bytes:
    return struct.pack(">H", value)


def _ext(ext_type: int, data: bytes) -> bytes:
    return _u16(ext_type) + _u16(len(data)) + data


def build_client_hello(groups, server_name: str | None = None) -> bytes:
    """Build a TLS 1.3 ClientHello handshake message (handshake header included)."""
    groups = tuple(groups)
    if not groups:
        raise ValueError("at least one key-exchange group is required")
    body = bytearray()
    body += _u16(0x0303)  # legacy_version
    body += os.urandom(32)  # random
    body += b"\x00"  # empty legacy_session_id
    body += _u16(2 * len(CIPHER_SUITES))
    body += b"".join(_u16(c) for c in CIPHER_SUITES)
    body += b"\x01\x00"  # compression methods: null only
    exts = b""
    exts += _ext(EXT_SUPPORTED_VERSIONS, b"\x02\x03\x04")
    group_data = b"".join(_u16(g) for g in groups)
    exts += _ext(EXT_SUPPORTED_GROUPS, _u16(2 * len(groups)) + group_data)
    sig_data = b"".join(_u16(a) for a in SIGNATURE_SCHEMES)
    exts += _ext(EXT_SIGNATURE_ALGORITHMS, _u16(2 * len(SIGNATURE_SCHEMES)) + sig_data)
    exts += _ext(EXT_KEY_SHARE, b"")  # empty ClientShares: forces an HRR
    if server_name:
        try:
            host_b = server_name.encode("ascii")
        except UnicodeEncodeError:
            host_b = b""
        if host_b:
            entry = b"\x00" + _u16(len(host_b)) + host_b
            exts += _ext(EXT_SERVER_NAME, _u16(len(entry)) + entry)
    body += _u16(len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def build_record(payload: bytes) -> bytes:
    """Frame a handshake message in a single TLS record."""
    if len(payload) > 0xFFFF:
        raise WireError("handshake message too large for one record")
    return b"\x16\x03\x01" + _u16(len(payload)) + payload


def parse_server_hello(data: bytes) -> tuple[bool, int | None, int]:
    """Parse a ServerHello handshake body (after the 4-byte handshake header).

    Returns (is_hello_retry_request, negotiated_group_or_None, cipher_suite).
    """
    if len(data) < 2 + 32 + 1 + 2 + 1 + 2:
        raise WireError("ServerHello too short")
    pos = 2  # legacy_version
    random_bytes = data[pos:pos + 32]
    pos += 32
    is_hrr = random_bytes == HRR_RANDOM
    sid_len = data[pos]
    pos += 1 + sid_len
    if pos + 2 > len(data):
        raise WireError("ServerHello session id overruns the message")
    cipher = struct.unpack(">H", data[pos:pos + 2])[0]
    pos += 2
    pos += 1  # compression method
    if pos + 2 > len(data):
        raise WireError("ServerHello truncated before extensions")
    ext_len = struct.unpack(">H", data[pos:pos + 2])[0]
    pos += 2
    end = pos + ext_len
    if end > len(data):
        raise WireError("ServerHello extensions overrun the message")
    group: int | None = None
    while pos < end:
        if pos + 4 > end:
            raise WireError("truncated ServerHello extension header")
        ext_type = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        ext_data_len = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        ext_data = data[pos:pos + ext_data_len]
        pos += ext_data_len
        if ext_type == EXT_KEY_SHARE and ext_data_len >= 2:
            # HRR: key_share body is the selected group (2 bytes).
            # ServerHello: key_share body is a KeyShareEntry starting with
            # the group (2 bytes) followed by the server's key exchange.
            group = struct.unpack(">H", ext_data[:2])[0]
    return is_hrr, group, cipher


def parse_alert(body: bytes) -> tuple[int, int]:
    """Parse an alert record body into (level, description)."""
    if len(body) < 2:
        raise WireError("truncated alert record")
    return body[0], body[1]


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def _read_record(sock: socket.socket) -> tuple[int, bytes] | None:
    header = _recv_exact(sock, 5)
    if header is None or len(header) < 5:
        return None
    content_type = header[0]
    length = struct.unpack(">H", header[3:5])[0]
    body = _recv_exact(sock, length)
    if body is None:
        return None
    return content_type, body


def _read_response(sock: socket.socket) -> ProbeOutcome:
    for _ in range(MAX_RECORDS):
        record = _read_record(sock)
        if record is None:
            return ProbeOutcome("error", detail="connection closed before a TLS response")
        content_type, body = record
        if content_type == 21:  # alert
            try:
                _level, desc = parse_alert(body)
            except WireError as exc:
                return ProbeOutcome("error", detail=f"unparseable alert: {exc}")
            if desc == 0:
                return ProbeOutcome("error", detail="server closed with close_notify")
            name = ALERT_NAMES.get(desc, str(desc))
            return ProbeOutcome("rejected", alert=desc, detail=f"fatal alert: {name}")
        if content_type == 22 and len(body) >= 4 and body[0] == 2:  # ServerHello
            try:
                is_hrr, group, _cipher = parse_server_hello(body[4:])
            except (WireError, IndexError, struct.error) as exc:
                return ProbeOutcome("error", detail=f"unparseable ServerHello: {exc}")
            kind = "HelloRetryRequest" if is_hrr else "ServerHello"
            return ProbeOutcome(
                "accepted", negotiated_group=group,
                detail=f"server selected group via {kind}",
            )
        # Skip anything else (e.g. stray change_cipher_spec from middleboxes).
    return ProbeOutcome("error", detail="no ServerHello within record budget")


def _sni_for(host: str) -> str | None:
    """Use the host as SNI unless it is an IP literal."""
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host


def probe_groups(host: str, port: int, groups, timeout: float = 10.0) -> ProbeOutcome:
    """Send one controlled ClientHello and read the raw TLS response."""
    payload = build_record(build_client_hello(groups, server_name=_sni_for(host)))
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(payload)
            return _read_response(sock)
    except socket.timeout:
        return ProbeOutcome("error", detail="timed out waiting for TLS response")
    except OSError as exc:
        return ProbeOutcome("error", detail=f"connection error: {exc}")


# ---------------------------------------------------------------------------
# Minimal DER parsing: extract a certificate's signatureAlgorithm OID.
# ---------------------------------------------------------------------------

def _read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Read one DER TLV; return (tag, content, next_position)."""
    if pos + 2 > len(data):
        raise WireError("truncated DER")
    tag = data[pos]
    pos += 1
    length = data[pos]
    pos += 1
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or pos + n > len(data):
            raise WireError("unsupported DER length encoding")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > len(data):
        raise WireError("truncated DER value")
    return tag, data[pos:pos + length], pos + length


def _oid_to_dotted(data: bytes) -> str:
    if not data:
        raise WireError("empty OID")
    first = data[0]
    if first < 40:
        parts = [0, first]
    elif first < 80:
        parts = [1, first - 40]
    else:
        parts = [2, first - 80]
    value = 0
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def extract_signature_oid(certificate_der: bytes) -> str:
    """Return the signatureAlgorithm OID of a DER certificate.

    This is the algorithm the issuing CA used to sign the end-entity
    certificate, which is what distinguishes a PQ-signed chain from a
    classical-signed one at the certificate layer.
    """
    tag, content, _ = _read_tlv(certificate_der, 0)
    if tag != 0x30:
        raise WireError("certificate is not a DER SEQUENCE")
    pos = 0
    _tag, _tbs, pos = _read_tlv(content, pos)  # tbsCertificate (skipped)
    tag, sig_alg, pos = _read_tlv(content, pos)  # signatureAlgorithm
    if tag != 0x30:
        raise WireError("signatureAlgorithm is not a SEQUENCE")
    tag, oid, _ = _read_tlv(sig_alg, 0)
    if tag != 0x06:
        raise WireError("signatureAlgorithm has no OID")
    return _oid_to_dotted(oid)
