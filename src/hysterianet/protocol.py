"""HysteriaNet wire protocol codec.

Fixed 16-byte HN header layout (aligned with docs/00 §3.3 & docs/02 §5.1):
  Byte 0..7   : Nonce (8 bytes, cleartext pseudorandom)
  Byte 8      : Ver(2b) | WireType(3b) | Flags(3b)
  Byte 9      : Epoch (1 byte)
  Byte 10..13 : GlobalSeq (4 bytes, big-endian uint32)
  Byte 14     : FEC_W(4b) | FEC_Idx(4b)
  Byte 15     : PadLen(7b, 0..127) | Res(1b)

Header masking:
  Single-block BLAKE2s keystream (digest_size=40) keyed by session key and
  parameterized by Nonce(8B), XORed ONLY against packet[8:min(len, 48)].
  Bytes 0..7 (Nonce) stay cleartext; bytes 48..N pass through unmasked so
  already-encrypted inner payloads (e.g. ZeroTier Salsa20) are never
  double-encrypted.

Optional Trailer Tag:
  When FLAG_ANTI_CORRUPT_TAG (bit 0) is set, a 4-byte BLAKE2s tag is placed
  immediately after the payload and before the zero-latency random tail pad.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional, Tuple

PROTO_VERSION = 1
HEADER_SIZE = 16
NONCE_SIZE = 8
MASK_END_OFFSET = 48  # mask packet[8:48] => up to 40 bytes
MASK_LEN = MASK_END_OFFSET - NONCE_SIZE  # 40 bytes
TRAILER_TAG_SIZE = 4
MAX_PAD_LEN = 127

# Header Flags (3 bits)
FLAG_ANTI_CORRUPT_TAG = 0x01  # bit 0
FLAG_PADDING_PRESENT = 0x02   # bit 1
FLAG_DUAL_SEND_OVERLAP = 0x04 # bit 2

DEFAULT_SESSION_KEY = hashlib.blake2s(b"HysteriaNet-v1-default-key", digest_size=32).digest()


class WireType(IntEnum):
    """3-bit on-wire Type field (0..4)."""
    DATA = 0
    FEC_PARITY = 1
    INPUT_FAST = 2
    CTRL_P2P = 3
    PROBE = 4


class MsgType(IntEnum):
    """Logical HysteriaNet message types (mapped onto 3-bit WireType + optional 1B subtype)."""
    DATA = 0
    FEC_PARITY = 1
    INPUT_FAST = 2
    PROBE_PING = 10
    PROBE_PONG = 11
    P2P_PUNCH_REQ = 20
    P2P_PUNCH_ACK = 21
    SWITCH_PREPARE = 22
    SWITCH_ACK = 23
    TWCC_FB = 24


_MSG_TO_WIRE: dict[MsgType, Tuple[WireType, Optional[int]]] = {
    MsgType.DATA: (WireType.DATA, None),
    MsgType.FEC_PARITY: (WireType.FEC_PARITY, None),
    MsgType.INPUT_FAST: (WireType.INPUT_FAST, None),
    MsgType.PROBE_PING: (WireType.PROBE, 0),
    MsgType.PROBE_PONG: (WireType.PROBE, 1),
    MsgType.P2P_PUNCH_REQ: (WireType.CTRL_P2P, 1),
    MsgType.P2P_PUNCH_ACK: (WireType.CTRL_P2P, 2),
    MsgType.SWITCH_PREPARE: (WireType.CTRL_P2P, 3),
    MsgType.SWITCH_ACK: (WireType.CTRL_P2P, 4),
    MsgType.TWCC_FB: (WireType.CTRL_P2P, 5),
}

_WIRE_SUB_TO_MSG: dict[Tuple[int, int], MsgType] = {
    (WireType.PROBE, 0): MsgType.PROBE_PING,
    (WireType.PROBE, 1): MsgType.PROBE_PONG,
    (WireType.CTRL_P2P, 1): MsgType.P2P_PUNCH_REQ,
    (WireType.CTRL_P2P, 2): MsgType.P2P_PUNCH_ACK,
    (WireType.CTRL_P2P, 3): MsgType.SWITCH_PREPARE,
    (WireType.CTRL_P2P, 4): MsgType.SWITCH_ACK,
    (WireType.CTRL_P2P, 5): MsgType.TWCC_FB,
}

_CTRL_TYPES = {
    MsgType.PROBE_PING,
    MsgType.PROBE_PONG,
    MsgType.P2P_PUNCH_REQ,
    MsgType.P2P_PUNCH_ACK,
    MsgType.SWITCH_PREPARE,
    MsgType.SWITCH_ACK,
    MsgType.TWCC_FB,
}

_HDR_TAIL_STRUCT = struct.Struct("!BBIBB")  # 8 bytes: vtf, epoch, seq, fec, pad_res


def _derive_mask(session_key: bytes, nonce: bytes, length: int) -> bytes:
    """Derive a single-block BLAKE2s keystream (<= 32 B? No, digest_size up to 32 for blake2s, 40 via 2nd block or blake2b).

    Note: blake2s max digest_size is 32 bytes; to cover the full 40-byte range
    [8..48) in a single fast call we concatenate digest_size=32 + digest_size=8
    with distinct person/salt (or single blake2s with counter byte).
    """
    if length <= 0:
        return b""
    key = session_key[:32]
    b0 = hashlib.blake2s(nonce + b"\x00", key=key, digest_size=32).digest()
    if length <= 32:
        return b0[:length]
    b1 = hashlib.blake2s(nonce + b"\x01", key=key, digest_size=8).digest()
    return (b0 + b1)[:length]


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    """Fast XOR using Python arbitrary-precision big-endian int conversion."""
    n = len(a)
    if n == 0:
        return b""
    ia = int.from_bytes(a, "big")
    ib = int.from_bytes(b, "big")
    return (ia ^ ib).to_bytes(n, "big")


def _compute_tag(session_key: bytes, header_plain: bytes, body: bytes) -> bytes:
    """Compute 4-byte anti-corrupt Trailer Tag covering header + body."""
    h = hashlib.blake2s(key=session_key[:32], digest_size=TRAILER_TAG_SIZE)
    h.update(header_plain)
    h.update(body)
    return h.digest()


def random_pad_len(msg_type: MsgType, explicit_pad: Optional[int] = None) -> int:
    """Return zero-latency tail padding length: video 0..24 B, control 8..64 B."""
    if explicit_pad is not None:
        if not (0 <= explicit_pad <= MAX_PAD_LEN):
            raise ValueError(f"pad_len out of range 0..{MAX_PAD_LEN}: {explicit_pad}")
        return explicit_pad
    if msg_type in _CTRL_TYPES:
        return 8 + (os.urandom(1)[0] % 57)  # 8..64 inclusive
    return os.urandom(1)[0] % 25  # 0..24 inclusive


@dataclass(slots=True)
class PacketHeader:
    """Decoded 16-byte HN fixed header."""
    nonce: bytes
    ver: int
    wire_type: WireType
    msg_type: MsgType
    flags: int
    epoch: int
    seq: int
    fec_w: int
    fec_idx: int
    pad_len: int
    reserved: int = 0


def encode_packet(
    msg_type: MsgType,
    payload: bytes,
    *,
    seq: int = 0,
    epoch: int = 0,
    fec_w: int = 0,
    fec_idx: int = 0,
    flags: int = 0,
    anti_corrupt_tag: bool = True,
    pad_len: Optional[int] = None,
    dual_send_overlap: bool = False,
    nonce: Optional[bytes] = None,
    session_key: bytes = DEFAULT_SESSION_KEY,
    ver: int = PROTO_VERSION,
) -> bytes:
    """Encode a HysteriaNet packet with 16B header, [8..48) BLAKE2s mask, optional 4B tag & pad."""
    wire_type, subtype = _MSG_TO_WIRE[msg_type]
    if nonce is None:
        nonce = os.urandom(NONCE_SIZE)
    elif len(nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must be {NONCE_SIZE} bytes")

    actual_pad_len = random_pad_len(msg_type, pad_len)
    hdr_flags = flags & 0x07
    if anti_corrupt_tag:
        hdr_flags |= FLAG_ANTI_CORRUPT_TAG
    if actual_pad_len > 0:
        hdr_flags |= FLAG_PADDING_PRESENT
    if dual_send_overlap:
        hdr_flags |= FLAG_DUAL_SEND_OVERLAP

    vtf = ((ver & 0x03) << 6) | ((int(wire_type) & 0x07) << 3) | (hdr_flags & 0x07)
    fec_byte = ((fec_w & 0x0F) << 4) | (fec_idx & 0x0F)
    pad_res = ((actual_pad_len & 0x7F) << 1) | 0

    header_plain = nonce + _HDR_TAIL_STRUCT.pack(
        vtf,
        epoch & 0xFF,
        seq & 0xFFFFFFFF,
        fec_byte,
        pad_res,
    )

    body = payload if subtype is None else bytes((subtype,)) + payload
    trailer = _compute_tag(session_key, header_plain, body) if (hdr_flags & FLAG_ANTI_CORRUPT_TAG) else b""
    pad = os.urandom(actual_pad_len) if actual_pad_len > 0 else b""

    raw = header_plain + body + trailer + pad
    mask_n = min(len(raw), MASK_END_OFFSET) - NONCE_SIZE
    if mask_n > 0:
        ks = _derive_mask(session_key, nonce, mask_n)
        masked_slice = _xor_bytes(raw[NONCE_SIZE:NONCE_SIZE + mask_n], ks)
        return raw[:NONCE_SIZE] + masked_slice + raw[NONCE_SIZE + mask_n:]
    return raw


def decode_packet(
    raw: bytes,
    *,
    session_key: bytes = DEFAULT_SESSION_KEY,
    verify_tag: bool = True,
) -> Optional[Tuple[PacketHeader, bytes]]:
    """Decode and unmask a HysteriaNet packet. Returns None if malformed or tag fails."""
    total_len = len(raw)
    if total_len < HEADER_SIZE:
        return None

    nonce = raw[:NONCE_SIZE]
    mask_n = min(total_len, MASK_END_OFFSET) - NONCE_SIZE
    ks = _derive_mask(session_key, nonce, mask_n)
    unmasked_slice = _xor_bytes(raw[NONCE_SIZE:NONCE_SIZE + mask_n], ks)
    plain = nonce + unmasked_slice + raw[NONCE_SIZE + mask_n:]

    header_plain = plain[:HEADER_SIZE]
    vtf, epoch, seq, fec_byte, pad_res = _HDR_TAIL_STRUCT.unpack_from(header_plain, NONCE_SIZE)
    ver = (vtf >> 6) & 0x03
    if ver != PROTO_VERSION:
        return None
    wire_type_val = (vtf >> 3) & 0x07
    flags = vtf & 0x07
    fec_w = (fec_byte >> 4) & 0x0F
    fec_idx = fec_byte & 0x0F
    pad_len = (pad_res >> 1) & 0x7F
    reserved = pad_res & 0x01

    try:
        wire_type = WireType(wire_type_val)
    except ValueError:
        return None

    # Validate pad length and optional trailer tag
    has_tag = bool(flags & FLAG_ANTI_CORRUPT_TAG)
    min_overhead = HEADER_SIZE + (TRAILER_TAG_SIZE if has_tag else 0) + pad_len
    if total_len < min_overhead:
        return None

    end_of_body_and_tag = total_len - pad_len if pad_len > 0 else total_len
    if has_tag:
        body = plain[HEADER_SIZE:end_of_body_and_tag - TRAILER_TAG_SIZE]
        tag = plain[end_of_body_and_tag - TRAILER_TAG_SIZE:end_of_body_and_tag]
        if verify_tag:
            expected = _compute_tag(session_key, header_plain, body)
            if tag != expected:
                return None
    else:
        body = plain[HEADER_SIZE:end_of_body_and_tag]

    # Map wire_type (+ optional subtype byte) back to MsgType
    if wire_type == WireType.DATA:
        msg_type = MsgType.DATA
        payload = body
    elif wire_type == WireType.FEC_PARITY:
        msg_type = MsgType.FEC_PARITY
        payload = body
    elif wire_type == WireType.INPUT_FAST:
        msg_type = MsgType.INPUT_FAST
        payload = body
    else:
        if len(body) < 1:
            return None
        subtype = body[0]
        msg_type = _WIRE_SUB_TO_MSG.get((wire_type, subtype))
        if msg_type is None:
            return None
        payload = body[1:]

    hdr = PacketHeader(
        nonce=nonce,
        ver=ver,
        wire_type=wire_type,
        msg_type=msg_type,
        flags=flags,
        epoch=epoch,
        seq=seq,
        fec_w=fec_w,
        fec_idx=fec_idx,
        pad_len=pad_len,
        reserved=reserved,
    )
    return hdr, payload
