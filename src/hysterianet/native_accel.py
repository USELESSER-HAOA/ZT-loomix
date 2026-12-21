"""ctypes bindings for HysteriaNet C11 native data-plane acceleration library.

All functions degrade gracefully when the compiled native library/binary is absent
(no exceptions on import or fallback).
"""

from __future__ import annotations

import ctypes
import os
import sys
import time
from pathlib import Path
from typing import List, Optional, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_BUILD_DIR = _REPO_ROOT / "native" / "build"

_LIB: Optional[ctypes.CDLL] = None
_LIB_PATH: Optional[Path] = None
_LOAD_ATTEMPTED = False


def _candidate_lib_paths() -> List[Path]:
    names = (
        ["hysteria_native.dll", "libhysteria_native.dll"]
        if sys.platform == "win32"
        else ["libhysteria_native.so", "libhysteria_native.dylib"]
    )
    paths: List[Path] = []
    env_dir = os.environ.get("HYSTERIANET_NATIVE_DIR")
    if env_dir:
        base = Path(env_dir)
        for n in names:
            paths.append(base / n)
    for n in names:
        paths.append(_BUILD_DIR / n)
    return paths


def _load_library() -> Optional[ctypes.CDLL]:
    global _LIB, _LIB_PATH, _LOAD_ATTEMPTED
    if _LOAD_ATTEMPTED:
        return _LIB
    _LOAD_ATTEMPTED = True

    for path in _candidate_lib_paths():
        if not path.is_file():
            continue
        try:
            lib = ctypes.CDLL(str(path))
            # int hn_rs_encode(const uint8_t *src_flat, int k, int m, int pkt_len, uint8_t *parity_flat)
            lib.hn_rs_encode.argtypes = [
                ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p
            ]
            lib.hn_rs_encode.restype = ctypes.c_int

            # int hn_rs_decode(uint8_t *src_flat, const uint8_t *src_present,
            #                  const uint8_t *par_flat, const uint8_t *par_present,
            #                  int k, int m, int pkt_len)
            lib.hn_rs_decode.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                ctypes.c_int, ctypes.c_int, ctypes.c_int,
            ]
            lib.hn_rs_decode.restype = ctypes.c_int

            # void hn_xor_mask_48(uint8_t *buf, int len, const uint8_t *keystream)
            lib.hn_xor_mask_48.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p]
            lib.hn_xor_mask_48.restype = None

            # Pacer API
            lib.hn_pacer_create.argtypes = [ctypes.c_double, ctypes.c_int, ctypes.c_int]
            lib.hn_pacer_create.restype = ctypes.c_void_p

            lib.hn_pacer_set_rate.argtypes = [ctypes.c_void_p, ctypes.c_double]
            lib.hn_pacer_set_rate.restype = None

            lib.hn_pacer_reserve.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.hn_pacer_reserve.restype = ctypes.c_double

            lib.hn_pacer_pace.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.hn_pacer_pace.restype = ctypes.c_double

            lib.hn_pacer_destroy.argtypes = [ctypes.c_void_p]
            lib.hn_pacer_destroy.restype = None

            _LIB = lib
            _LIB_PATH = path
            return _LIB
        except Exception:
            continue
    return None


def is_available() -> bool:
    """Return True if the compiled C11 FEC/pacer shared library is loaded."""
    return _load_library() is not None


def library_path() -> Optional[str]:
    """Return the loaded shared library path, or None if unavailable."""
    _load_library()
    return str(_LIB_PATH) if _LIB_PATH is not None else None


def find_native_udp_binary() -> Optional[str]:
    """Locate the standalone native UDP engine executable (hysteria_udp[.exe])."""
    names = ["hysteria_udp.exe", "hysteria_udp"] if sys.platform == "win32" else ["hysteria_udp"]
    env_dir = os.environ.get("HYSTERIANET_NATIVE_DIR")
    candidates: List[Path] = []
    if env_dir:
        base = Path(env_dir)
        for n in names:
            candidates.append(base / n)
    for n in names:
        candidates.append(_BUILD_DIR / n)
    for p in candidates:
        if p.is_file():
            if sys.platform == "win32" or os.access(p, os.X_OK):
                return str(p)
    return None


def rs_encode_block(
    src_list: Sequence[bytes],
    m: int,
    pkt_len: int,
) -> Optional[List[bytes]]:
    """Encode k source shards (padded to pkt_len) into m Cauchy RS parity shards.

    Returns a list of m bytes objects (each length pkt_len), or None if the native
    library is unavailable or arguments are out of range.
    """
    lib = _load_library()
    if lib is None:
        return None
    k = len(src_list)
    if k < 1 or k > 16 or m < 0 or m > 16 or pkt_len < 0:
        return None
    if m == 0:
        return []
    if pkt_len == 0:
        return [b""] * m

    src_flat = bytearray(k * pkt_len)
    for i, pkt in enumerate(src_list):
        plen = len(pkt)
        off = i * pkt_len
        if plen >= pkt_len:
            src_flat[off:off + pkt_len] = pkt[:pkt_len]
        else:
            src_flat[off:off + plen] = pkt

    par_flat = ctypes.create_string_buffer(m * pkt_len)
    src_buf = (ctypes.c_char * (k * pkt_len)).from_buffer(src_flat)
    rc = lib.hn_rs_encode(src_buf, k, m, pkt_len, par_flat)
    if rc != 0:
        return None

    raw = par_flat.raw
    return [raw[p * pkt_len:(p + 1) * pkt_len] for p in range(m)]


def rs_decode_block(
    src_slots: Sequence[Optional[bytes]],
    par_slots: Sequence[Optional[bytes]],
    k: int,
    m: int,
    pkt_len: int,
) -> Optional[List[bytes]]:
    """Recover missing source shards using C11 GF(256) Cauchy RS decoding.

    Returns a list of k bytes objects (each length pkt_len) on success, or None if
    the block is unrecoverable or the native library is unavailable.
    """
    lib = _load_library()
    if lib is None:
        return None
    if k < 1 or k > 16 or m < 0 or m > 16 or pkt_len < 0:
        return None

    src_flat = bytearray(k * pkt_len)
    src_present = bytearray(k)
    for i in range(k):
        pkt = src_slots[i] if i < len(src_slots) else None
        if pkt is not None:
            src_present[i] = 1
            plen = len(pkt)
            off = i * pkt_len
            if plen >= pkt_len:
                src_flat[off:off + pkt_len] = pkt[:pkt_len]
            else:
                src_flat[off:off + plen] = pkt

    par_flat = bytearray(max(1, m * pkt_len))
    par_present = bytearray(max(1, m))
    for p in range(m):
        pkt = par_slots[p] if p < len(par_slots) else None
        if pkt is not None:
            par_present[p] = 1
            plen = len(pkt)
            off = p * pkt_len
            if plen >= pkt_len:
                par_flat[off:off + pkt_len] = pkt[:pkt_len]
            else:
                par_flat[off:off + plen] = pkt

    src_c = (ctypes.c_char * len(src_flat)).from_buffer(src_flat) if src_flat else None
    src_p_c = (ctypes.c_char * k).from_buffer(src_present)
    par_c = (ctypes.c_char * len(par_flat)).from_buffer(par_flat)
    par_p_c = (ctypes.c_char * len(par_present)).from_buffer(par_present)

    rc = lib.hn_rs_decode(src_c, src_p_c, par_c, par_p_c, k, m, pkt_len)
    if rc < 0:
        return None
    return [bytes(src_flat[i * pkt_len:(i + 1) * pkt_len]) for i in range(k)]


def xor_mask_48(buf: bytes | bytearray, ks: bytes) -> bytes:
    """XOR the first min(len(buf), 48) bytes of buf with keystream ks."""
    n = len(buf)
    if n == 0:
        return b""
    m = min(n, 48, len(ks))
    lib = _load_library()
    if lib is not None and m > 0:
        out = bytearray(buf)
        c_buf = (ctypes.c_char * n).from_buffer(out)
        lib.hn_xor_mask_48(c_buf, m, ks)
        return bytes(out)
    # Graceful pure-Python fallback
    out = bytearray(buf)
    for i in range(m):
        out[i] ^= ks[i]
    return bytes(out)


class NativeGCRAPacer:
    """Microsecond-precision GCRA pacer backed by C11 native library.

    Falls back cleanly to pure-Python GCRA pacing when the native library is absent.
    """

    def __init__(
        self,
        rate_mbps: float,
        burst_packets: int = 2,
        ref_packet_bytes: int = 1300,
    ) -> None:
        self.rate_mbps = max(0.01, float(rate_mbps))
        self.burst_packets = max(1, int(burst_packets))
        self.ref_packet_bytes = max(64, int(ref_packet_bytes))
        self._lib = _load_library()
        self._handle: Optional[int] = None
        self._tat: float = time.perf_counter()
        if self._lib is not None:
            h = self._lib.hn_pacer_create(
                ctypes.c_double(self.rate_mbps),
                ctypes.c_int(self.burst_packets),
                ctypes.c_int(self.ref_packet_bytes),
            )
            if h:
                self._handle = h

    @property
    def is_native(self) -> bool:
        return self._handle is not None and self._lib is not None

    def set_rate_mbps(self, rate_mbps: float) -> None:
        self.rate_mbps = max(0.01, float(rate_mbps))
        if self._handle is not None and self._lib is not None:
            self._lib.hn_pacer_set_rate(ctypes.c_void_p(self._handle), ctypes.c_double(self.rate_mbps))

    def _py_reserve(self, packet_bytes: int) -> float:
        now = time.perf_counter()
        emission = (packet_bytes * 8.0) / (self.rate_mbps * 1_000_000.0)
        burst_off = ((self.ref_packet_bytes * 8.0) / (self.rate_mbps * 1_000_000.0)) * self.burst_packets
        new_tat = max(self._tat, now) + emission
        allow_at = new_tat - burst_off
        wait = allow_at - now
        self._tat = new_tat
        return wait if wait > 0.0 else 0.0

    def reserve(self, packet_bytes: int) -> float:
        if packet_bytes <= 0:
            return 0.0
        if self._handle is not None and self._lib is not None:
            return float(self._lib.hn_pacer_reserve(ctypes.c_void_p(self._handle), ctypes.c_int(packet_bytes)))
        return self._py_reserve(packet_bytes)

    def pace(self, packet_bytes: int) -> float:
        if packet_bytes <= 0:
            return 0.0
        if self._handle is not None and self._lib is not None:
            return float(self._lib.hn_pacer_pace(ctypes.c_void_p(self._handle), ctypes.c_int(packet_bytes)))
        wait = self._py_reserve(packet_bytes)
        if wait > 0.0:
            target = time.perf_counter() + wait
            if wait > 0.002:
                time.sleep(wait - 0.001)
            while time.perf_counter() < target:
                pass
        return wait

    def close(self) -> None:
        if self._handle is not None and self._lib is not None:
            self._lib.hn_pacer_destroy(ctypes.c_void_p(self._handle))
            self._handle = None

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


__all__ = [
    "is_available",
    "library_path",
    "find_native_udp_binary",
    "rs_encode_block",
    "rs_decode_block",
    "xor_mask_48",
    "NativeGCRAPacer",
]
