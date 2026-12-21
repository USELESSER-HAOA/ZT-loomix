"""Protocol-compatible mock Sunshine server (pure Python 3 stdlib).

Implements Moonlight/Sunshine pairing, mTLS control, RTSP negotiation, and
60fps RTP + NV_VIDEO_PACKET streaming WITHOUT touching the user's real Sunshine
configuration or display.

Zero pip dependencies (works on Windows Python 3.10 without `cryptography`):
  - Pure-Python FIPS-197 AES-128-ECB for the 5-step PIN pairing challenge.
  - Pure-Python DER X.509 signature extraction for pairing hash computation.
  - System `openssl` (or Git's `C:\\Program Files\\Git\\usr\\bin\\openssl.exe`)
    for self-signed RSA-2048 X.509 cert generation and RSA-SHA256 sign/verify.
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import os
import re
import secrets
import shutil
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape as xml_escape

# ---------------------------------------------------------------------------
# Moonlight RTP + NV_VIDEO_PACKET constants
# ---------------------------------------------------------------------------

RTP_HEADER_STRUCT = struct.Struct("!BBHII")  # 12 bytes
NV_VIDEO_PACKET_STRUCT = struct.Struct("!IIBBBB I".replace("!", "<").replace(" ", ""))  # 16 bytes LE

NV_FLAG_CONTAINS_PIC_DATA = 0x01
NV_FLAG_EOF = 0x02
NV_FLAG_SOF = 0x04
NV_FLAG_IDR = 0x08  # Convenience bit alongside Annex-B IDR NAL prefix

ANNEXB_IDR_PREFIX = b"\x00\x00\x00\x01\x65\x88\x84\x00"  # H.264 IDR slice NAL header
ANNEXB_P_PREFIX = b"\x00\x00\x00\x01\x41\x9a\x24\x6c"    # H.264 non-IDR P slice NAL header

# ---------------------------------------------------------------------------
# Pure-Python FIPS-197 AES-128-ECB (zero pip dependencies)
# ---------------------------------------------------------------------------

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_AES_INV_SBOX = [0] * 256
for _i, _v in enumerate(_AES_SBOX):
    _AES_INV_SBOX[_v] = _i
_AES_INV_SBOX = tuple(_AES_INV_SBOX)

_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


def _aes128_expand_key(key: bytes) -> List[List[int]]:
    if len(key) != 16:
        raise ValueError(f"AES-128 key must be 16 bytes, got {len(key)}")
    w = list(key)
    for i in range(4, 44):
        temp = w[4 * (i - 1): 4 * i]
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[1]] ^ _AES_RCON[(i // 4) - 1],
                    _AES_SBOX[temp[2]],
                    _AES_SBOX[temp[3]],
                    _AES_SBOX[temp[0]]]
        for j in range(4):
            w.append(w[4 * (i - 4) + j] ^ temp[j])
    return [w[16 * r: 16 * (r + 1)] for r in range(11)]


def _aes128_enc_block(block: bytes, rk: List[List[int]]) -> bytes:
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 11):
        # SubBytes
        s = [_AES_SBOX[b] for b in s]
        # ShiftRows (column-major)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        # MixColumns (skip on final round)
        if r < 10:
            ns = [0] * 16
            for c in range(4):
                o = c * 4
                a0, a1, a2, a3 = s[o], s[o + 1], s[o + 2], s[o + 3]
                ns[o] = _xtime(a0) ^ _xtime(a1) ^ a1 ^ a2 ^ a3
                ns[o + 1] = a0 ^ _xtime(a1) ^ _xtime(a2) ^ a2 ^ a3
                ns[o + 2] = a0 ^ a1 ^ _xtime(a2) ^ _xtime(a3) ^ a3
                ns[o + 3] = _xtime(a0) ^ a0 ^ a1 ^ a2 ^ _xtime(a3)
            s = ns
        # AddRoundKey
        k = rk[r]
        s = [s[i] ^ k[i] for i in range(16)]
    return bytes(s)


def _aes128_dec_block(block: bytes, rk: List[List[int]]) -> bytes:
    s = [block[i] ^ rk[10][i] for i in range(16)]
    for r in range(9, -1, -1):
        # InvShiftRows
        s = [
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
        ]
        # InvSubBytes
        s = [_AES_INV_SBOX[b] for b in s]
        # AddRoundKey
        k = rk[r]
        s = [s[i] ^ k[i] for i in range(16)]
        # InvMixColumns (skip on round 0)
        if r > 0:
            ns = [0] * 16
            for c in range(4):
                o = c * 4
                a0, a1, a2, a3 = s[o], s[o + 1], s[o + 2], s[o + 3]
                ns[o] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
                ns[o + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
                ns[o + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
                ns[o + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
            s = ns
    return bytes(s)


def aes128_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    """Encrypt data (multiple of 16 bytes, or zero-padded if unaligned) with AES-128-ECB."""
    if len(data) % 16 != 0:
        data = data + b"\x00" * (16 - (len(data) % 16))
    rk = _aes128_expand_key(key)
    out = bytearray()
    for i in range(0, len(data), 16):
        out.extend(_aes128_enc_block(data[i:i + 16], rk))
    return bytes(out)


def aes128_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    """Decrypt data (multiple of 16 bytes) with AES-128-ECB."""
    if len(data) % 16 != 0:
        raise ValueError(f"AES-128-ECB ciphertext length must be multiple of 16, got {len(data)}")
    rk = _aes128_expand_key(key)
    out = bytearray()
    for i in range(0, len(data), 16):
        out.extend(_aes128_dec_block(data[i:i + 16], rk))
    return bytes(out)


# ---------------------------------------------------------------------------
# OpenSSL + pure-Python X.509 DER signature helper
# ---------------------------------------------------------------------------

def find_openssl() -> str:
    """Locate an OpenSSL executable on Windows/Linux/macOS."""
    which = shutil.which("openssl")
    if which:
        return which
    candidates = [
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        "/usr/bin/openssl",
        "/usr/local/bin/openssl",
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    raise RuntimeError("openssl binary not found; install OpenSSL or Git for Windows")


def _read_der_tlv(data: bytes, offset: int) -> Tuple[int, int, int, int]:
    """Return (tag, header_len, content_len, next_offset)."""
    tag = data[offset]
    b = data[offset + 1]
    if b < 0x80:
        return tag, 2, b, offset + 2 + b
    num_bytes = b & 0x7F
    length = int.from_bytes(data[offset + 2: offset + 2 + num_bytes], "big")
    hdr_len = 2 + num_bytes
    return tag, hdr_len, length, offset + hdr_len + length


def extract_x509_signature(cert_der: bytes) -> bytes:
    """Extract raw signatureValue bytes from an X.509 DER certificate (ASN.1)."""
    tag, hdr_len, _, _ = _read_der_tlv(cert_der, 0)
    if tag != 0x30:
        raise ValueError("Invalid X.509 DER: outer element is not SEQUENCE")
    pos = hdr_len
    # Skip tbsCertificate
    _, _, _, pos = _read_der_tlv(cert_der, pos)
    # Skip signatureAlgorithm
    _, _, _, pos = _read_der_tlv(cert_der, pos)
    # Read signatureValue BIT STRING (tag 0x03)
    sig_tag, sig_hdr, sig_len, _ = _read_der_tlv(cert_der, pos)
    if sig_tag != 0x03:
        raise ValueError(f"Invalid X.509 DER: expected BIT STRING (0x03), got 0x{sig_tag:02x}")
    # First byte of BIT STRING content is number of unused bits (normally 0)
    sig_start = pos + sig_hdr + 1
    return cert_der[sig_start: pos + sig_hdr + sig_len]


def pem_to_der(pem: bytes) -> bytes:
    import base64
    lines = []
    in_body = False
    for line in pem.decode("ascii", errors="ignore").splitlines():
        line = line.strip()
        if line.startswith("-----BEGIN"):
            in_body = True
            continue
        if line.startswith("-----END"):
            break
        if in_body:
            lines.append(line)
    return base64.b64decode("".join(lines))


def generate_self_signed_cert(
    openssl_bin: str,
    out_dir: Path,
    prefix: str = "sunshine",
    cn: str = "MockSunshine",
) -> Tuple[Path, Path]:
    """Generate a self-signed RSA-2048 X.509 certificate and private key."""
    cert_path = out_dir / f"{prefix}.crt"
    key_path = out_dir / f"{prefix}.key"
    cmd = [
        openssl_bin, "req", "-x509", "-newkey", "rsa:2048",
        "-nodes",
        "-keyout", str(key_path),
        "-out", str(cert_path),
        "-days", "365",
        "-subj", f"/CN={cn}",
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl cert generation failed: {proc.stderr.decode(errors='ignore')}")
    return cert_path, key_path


def openssl_rsa_sha256_sign(openssl_bin: str, key_path: Path, data: bytes) -> bytes:
    """Sign data using PKCS#1 v1.5 RSA-SHA256 via openssl."""
    cmd = [openssl_bin, "dgst", "-sha256", "-sign", str(key_path)]
    proc = subprocess.run(cmd, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl sign failed: {proc.stderr.decode(errors='ignore')}")
    return proc.stdout


def openssl_rsa_sha256_verify(openssl_bin: str, cert_pem: bytes, data: bytes, signature: bytes) -> bool:
    """Verify PKCS#1 v1.5 RSA-SHA256 signature against an X.509 PEM certificate."""
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        cert_f = td_path / "client.crt"
        pub_f = td_path / "client.pub"
        sig_f = td_path / "sig.bin"
        cert_f.write_bytes(cert_pem)
        sig_f.write_bytes(signature)
        p1 = subprocess.run(
            [openssl_bin, "x509", "-in", str(cert_f), "-pubkey", "-noout"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        if p1.returncode != 0:
            return False
        pub_f.write_bytes(p1.stdout)
        p2 = subprocess.run(
            [openssl_bin, "dgst", "-sha256", "-verify", str(pub_f), "-signature", str(sig_f)],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        return p2.returncode == 0


# ---------------------------------------------------------------------------
# Pairing state & XML helpers
# ---------------------------------------------------------------------------

def _xml_root(inner: str, status_code: int = 200) -> bytes:
    doc = f'<?xml version="1.0" encoding="utf-8"?>\n<root status_code="{status_code}">\n{inner}\n</root>\n'
    return doc.encode("utf-8")


@dataclass
class _PairingSession:
    uniqueid: str
    stage: int = 0
    salt: bytes = b""
    aes_key: bytes = b""
    client_cert_pem: bytes = b""
    client_cert_der: bytes = b""
    client_cert_sig: bytes = b""
    server_secret: bytes = b""
    server_challenge: bytes = b""
    client_hash: bytes = b""
    paired: bool = False


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ---------------------------------------------------------------------------
# MockSunshineServer
# ---------------------------------------------------------------------------

class MockSunshineServer:
    """Protocol-accurate mock Sunshine server for headless automated E2E tests."""

    def __init__(
        self,
        bind_ip: str = "127.0.0.1",
        http_port: int = 47989,
        https_port: int = 47984,
        rtsp_port: int = 48010,
        video_port: int = 47998,
        audio_port: int = 48000,
        control_port: int = 47999,
        auto_pin: str = "1234",
        bitrate_mbps: float = 15.0,
        fps: int = 60,
        packetsize: int = 1200,
        gop_frames: int = 60,
        idr_burst_multiplier: float = 3.0,
        hostname: str = "MockSunshine-PC",
        enable_audio: bool = True,
        work_dir: Optional[Path] = None,
    ) -> None:
        self.bind_ip = bind_ip
        self.http_port = http_port
        self.https_port = https_port
        self.rtsp_port = rtsp_port
        self.video_port = video_port
        self.audio_port = audio_port
        self.control_port = control_port
        self.auto_pin = auto_pin
        self.bitrate_mbps = float(bitrate_mbps)
        self.fps = max(1, int(fps))
        self.packetsize = max(128, min(1350, int(packetsize)))
        self.gop_frames = max(1, int(gop_frames))
        self.idr_burst_multiplier = max(1.0, float(idr_burst_multiplier))
        self.hostname = hostname
        self.enable_audio = enable_audio

        self._uniqueid = "01234567-89AB-CDEF-0123-456789ABCDEF"
        self._mac = "02:48:59:53:54:01"
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._streaming_event = threading.Event()

        self._temp_dir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._work_dir = work_dir
        self._openssl_bin = find_openssl()
        self.cert_path: Optional[Path] = None
        self.key_path: Optional[Path] = None
        self.server_cert_pem: bytes = b""
        self.server_cert_der: bytes = b""
        self.server_cert_sig: bytes = b""

        self._pairing: Dict[str, _PairingSession] = {}
        self._loaded_client_cert_hashes: set[str] = set()
        self._current_game: int = 0
        self._session_rikey: str = ""
        self._session_rikeyid: str = ""
        self._launch_params: Dict[str, Any] = {}

        # Client UDP endpoints (learned from RTSP client_port or incoming UDP pings)
        self._client_video_addr: Optional[Tuple[str, int]] = None
        self._client_audio_addr: Optional[Tuple[str, int]] = None
        self._client_control_addr: Optional[Tuple[str, int]] = None

        # Servers / sockets / threads
        self._http_server: Optional[_ThreadedHTTPServer] = None
        self._https_server: Optional[_ThreadedHTTPServer] = None
        self._https_ctx: Optional[ssl.SSLContext] = None
        self._rtsp_sock: Optional[socket.socket] = None
        self._video_sock: Optional[socket.socket] = None
        self._audio_sock: Optional[socket.socket] = None
        self._control_sock: Optional[socket.socket] = None
        self._threads: List[threading.Thread] = []
        self._stream_thread: Optional[threading.Thread] = None

        # Stats
        self.stats_lock = threading.Lock()
        self.video_packets_sent = 0
        self.video_bytes_sent = 0
        self.video_frames_sent = 0
        self.idr_frames_sent = 0
        self.audio_packets_sent = 0
        self.video_pings_rx = 0
        self.audio_pings_rx = 0
        self.control_pkts_rx = 0
        self.rtsp_commands: List[str] = []
        self.pairing_events: List[str] = []
        self.http_requests = 0
        self.https_requests = 0
        self.stream_started_at: Optional[float] = None
        self.stream_stopped_at: Optional[float] = None
        self._created_at: float = time.monotonic()
        self.bitrate_history: List[Dict[str, float]] = [
            {"t_sec": 0.0, "bitrate_mbps": round(self.bitrate_mbps, 3)}
        ]

    def set_bitrate_mbps(self, new_mbps: float) -> float:
        """Thread-safe dynamic bitrate adjustment clamped to [1.0, 1000.0] Mbps."""
        clamped = max(1.0, min(1000.0, float(new_mbps)))
        now = time.monotonic()
        with self._lock:
            prev = self.bitrate_mbps
            self.bitrate_mbps = clamped
        with self.stats_lock:
            t_ref = self.stream_started_at if self.stream_started_at is not None else self._created_at
            elapsed = max(0.0, now - t_ref)
            if abs(clamped - prev) >= 1e-3 or len(self.bitrate_history) == 0:
                if len(self.bitrate_history) < 2000:
                    self.bitrate_history.append({
                        "t_sec": round(elapsed, 3),
                        "bitrate_mbps": round(clamped, 3),
                    })
        return clamped

    def _init_certs(self) -> None:
        if self._work_dir is None:
            self._temp_dir = tempfile.TemporaryDirectory(prefix="mock_sunshine_")
            cert_dir = Path(self._temp_dir.name)
        else:
            cert_dir = Path(self._work_dir)
            cert_dir.mkdir(parents=True, exist_ok=True)
        self.cert_path, self.key_path = generate_self_signed_cert(
            self._openssl_bin, cert_dir, prefix="mock_sunshine", cn=self.hostname,
        )
        self.server_cert_pem = self.cert_path.read_bytes()
        self.server_cert_der = pem_to_der(self.server_cert_pem)
        self.server_cert_sig = extract_x509_signature(self.server_cert_der)

    def _make_http_handler(self, is_https: bool):
        srv = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                pass

            def _send_xml(self, payload: bytes, code: int = 200) -> None:
                self.send_response(code)
                self.send_header("Content-Type", "application/xml; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)

            def _peer_cert_der(self) -> Optional[bytes]:
                if not is_https:
                    return None
                try:
                    return self.connection.getpeercert(binary_form=True)  # type: ignore[attr-defined]
                except Exception:
                    return None

            def do_GET(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                path = parsed.path
                with srv.stats_lock:
                    if is_https:
                        srv.https_requests += 1
                    else:
                        srv.http_requests += 1

                if path == "/serverinfo":
                    body = srv._handle_serverinfo(is_https)
                    self._send_xml(body)
                    return

                if path == "/pair":
                    body, code = srv._handle_pair(qs, is_https, self._peer_cert_der())
                    self._send_xml(body, code)
                    return

                if not is_https:
                    self._send_xml(_xml_root("<error>HTTPS mTLS required</error>", 401), 401)
                    return

                uid = qs.get("uniqueid", [""])[0]
                if not srv._is_client_authorized(uid, self._peer_cert_der()):
                    self._send_xml(_xml_root("<error>Client not paired</error>", 401), 401)
                    return

                if path == "/applist":
                    self._send_xml(srv._handle_applist())
                elif path == "/launch" or path == "/resume":
                    self._send_xml(srv._handle_launch(qs))
                elif path == "/cancel":
                    self._send_xml(srv._handle_cancel())
                else:
                    self._send_xml(_xml_root("<error>Not found</error>", 404), 404)

            def _send_json(self, obj: Dict[str, Any], code: int = 200) -> None:
                import json as _json
                payload = _json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self) -> None:
                import json as _json
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path.rstrip("/") or "/"
                if path == "/control/bitrate" and not is_https:
                    try:
                        clen = int(self.headers.get("Content-Length", "0") or "0")
                    except ValueError:
                        clen = 0
                    if clen <= 0 or clen > 4096:
                        self._send_json({"ok": False, "error": "invalid_content_length"}, 400)
                        return
                    raw = self.rfile.read(clen)
                    try:
                        req = _json.loads(raw.decode("utf-8"))
                        if not isinstance(req, dict) or "bitrate_mbps" not in req:
                            raise ValueError("missing bitrate_mbps")
                        new_val = srv.set_bitrate_mbps(float(req["bitrate_mbps"]))
                    except Exception as exc:
                        self._send_json({"ok": False, "error": str(exc)}, 400)
                        return
                    self._send_json({"ok": True, "bitrate_mbps": round(new_val, 3)}, 200)
                    return
                self._send_json({"ok": False, "error": "not_found"}, 404)

        return Handler

    def _is_client_authorized(self, uid: str, peer_der: Optional[bytes]) -> bool:
        if not peer_der:
            return False
        with self._lock:
            if uid and uid in self._pairing:
                ps = self._pairing[uid]
                if ps.paired and ps.client_cert_der == peer_der:
                    return True
            for ps in self._pairing.values():
                if ps.paired and ps.client_cert_der == peer_der:
                    return True
        return False

    def _handle_serverinfo(self, is_https: bool) -> bytes:
        with self._lock:
            is_paired = any(p.paired for p in self._pairing.values())
            cur_game = self._current_game
        state = "SUNSHINE_SERVER_BUSY" if cur_game else "SUNSHINE_SERVER_FREE"
        inner = "\n".join([
            f"  <hostname>{xml_escape(self.hostname)}</hostname>",
            "  <appversion>7.1.431.-1</appversion>",
            "  <GfeVersion>3.23.0.74</GfeVersion>",
            f"  <uniqueid>{xml_escape(self._uniqueid)}</uniqueid>",
            f"  <HttpsPort>{self.https_port}</HttpsPort>",
            f"  <ExternalPort>{self.http_port}</ExternalPort>",
            "  <MaxLumaPixelsHEVC>1869449984</MaxLumaPixelsHEVC>",
            f"  <mac>{self._mac}</mac>",
            f"  <LocalIP>{self.bind_ip}</LocalIP>",
            "  <ServerCodecModeSupport>196867</ServerCodecModeSupport>",
            f"  <PairStatus>{1 if is_paired else 0}</PairStatus>",
            f"  <currentgame>{cur_game}</currentgame>",
            f"  <state>{state}</state>",
            "  <SunshineVersion>2026.000.000000.mock</SunshineVersion>",
        ])
        return _xml_root(inner, 200)

    def _register_client_cert_in_ssl(self, cert_pem: bytes) -> None:
        if self._https_ctx is None:
            return
        digest = hashlib.sha256(cert_pem).hexdigest()
        with self._lock:
            if digest in self._loaded_client_cert_hashes:
                return
            try:
                self._https_ctx.load_verify_locations(cadata=cert_pem.decode("ascii"))
                self._loaded_client_cert_hashes.add(digest)
            except ssl.SSLError:
                self._loaded_client_cert_hashes.add(digest)

    def _handle_pair(
        self,
        qs: Dict[str, List[str]],
        is_https: bool,
        peer_der: Optional[bytes],
    ) -> Tuple[bytes, int]:
        uid = qs.get("uniqueid", ["default"])[0]
        phrase = qs.get("phrase", [""])[0]

        # Step 1: getservercert
        if phrase == "getservercert":
            salt_hex = qs.get("salt", [""])[0]
            cert_hex = qs.get("clientcert", [""])[0]
            if not salt_hex or not cert_hex:
                return _xml_root("  <paired>0</paired>", 400), 400
            try:
                salt = bytes.fromhex(salt_hex)
                client_pem = bytes.fromhex(cert_hex)
                client_der = pem_to_der(client_pem)
                client_sig = extract_x509_signature(client_der)
            except Exception as exc:
                return _xml_root(f"  <paired>0</paired>\n  <error>{xml_escape(str(exc))}</error>", 400), 400

            aes_key = hashlib.sha256(salt + self.auto_pin.encode("utf-8")).digest()[:16]
            ps = _PairingSession(
                uniqueid=uid,
                stage=1,
                salt=salt,
                aes_key=aes_key,
                client_cert_pem=client_pem,
                client_cert_der=client_der,
                client_cert_sig=client_sig,
            )
            with self._lock:
                self._pairing[uid] = ps
            # Trust this client cert for upcoming Step 5 HTTPS mTLS handshake
            self._register_client_cert_in_ssl(client_pem)
            with srv_lock_or(self.stats_lock):
                self.pairing_events.append(f"step1_getservercert:{uid}")
            plaincert_hex = self.server_cert_pem.hex()
            return _xml_root(f"  <paired>1</paired>\n  <plaincert>{plaincert_hex}</plaincert>", 200), 200

        # Step 2: clientchallenge
        if "clientchallenge" in qs:
            with self._lock:
                ps = self._pairing.get(uid)
            if ps is None or ps.stage < 1:
                return _xml_root("  <paired>0</paired>", 200), 200
            try:
                enc_chal = bytes.fromhex(qs["clientchallenge"][0])
                client_challenge = aes128_ecb_decrypt(ps.aes_key, enc_chal)[:16]
            except Exception:
                return _xml_root("  <paired>0</paired>", 200), 200

            server_secret = secrets.token_bytes(16)
            server_challenge = secrets.token_bytes(16)
            chal_hash = hashlib.sha256(client_challenge + self.server_cert_sig + server_secret).digest()
            enc_resp = aes128_ecb_encrypt(ps.aes_key, chal_hash + server_challenge)
            with self._lock:
                ps.server_secret = server_secret
                ps.server_challenge = server_challenge
                ps.stage = 2
            with self.stats_lock:
                self.pairing_events.append(f"step2_clientchallenge:{uid}")
            return _xml_root(f"  <paired>1</paired>\n  <challengeresponse>{enc_resp.hex()}</challengeresponse>", 200), 200

        # Step 3: serverchallengeresp
        if "serverchallengeresp" in qs:
            with self._lock:
                ps = self._pairing.get(uid)
            if ps is None or ps.stage < 2:
                return _xml_root("  <paired>0</paired>", 200), 200
            try:
                enc_resp = bytes.fromhex(qs["serverchallengeresp"][0])
                client_hash = aes128_ecb_decrypt(ps.aes_key, enc_resp)[:32]
            except Exception:
                return _xml_root("  <paired>0</paired>", 200), 200
            assert self.key_path is not None
            server_sig = openssl_rsa_sha256_sign(self._openssl_bin, self.key_path, ps.server_secret)
            pairing_secret = ps.server_secret + server_sig
            with self._lock:
                ps.client_hash = client_hash
                ps.stage = 3
            with self.stats_lock:
                self.pairing_events.append(f"step3_serverchallengeresp:{uid}")
            return _xml_root(f"  <paired>1</paired>\n  <pairingsecret>{pairing_secret.hex()}</pairingsecret>", 200), 200

        # Step 4: clientpairingsecret (also accept alias clientsecret)
        secret_hex = qs.get("clientpairingsecret", qs.get("clientsecret", [""]))[0]
        if secret_hex:
            with self._lock:
                ps = self._pairing.get(uid)
            if ps is None or ps.stage < 3:
                return _xml_root("  <paired>0</paired>", 200), 200
            try:
                blob = bytes.fromhex(secret_hex)
            except ValueError:
                return _xml_root("  <paired>0</paired>", 200), 200
            if len(blob) < 16 + 64:
                return _xml_root("  <paired>0</paired>", 200), 200
            client_secret = blob[:16]
            client_sig = blob[16:]
            expected_hash = hashlib.sha256(ps.server_challenge + ps.client_cert_sig + client_secret).digest()
            if expected_hash != ps.client_hash:
                with self._lock:
                    self._pairing.pop(uid, None)
                return _xml_root("  <paired>0</paired>\n  <error>hash mismatch</error>", 200), 200
            if not openssl_rsa_sha256_verify(self._openssl_bin, ps.client_cert_pem, client_secret, client_sig):
                with self._lock:
                    self._pairing.pop(uid, None)
                return _xml_root("  <paired>0</paired>\n  <error>invalid signature</error>", 200), 200
            with self._lock:
                ps.stage = 4
            with self.stats_lock:
                self.pairing_events.append(f"step4_clientsecret_ok:{uid}")
            return _xml_root("  <paired>1</paired>", 200), 200

        # Step 5: HTTPS mTLS pairchallenge
        if phrase == "pairchallenge":
            if not is_https or not peer_der:
                return _xml_root("  <paired>0</paired>\n  <error>mTLS required</error>", 401), 401
            with self._lock:
                ps = self._pairing.get(uid)
                if ps is None or ps.stage < 4 or ps.client_cert_der != peer_der:
                    return _xml_root("  <paired>0</paired>", 200), 200
                ps.stage = 5
                ps.paired = True
            with self.stats_lock:
                self.pairing_events.append(f"step5_pairchallenge_ok:{uid}")
            return _xml_root("  <paired>1</paired>", 200), 200

        return _xml_root("  <paired>0</paired>", 200), 200

    def _handle_applist(self) -> bytes:
        inner = (
            "  <App>\n"
            "    <IsHdrSupported>0</IsHdrSupported>\n"
            "    <AppTitle>Desktop</AppTitle>\n"
            "    <ID>881448767</ID>\n"
            "  </App>"
        )
        return _xml_root(inner, 200)

    def _handle_launch(self, qs: Dict[str, List[str]]) -> bytes:
        appid = int(qs.get("appid", ["881448767"])[0] or "881448767")
        with self._lock:
            self._current_game = appid
            self._session_rikey = qs.get("rikey", [""])[0]
            self._session_rikeyid = qs.get("rikeyid", [""])[0]
            self._launch_params = {k: v[0] for k, v in qs.items()}
        session_url = f"rtsp://{self.bind_ip}:{self.rtsp_port}"
        inner = (
            f"  <sessionUrl0>{xml_escape(session_url)}</sessionUrl0>\n"
            "  <gamesession>1</gamesession>"
        )
        return _xml_root(inner, 200)

    def _handle_cancel(self) -> bytes:
        self._stop_stream()
        with self._lock:
            self._current_game = 0
        return _xml_root("  <cancel>1</cancel>", 200)

    # ------------------------------------------------------------------
    # RTSP TCP server
    # ------------------------------------------------------------------

    def _rtsp_accept_loop(self) -> None:
        assert self._rtsp_sock is not None
        self._rtsp_sock.settimeout(0.25)
        while not self._stop_event.is_set():
            try:
                conn, addr = self._rtsp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(
                target=self._handle_rtsp_conn,
                args=(conn, addr),
                name="mock-rtsp-conn",
                daemon=True,
            )
            t.start()

    def _handle_rtsp_conn(self, conn: socket.socket, addr: Tuple[str, int]) -> None:
        conn.settimeout(2.0)
        buf = b""
        try:
            while not self._stop_event.is_set():
                sep = buf.find(b"\r\n\r\n")
                if sep < 0:
                    try:
                        chunk = conn.recv(4096)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    buf += chunk
                    continue

                header_bytes = buf[:sep]
                rest = buf[sep + 4:]
                header_text = header_bytes.decode("utf-8", errors="ignore")
                lines = header_text.split("\r\n")
                if not lines:
                    buf = rest
                    continue
                req_parts = lines[0].split(" ")
                method = req_parts[0].upper() if req_parts else ""
                uri = req_parts[1] if len(req_parts) > 1 else ""

                headers: Dict[str, str] = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        headers[k.strip().lower()] = v.strip()

                clen = int(headers.get("content-length", "0") or "0")
                while len(rest) < clen and not self._stop_event.is_set():
                    try:
                        chunk = conn.recv(4096)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    rest += chunk
                body = rest[:clen]
                buf = rest[clen:]

                cseq = headers.get("cseq", "1")
                with self.stats_lock:
                    self.rtsp_commands.append(f"{method} {uri}")

                resp = self._dispatch_rtsp(method, uri, cseq, headers, body, addr[0])
                conn.sendall(resp)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _dispatch_rtsp(
        self,
        method: str,
        uri: str,
        cseq: str,
        headers: Dict[str, str],
        body: bytes,
        peer_ip: str,
    ) -> bytes:
        def _resp(status: str = "200 OK", extra_hdrs: Optional[List[str]] = None, resp_body: bytes = b"") -> bytes:
            hdrs = [f"RTSP/1.0 {status}", f"CSeq: {cseq}"]
            if extra_hdrs:
                hdrs.extend(extra_hdrs)
            if resp_body:
                hdrs.append(f"Content-Length: {len(resp_body)}")
            return ("\r\n".join(hdrs) + "\r\n\r\n").encode("utf-8") + resp_body

        if method == "OPTIONS":
            return _resp(extra_hdrs=["Public: OPTIONS, DESCRIBE, SETUP, ANNOUNCE, PLAY, TEARDOWN"])

        if method == "DESCRIBE":
            sdp = (
                "v=0\r\n"
                f"o=- 0 0 IN IP4 {self.bind_ip}\r\n"
                "s=NVIDIA Streaming Client\r\n"
                f"m=video {self.video_port} RTP/AVP 96\r\n"
                "a=rtpmap:96 H264/90000\r\n"
                f"m=audio {self.audio_port} RTP/AVP 97\r\n"
                "a=rtpmap:97 opus/48000/2\r\n"
                f"m=application {self.control_port} ENet/UDP\r\n"
            ).encode("utf-8")
            return _resp(extra_hdrs=["Content-Type: application/sdp"], resp_body=sdp)

        if method == "SETUP":
            uri_l = uri.lower()
            transport_hdr = headers.get("transport", "")
            m_cport = re.search(r"client_port=(\d+)", transport_hdr)
            cport = int(m_cport.group(1)) if m_cport else None

            if "audio" in uri_l:
                sport = self.audio_port
                if cport:
                    with self._lock:
                        self._client_audio_addr = (peer_ip, cport)
            elif "control" in uri_l:
                sport = self.control_port
                if cport:
                    with self._lock:
                        self._client_control_addr = (peer_ip, cport)
            else:
                sport = self.video_port
                if cport:
                    with self._lock:
                        self._client_video_addr = (peer_ip, cport)

            return _resp(extra_hdrs=[
                "Session: DEADBEEFCAFE;timeout=90",
                f"Transport: unicast;X-ss-general.featureFlags=3;server_port={sport}",
            ])

        if method == "ANNOUNCE":
            sdp_text = body.decode("utf-8", errors="ignore")
            m_ps = re.search(r"packetSize:(\d+)", sdp_text)
            if m_ps:
                self.packetsize = max(128, min(1350, int(m_ps.group(1))))
            m_br = re.search(r"initialBitrateKbps:(\d+)", sdp_text)
            if m_br and self.bitrate_mbps <= 0:
                self.bitrate_mbps = int(m_br.group(1)) / 1000.0
            return _resp(extra_hdrs=["Session: DEADBEEFCAFE"])

        if method == "PLAY":
            self._start_stream()
            return _resp(extra_hdrs=["Session: DEADBEEFCAFE"])

        if method == "TEARDOWN":
            self._stop_stream()
            return _resp(extra_hdrs=["Session: DEADBEEFCAFE"])

        return _resp(status="405 Method Not Allowed")

    # ------------------------------------------------------------------
    # UDP ping / keepalive & 60fps Moonlight RTP streamer
    # ------------------------------------------------------------------

    def _udp_rx_loop(self, sock: socket.socket, kind: str) -> None:
        sock.settimeout(0.25)
        while not self._stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                if kind == "video":
                    self._client_video_addr = addr
                elif kind == "audio":
                    self._client_audio_addr = addr
                elif kind == "control":
                    self._client_control_addr = addr

            with self.stats_lock:
                if kind == "video":
                    self.video_pings_rx += 1
                elif kind == "audio":
                    self.audio_pings_rx += 1
                elif kind == "control":
                    self.control_pkts_rx += 1

            # Echo UDP ping / ENet keepalive back immediately
            if data:
                try:
                    sock.sendto(data, addr)
                except OSError:
                    pass

    def _start_stream(self) -> None:
        if self._streaming_event.is_set():
            return
        self._streaming_event.set()
        with self.stats_lock:
            self.stream_started_at = time.monotonic()
            self.stream_stopped_at = None
        self._stream_thread = threading.Thread(
            target=self._rtp_stream_loop,
            name="mock-rtp-stream",
            daemon=True,
        )
        self._stream_thread.start()

    def _stop_stream(self) -> None:
        if not self._streaming_event.is_set():
            return
        self._streaming_event.clear()
        t = self._stream_thread
        if t is not None and t is not threading.current_thread():
            t.join(timeout=1.5)
        self._stream_thread = None
        with self.stats_lock:
            self.stream_stopped_at = time.monotonic()

    def _rtp_stream_loop(self) -> None:
        assert self._video_sock is not None
        assert self._audio_sock is not None

        fps = self.fps
        gop = self.gop_frames
        frame_interval = 1.0 / fps
        psize = self.packetsize

        def _compute_frame_sizes(br_mbps: float) -> Tuple[float, float]:
            avg_fb = (br_mbps * 1_000_000.0 / 8.0) / fps
            if gop > 1:
                idr_mult = min(self.idr_burst_multiplier, gop * 0.5)
                idr_b = avg_fb * idr_mult
                p_b = max(float(psize), (avg_fb * gop - idr_b) / (gop - 1))
            else:
                idr_b = avg_fb
                p_b = avg_fb
            return idr_b, p_b

        with self._lock:
            cur_br_mbps = self.bitrate_mbps
        idr_bytes, p_bytes = _compute_frame_sizes(cur_br_mbps)

        # Precompute deterministic payload fill buffer (fast slicing)
        fill_buf = bytes((i * 37 + 13) & 0xFF for i in range(psize + 64))

        rtp_seq = 0
        rtp_ts = 0
        ts_step = int(90000 // fps)
        ssrc = 0x4D4F434B  # "MOCK"
        stream_pkt_idx = 0
        frame_idx = 0
        audio_seq = 0
        audio_ts = 0
        next_audio_at = time.perf_counter()
        stream_t0 = time.perf_counter()

        # Wait briefly if client video UDP addr hasn't sent its initial ping yet
        wait_deadline = time.perf_counter() + 2.0
        while self._streaming_event.is_set() and not self._stop_event.is_set():
            with self._lock:
                if self._client_video_addr is not None:
                    break
            if time.perf_counter() > wait_deadline:
                break
            time.sleep(0.01)

        stream_t0 = time.perf_counter()
        while self._streaming_event.is_set() and not self._stop_event.is_set():
            with self._lock:
                v_addr = self._client_video_addr
                a_addr = self._client_audio_addr
                live_br_mbps = self.bitrate_mbps
            if live_br_mbps != cur_br_mbps:
                cur_br_mbps = live_br_mbps
                idr_bytes, p_bytes = _compute_frame_sizes(cur_br_mbps)

            target_frame_time = stream_t0 + frame_idx * frame_interval
            now = time.perf_counter()
            sleep_for = target_frame_time - now
            if sleep_for > 0.001:
                time.sleep(sleep_for)

            is_idr = (frame_idx % gop) == 0
            frame_bytes = int(round(idr_bytes if is_idr else p_bytes))
            num_pkts = max(1, (frame_bytes + psize - 1) // psize)
            remaining = frame_bytes

            if v_addr is not None:
                pkt_step = (frame_interval * 0.65) / num_pkts if num_pkts > 4 else 0.0
                frame_start = time.perf_counter()
                for p_i in range(num_pkts):
                    if not self._streaming_event.is_set() or self._stop_event.is_set():
                        break
                    chunk_len = min(psize, remaining)
                    remaining -= chunk_len
                    if chunk_len < 16:
                        chunk_len = 16

                    flags = NV_FLAG_CONTAINS_PIC_DATA
                    if p_i == 0:
                        flags |= NV_FLAG_SOF
                        if is_idr:
                            flags |= NV_FLAG_IDR
                        nal_prefix = ANNEXB_IDR_PREFIX if is_idr else ANNEXB_P_PREFIX
                        payload = nal_prefix + fill_buf[: max(0, chunk_len - len(nal_prefix))]
                    else:
                        if is_idr:
                            flags |= NV_FLAG_IDR
                        payload = fill_buf[p_i % 32: (p_i % 32) + chunk_len]

                    if p_i == num_pkts - 1:
                        flags |= NV_FLAG_EOF

                    rtp_hdr = RTP_HEADER_STRUCT.pack(0x80, 0x60, rtp_seq & 0xFFFF, rtp_ts & 0xFFFFFFFF, ssrc)
                    nv_hdr = NV_VIDEO_PACKET_STRUCT.pack(
                        (stream_pkt_idx << 8) & 0xFFFFFFFF,
                        frame_idx & 0xFFFFFFFF,
                        flags,
                        0,  # reserved
                        0x10,  # multiFecFlags: last block
                        0,  # multiFecBlocks
                        0,  # fecInfo: 0% app-level FEC (HysteriaNet owns FEC!)
                    )
                    pkt = rtp_hdr + nv_hdr + payload
                    try:
                        self._video_sock.sendto(pkt, v_addr)
                    except OSError:
                        break
                    with self.stats_lock:
                        self.video_packets_sent += 1
                        self.video_bytes_sent += len(pkt)
                    rtp_seq = (rtp_seq + 1) & 0xFFFF
                    stream_pkt_idx = (stream_pkt_idx + 1) & 0x00FFFFFF

                    # Gentle intra-frame pacing every 4 packets to avoid OS buffer drops on IDR burst
                    if pkt_step > 0 and (p_i & 3) == 3:
                        due = frame_start + (p_i + 1) * pkt_step
                        rem = due - time.perf_counter()
                        if rem > 0.0015:
                            time.sleep(min(rem, 0.004))

                with self.stats_lock:
                    self.video_frames_sent += 1
                    if is_idr:
                        self.idr_frames_sent += 1

            # Optional lightweight audio RTP packets (every ~10ms, 160B Opus-like)
            if self.enable_audio and a_addr is not None:
                cur_t = time.perf_counter()
                if cur_t >= next_audio_at:
                    next_audio_at = cur_t + 0.010
                    a_hdr = RTP_HEADER_STRUCT.pack(0x80, 0x61, audio_seq & 0xFFFF, audio_ts & 0xFFFFFFFF, 0x41554449)
                    try:
                        self._audio_sock.sendto(a_hdr + fill_buf[:160], a_addr)
                        with self.stats_lock:
                            self.audio_packets_sent += 1
                    except OSError:
                        pass
                    audio_seq = (audio_seq + 1) & 0xFFFF
                    audio_ts = (audio_ts + 480) & 0xFFFFFFFF

            frame_idx += 1
            rtp_ts = (rtp_ts + ts_step) & 0xFFFFFFFF

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        self._init_certs()
        assert self.cert_path is not None and self.key_path is not None

        # Bind UDP sockets first so exact ports are known
        self._video_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._video_sock.bind((self.bind_ip, self.video_port))
        self.video_port = self._video_sock.getsockname()[1]

        self._audio_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._audio_sock.bind((self.bind_ip, self.audio_port))
        self.audio_port = self._audio_sock.getsockname()[1]

        self._control_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._control_sock.bind((self.bind_ip, self.control_port))
        self.control_port = self._control_sock.getsockname()[1]

        # Increase UDP send buffers for 15+ Mbps IDR bursts
        for s in (self._video_sock, self._audio_sock, self._control_sock):
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 * 1024 * 1024)
            except OSError:
                pass

        # Bind RTSP TCP socket
        self._rtsp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._rtsp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._rtsp_sock.bind((self.bind_ip, self.rtsp_port))
        self._rtsp_sock.listen(16)
        self.rtsp_port = self._rtsp_sock.getsockname()[1]

        # Bind HTTP & HTTPS mTLS servers
        self._http_server = _ThreadedHTTPServer((self.bind_ip, self.http_port), self._make_http_handler(False))
        self.http_port = self._http_server.server_address[1]

        self._https_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._https_ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        self._https_ctx.verify_mode = ssl.CERT_OPTIONAL
        self._https_ctx.check_hostname = False
        self._https_server = _ThreadedHTTPServer((self.bind_ip, self.https_port), self._make_http_handler(True))
        self._https_server.socket = self._https_ctx.wrap_socket(self._https_server.socket, server_side=True)
        self.https_port = self._https_server.server_address[1]

        # Start server threads
        threads = [
            threading.Thread(target=self._http_server.serve_forever, kwargs={"poll_interval": 0.1}, name="mock-http", daemon=True),
            threading.Thread(target=self._https_server.serve_forever, kwargs={"poll_interval": 0.1}, name="mock-https", daemon=True),
            threading.Thread(target=self._rtsp_accept_loop, name="mock-rtsp", daemon=True),
            threading.Thread(target=self._udp_rx_loop, args=(self._video_sock, "video"), name="mock-udp-video", daemon=True),
            threading.Thread(target=self._udp_rx_loop, args=(self._audio_sock, "audio"), name="mock-udp-audio", daemon=True),
            threading.Thread(target=self._udp_rx_loop, args=(self._control_sock, "control"), name="mock-udp-ctrl", daemon=True),
        ]
        for t in threads:
            t.start()
        self._threads = threads

    def stop(self) -> None:
        self._stop_event.set()
        self._stop_stream()
        for s in (self._http_server, self._https_server):
            if s is not None:
                try:
                    s.shutdown()
                    s.server_close()
                except Exception:
                    pass
        for sock in (self._rtsp_sock, self._video_sock, self._audio_sock, self._control_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        for t in self._threads:
            t.join(timeout=1.0)
        self._threads.clear()
        if self._temp_dir is not None:
            try:
                self._temp_dir.cleanup()
            except Exception:
                pass
            self._temp_dir = None

    def get_stats(self) -> Dict[str, Any]:
        with self.stats_lock:
            dur = 0.0
            if self.stream_started_at is not None:
                end = self.stream_stopped_at if self.stream_stopped_at is not None else time.monotonic()
                dur = max(0.0, end - self.stream_started_at)
            mbps = (self.video_bytes_sent * 8.0 / 1_000_000.0 / dur) if dur > 0 else 0.0
            return {
                "bind_ip": self.bind_ip,
                "http_port": self.http_port,
                "https_port": self.https_port,
                "rtsp_port": self.rtsp_port,
                "video_port": self.video_port,
                "audio_port": self.audio_port,
                "control_port": self.control_port,
                "bitrate_target_mbps": round(self.bitrate_mbps, 3),
                "bitrate_history": list(self.bitrate_history),
                "video_tx_mbps": round(mbps, 4),
                "video_packets_sent": self.video_packets_sent,
                "video_bytes_sent": self.video_bytes_sent,
                "video_frames_sent": self.video_frames_sent,
                "idr_frames_sent": self.idr_frames_sent,
                "audio_packets_sent": self.audio_packets_sent,
                "video_pings_rx": self.video_pings_rx,
                "audio_pings_rx": self.audio_pings_rx,
                "control_pkts_rx": self.control_pkts_rx,
                "http_requests": self.http_requests,
                "https_requests": self.https_requests,
                "pairing_events": list(self.pairing_events),
                "rtsp_commands": list(self.rtsp_commands),
                "paired_clients": sum(1 for p in self._pairing.values() if p.paired),
                "current_game": self._current_game,
                "stream_duration_sec": round(dur, 3),
            }


def srv_lock_or(lock: threading.Lock) -> threading.Lock:
    return lock


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Protocol-compatible mock Sunshine server (pure stdlib)")
    p.add_argument("--bind-ip", default="127.0.0.1")
    p.add_argument("--http-port", type=int, default=47989)
    p.add_argument("--https-port", type=int, default=47984)
    p.add_argument("--rtsp-port", type=int, default=48010)
    p.add_argument("--video-port", type=int, default=47998)
    p.add_argument("--audio-port", type=int, default=48000)
    p.add_argument("--control-port", type=int, default=47999)
    p.add_argument("--auto-pin", default="1234")
    p.add_argument("--bitrate-mbps", type=float, default=15.0)
    p.add_argument("--fps", type=int, default=60)
    p.add_argument("--packetsize", type=int, default=1200)
    p.add_argument("--gop-frames", type=int, default=60)
    p.add_argument("--idr-burst-multiplier", type=float, default=3.0)
    p.add_argument("--hostname", default="MockSunshine-PC")
    p.add_argument("--no-audio", action="store_true")
    p.add_argument("--duration-sec", type=float, default=0.0, help="0 = run until SIGINT/SIGTERM")
    p.add_argument("--output", default="", help="Optional JSON stats output path")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    srv = MockSunshineServer(
        bind_ip=args.bind_ip,
        http_port=args.http_port,
        https_port=args.https_port,
        rtsp_port=args.rtsp_port,
        video_port=args.video_port,
        audio_port=args.audio_port,
        control_port=args.control_port,
        auto_pin=args.auto_pin,
        bitrate_mbps=args.bitrate_mbps,
        fps=args.fps,
        packetsize=args.packetsize,
        gop_frames=args.gop_frames,
        idr_burst_multiplier=args.idr_burst_multiplier,
        hostname=args.hostname,
        enable_audio=not args.no_audio,
    )
    srv.start()
    print(
        f"[mock_sunshine] listening bind={srv.bind_ip} http={srv.http_port} https={srv.https_port} "
        f"rtsp={srv.rtsp_port} video={srv.video_port} audio={srv.audio_port} control={srv.control_port} "
        f"pin={srv.auto_pin} bitrate={srv.bitrate_mbps}Mbps",
        flush=True,
    )
    stop_evt = threading.Event()

    def _on_sig(_sig: int, _frame: Any) -> None:
        stop_evt.set()

    signal.signal(signal.SIGINT, _on_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_sig)

    t0 = time.monotonic()
    try:
        while not stop_evt.is_set():
            if args.duration_sec > 0 and (time.monotonic() - t0) >= args.duration_sec:
                break
            stop_evt.wait(timeout=0.2)
    finally:
        stats = srv.get_stats()
        srv.stop()
        if args.output:
            import json
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[mock_sunshine] stopped frames={stats['video_frames_sent']} pkts={stats['video_packets_sent']}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
