"""Headless Moonlight protocol client & RTP/NV_VIDEO_PACKET frame consumer.

Supports:
- Automatic RSA-2048 X.509 client certificate & key generation/caching
  (uses `cryptography` when available, with pure-stdlib + OpenSSL CLI fallback).
- Full 5-step Moonlight PIN pairing handshake (SHA-256 + AES-128-ECB):
    1. getservercert
    2. clientchallenge
    3. serverchallengeresp
    4. clientsecret
    5. HTTPS mTLS pairchallenge
  Supports both automated `--pin 1234` (for mock_sunshine) and interactive PIN
  mode (prints a 4-digit PIN and prompts user to enter it at
  https://127.0.0.1:47990/pin on real Sunshine).
- Read-only `--probe-real-sunshine` mode: pulls real Sunshine `/serverinfo` and
  Step-1 `/pair?phrase=getservercert` through the discovered HysteriaNet bridge
  without modifying Sunshine config, pairing state, or launching ZakoHDR.
- mTLS `/serverinfo`, `/applist`, `/launch` (random rikey/rikeyid), and
  guaranteed `/cancel` on exit.
- TCP RTSP sequence (OPTIONS/DESCRIBE/SETUP/ANNOUNCE/PLAY) with
  `packetSize=1200` and `fec.enable=0`.
- UDP ping & ENet keepalive sender.
- Moonlight RTP + NV_VIDEO_PACKET video frame reassembler & metrics collector.

Zero hardcoded credentials; bypasses Windows WPAD/system proxies by using
`http.client.HTTPConnection` / `HTTPSConnection` directly.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlencode, urlparse

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.x509.oid import NameOID

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


# Moonlight NV_VIDEO_PACKET flag constants (video.h)
FLAG_CONTAINS_PIC_DATA = 0x01
FLAG_EOF = 0x02
FLAG_SOF = 0x04
FLAG_IDR = 0x08  # Optional mock flag; Annex-B NAL inspection is also performed.

RTP_HEADER_SIZE = 12
NV_VIDEO_PACKET_SIZE = 16


# ---------------------------------------------------------------------------
# OpenSSL CLI discovery (fallback when `cryptography` is not installed)
# ---------------------------------------------------------------------------

def find_openssl() -> str:
    found = shutil.which("openssl")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        "/usr/bin/openssl",
        "/usr/local/bin/openssl",
    ):
        if os.path.isfile(candidate):
            return candidate
    raise RuntimeError("Neither Python `cryptography` nor `openssl` CLI is available.")


def _aes_128_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError(f"AES-128 key must be 16 bytes, got {len(key)}")
    if len(data) % 16 != 0:
        pad_len = 16 - (len(data) % 16)
        data = data + bytes([pad_len]) * pad_len
    if HAS_CRYPTOGRAPHY:
        cipher = Cipher(algorithms.AES(key), modes.ECB())
        enc = cipher.encryptor()
        return enc.update(data) + enc.finalize()
    openssl = find_openssl()
    proc = subprocess.run(
        [openssl, "enc", "-aes-128-ecb", "-K", key.hex(), "-nopad"],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout


def _aes_128_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError(f"AES-128 key must be 16 bytes, got {len(key)}")
    if len(data) % 16 != 0:
        raise ValueError(f"AES-128-ECB ciphertext length must be multiple of 16, got {len(data)}")
    if HAS_CRYPTOGRAPHY:
        cipher = Cipher(algorithms.AES(key), modes.ECB())
        dec = cipher.decryptor()
        return dec.update(data) + dec.finalize()
    openssl = find_openssl()
    proc = subprocess.run(
        [openssl, "enc", "-d", "-aes-128-ecb", "-K", key.hex(), "-nopad"],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout


def _derive_aes_key(salt: bytes, pin: str, use_sha256: bool = True) -> bytes:
    material = salt + pin.encode("ascii")
    digest = hashlib.sha256(material).digest() if use_sha256 else hashlib.sha1(material).digest()
    return digest[:16]


def _extract_x509_signature_from_pem(pem_bytes: bytes) -> bytes:
    """Return the raw signature bytes from an X.509 PEM certificate."""
    if HAS_CRYPTOGRAPHY:
        cert = x509.load_pem_x509_certificate(pem_bytes)
        return cert.signature
    openssl = find_openssl()
    proc = subprocess.run(
        [openssl, "x509", "-inform", "PEM", "-noout", "-text"],
        input=pem_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    text = proc.stdout.decode("utf-8", "replace")
    # Extract final Signature Value block
    idx = text.rfind("Signature Value:")
    if idx < 0:
        raise RuntimeError("Could not parse Signature Value from X.509 certificate")
    tail = text[idx + len("Signature Value:"):]
    hex_chars = re.findall(r"[0-9a-fA-F]{2}", tail)
    if not hex_chars:
        raise RuntimeError("Empty signature bytes in X.509 certificate")
    return bytes.fromhex("".join(hex_chars))


def inspect_x509_pem(pem_bytes: bytes) -> Dict[str, Any]:
    """Parse human-readable metadata from an X.509 PEM certificate."""
    info: Dict[str, Any] = {
        "pem_len": len(pem_bytes),
        "backend": "cryptography" if HAS_CRYPTOGRAPHY else "openssl-cli",
    }
    if HAS_CRYPTOGRAPHY:
        cert = x509.load_pem_x509_certificate(pem_bytes)
        pub = cert.public_key()
        der = cert.public_bytes(serialization.Encoding.DER)
        nb = getattr(cert, "not_valid_before_utc", cert.not_valid_before)
        na = getattr(cert, "not_valid_after_utc", cert.not_valid_after)
        info.update({
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "serial_hex": f"{cert.serial_number:X}",
            "not_before": nb.isoformat(),
            "not_after": na.isoformat(),
            "key_bits": getattr(pub, "key_size", None),
            "sig_len": len(cert.signature),
            "sha256_fingerprint": hashlib.sha256(der).hexdigest(),
        })
        return info
    openssl = find_openssl()
    proc = subprocess.run(
        [openssl, "x509", "-inform", "PEM", "-noout", "-subject", "-issuer", "-serial", "-dates", "-fingerprint", "-sha256"],
        input=pem_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("subject="):
            info["subject"] = line.split("=", 1)[1].strip()
        elif line.startswith("issuer="):
            info["issuer"] = line.split("=", 1)[1].strip()
        elif line.startswith("serial="):
            info["serial_hex"] = line.split("=", 1)[1].strip()
        elif line.startswith("notBefore="):
            info["not_before"] = line.split("=", 1)[1].strip()
        elif line.startswith("notAfter="):
            info["not_after"] = line.split("=", 1)[1].strip()
        elif "Fingerprint=" in line:
            info["sha256_fingerprint"] = line.split("=", 1)[1].strip().replace(":", "").lower()
    info["sig_len"] = len(_extract_x509_signature_from_pem(pem_bytes))
    return info


def _rsa_sign_sha256(key_path: Path, key_pem: bytes, data: bytes) -> bytes:
    if HAS_CRYPTOGRAPHY:
        priv = serialization.load_pem_private_key(key_pem, password=None)
        return priv.sign(data, asym_padding.PKCS1v15(), hashes.SHA256())
    openssl = find_openssl()
    proc = subprocess.run(
        [openssl, "dgst", "-sha256", "-sign", str(key_path)],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout


def _rsa_verify_sha256(server_cert_pem: bytes, data: bytes, signature: bytes) -> bool:
    if HAS_CRYPTOGRAPHY:
        try:
            cert = x509.load_pem_x509_certificate(server_cert_pem)
            cert.public_key().verify(signature, data, asym_padding.PKCS1v15(), hashes.SHA256())
            return True
        except Exception:
            return False
    openssl = find_openssl()
    with tempfile.TemporaryDirectory() as td:
        cert_f = Path(td) / "srv.pem"
        pub_f = Path(td) / "srv.pub"
        sig_f = Path(td) / "sig.bin"
        cert_f.write_bytes(server_cert_pem)
        sig_f.write_bytes(signature)
        p1 = subprocess.run(
            [openssl, "x509", "-inform", "PEM", "-pubkey", "-noout", "-in", str(cert_f)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if p1.returncode != 0:
            return False
        pub_f.write_bytes(p1.stdout)
        p2 = subprocess.run(
            [openssl, "dgst", "-sha256", "-verify", str(pub_f), "-signature", str(sig_f)],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return p2.returncode == 0


# ---------------------------------------------------------------------------
# Client RSA-2048 X.509 Identity
# ---------------------------------------------------------------------------

class ClientIdentity:
    """Manages persistent RSA-2048 X.509 client certificate, key, and uniqueid."""

    def __init__(self, state_dir: Path, uniqueid: Optional[str] = None) -> None:
        self.state_dir = state_dir
        self.cert_path = state_dir / "client.pem"
        self.key_path = state_dir / "client.key"
        self.uid_path = state_dir / "uniqueid.txt"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.uniqueid = uniqueid or self._load_or_create_uid()
        if not (self.cert_path.is_file() and self.key_path.is_file()):
            self._generate_cert()
        self.cert_pem = self.cert_path.read_bytes()
        self.key_pem = self.key_path.read_bytes()
        self.cert_sig = _extract_x509_signature_from_pem(self.cert_pem)

    def _load_or_create_uid(self) -> str:
        if self.uid_path.is_file():
            val = self.uid_path.read_text(encoding="utf-8").strip()
            if val:
                return val
        val = secrets.token_hex(8).upper()
        self.uid_path.write_text(val + "\n", encoding="utf-8")
        return val

    def _generate_cert(self) -> None:
        if HAS_CRYPTOGRAPHY:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            now = datetime.datetime.now(datetime.timezone.utc)
            subject = issuer = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, "NVIDIA GameStream Client"),
            ])
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=3650))
                .sign(key, hashes.SHA256())
            )
            self.key_path.write_bytes(
                key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.TraditionalOpenSSL,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
            self.cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            return
        openssl = find_openssl()
        subprocess.run(
            [
                openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(self.key_path),
                "-out", str(self.cert_path),
                "-days", "3650",
                "-subj", "/CN=NVIDIA GameStream Client",
                "-sha256",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )

    def sign_sha256(self, data: bytes) -> bytes:
        return _rsa_sign_sha256(self.key_path, self.key_pem, data)


# ---------------------------------------------------------------------------
# Direct HTTP / mTLS Client (zero Windows WPAD proxy delay)
# ---------------------------------------------------------------------------

def _parse_xml(body: bytes) -> Dict[str, Any]:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return {"_status_code": None, "_raw": ""}
    root = ET.fromstring(text)
    out: Dict[str, Any] = {
        "_status_code": root.attrib.get("status_code"),
        "_status_message": root.attrib.get("status_message"),
        "_tag": root.tag,
    }
    apps: List[Dict[str, str]] = []
    for child in root:
        if child.tag == "App":
            app_obj: Dict[str, str] = {}
            for sub in child:
                app_obj[sub.tag] = (sub.text or "").strip()
            apps.append(app_obj)
        else:
            out[child.tag] = (child.text or "").strip()
    if apps:
        out["apps"] = apps
    return out


class MoonlightHTTPClient:
    """Direct HTTP/HTTPS mTLS client bypassing system proxy auto-detection."""

    def __init__(
        self,
        host: str,
        http_port: int,
        https_port: int,
        identity: ClientIdentity,
        timeout: float = 10.0,
        https_timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.http_port = http_port
        self.https_port = https_port
        self.identity = identity
        self.timeout = timeout
        self.https_timeout = https_timeout
        self._ssl_ctx: Optional[ssl.SSLContext] = None

    def _get_ssl_ctx(self) -> ssl.SSLContext:
        if self._ssl_ctx is None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.load_cert_chain(certfile=str(self.identity.cert_path), keyfile=str(self.identity.key_path))
            self._ssl_ctx = ctx
        return self._ssl_ctx

    def request_xml(
        self,
        path: str,
        params: Optional[Dict[str, str]] = None,
        use_https: bool = False,
        timeout: Optional[float] = None,
    ) -> Tuple[int, Dict[str, Any], bytes, float]:
        query = f"?{urlencode(params)}" if params else ""
        full_path = f"{path}{query}"
        t0 = time.perf_counter()
        if use_https:
            conn = http.client.HTTPSConnection(
                self.host,
                self.https_port,
                timeout=timeout or self.https_timeout,
                context=self._get_ssl_ctx(),
            )
        else:
            conn = http.client.HTTPConnection(
                self.host,
                self.http_port,
                timeout=timeout or self.timeout,
            )
        try:
            conn.request("GET", full_path, headers={"Connection": "close", "User-Agent": "Moonlight-HysteriaNet/1.0"})
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        parsed = _parse_xml(raw)
        return status, parsed, raw, elapsed_ms

    def tls_handshake_probe(self, timeout: float = 5.0) -> Dict[str, Any]:
        """Verify end-to-end TLS reachability to the bridged HTTPS port without sending app requests."""
        t0 = time.perf_counter()
        ctx = self._get_ssl_ctx()
        with socket.create_connection((self.host, self.https_port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=self.host) as tls_sock:
                cipher = tls_sock.cipher()
                version = tls_sock.version()
                der = tls_sock.getpeercert(binary_form=True)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        out: Dict[str, Any] = {
            "ok": True,
            "tls_version": version,
            "cipher": cipher[0] if cipher else None,
            "peer_cert_sha256": hashlib.sha256(der).hexdigest() if der else None,
            "elapsed_ms": round(elapsed_ms, 2),
        }
        if der:
            try:
                pem = ssl.DER_cert_to_PEM_cert(der).encode("ascii")
                out["server_cert"] = inspect_x509_pem(pem)
            except Exception as exc:
                out["cert_parse_error"] = str(exc)
        return out

    def serverinfo(self, use_https: bool = False) -> Tuple[int, Dict[str, Any], float]:
        params = {"uniqueid": self.identity.uniqueid, "uuid": str(uuid.uuid4())} if use_https else None
        status, parsed, _, ms = self.request_xml("/serverinfo", params=params, use_https=use_https)
        return status, parsed, ms

    def applist(self) -> Tuple[int, Dict[str, Any], float]:
        params = {"uniqueid": self.identity.uniqueid, "uuid": str(uuid.uuid4())}
        status, parsed, _, ms = self.request_xml("/applist", params=params, use_https=True)
        return status, parsed, ms

    def launch(
        self,
        appid: str = "881448767",
        width: int = 1920,
        height: int = 1080,
        fps: int = 60,
        rikey: Optional[bytes] = None,
        rikeyid: Optional[int] = None,
    ) -> Tuple[int, Dict[str, Any], Dict[str, Any], float]:
        key = rikey or os.urandom(16)
        key_id = rikeyid if rikeyid is not None else secrets.randbits(31)
        params = {
            "uniqueid": self.identity.uniqueid,
            "uuid": str(uuid.uuid4()),
            "appid": str(appid),
            "mode": f"{width}x{height}x{fps}",
            "additionalStates": "1",
            "sops": "1",
            "rikey": key.hex(),
            "rikeyid": str(key_id),
            "localAudioPlayMode": "0",
            "surroundAudioInfo": "196610",
            "remoteControllersBitmap": "0",
            "gcmap": "0",
            "gcpersist": "0",
            "corever": "1",
        }
        status, parsed, _, ms = self.request_xml("/launch", params=params, use_https=True)
        meta = {"appid": str(appid), "mode": f"{width}x{height}x{fps}", "rikey_hex": key.hex(), "rikeyid": key_id}
        return status, parsed, meta, ms

    def cancel(self) -> Tuple[int, Dict[str, Any], float]:
        params = {"uniqueid": self.identity.uniqueid, "uuid": str(uuid.uuid4())}
        status, parsed, _, ms = self.request_xml("/cancel", params=params, use_https=True, timeout=5.0)
        return status, parsed, ms


# ---------------------------------------------------------------------------
# 5-Step Moonlight PIN Pairing Protocol
# ---------------------------------------------------------------------------

def _app_uses_sha256(serverinfo: Dict[str, Any]) -> bool:
    ver = str(serverinfo.get("appversion", "7.1.431.-1"))
    try:
        major = int(ver.split(".", 1)[0])
        return major >= 7
    except ValueError:
        return True


def _hash_bytes(data: bytes, use_sha256: bool) -> bytes:
    return hashlib.sha256(data).digest() if use_sha256 else hashlib.sha1(data).digest()


def probe_real_sunshine(
    client: MoonlightHTTPClient,
    mesh_api_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Read-only compatibility probe against real Sunshine via HysteriaNet bridge.

    Fetches `/serverinfo`, executes Step-1 `/pair?phrase=getservercert` to retrieve
    the real server X.509 certificate, and verifies end-to-end TLS reachability on
    the bridged HTTPS port. Never writes Sunshine config, never completes pairing,
    and never sends `/launch`.
    """
    result: Dict[str, Any] = {
        "mode": "probe_real_sunshine",
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target": {"host": client.host, "http_port": client.http_port, "https_port": client.https_port},
        "client_uniqueid": client.identity.uniqueid,
        "crypto_backend": "cryptography" if HAS_CRYPTOGRAPHY else "openssl-cli",
        "read_only": True,
        "launch_sent": False,
        "mesh_discovery": None,
        "serverinfo": None,
        "step1_getservercert": None,
        "tls_probe": None,
        "ok": False,
    }

    if mesh_api_url:
        try:
            result["mesh_discovery"] = query_mesh_hosts(mesh_api_url)
        except Exception as exc:
            result["mesh_discovery"] = {"ok": False, "error": str(exc)}

    status, info, ms = client.serverinfo(use_https=False)
    result["serverinfo"] = {
        "http_status": status,
        "elapsed_ms": round(ms, 2),
        "hostname": info.get("hostname"),
        "SunshineVersion": info.get("SunshineVersion"),
        "appversion": info.get("appversion"),
        "GfeVersion": info.get("GfeVersion"),
        "uniqueid": info.get("uniqueid"),
        "HttpsPort": info.get("HttpsPort"),
        "ExternalPort": info.get("ExternalPort"),
        "PairStatus": info.get("PairStatus"),
        "state": info.get("state"),
        "currentgame": info.get("currentgame"),
        "raw_fields": {k: v for k, v in info.items() if not k.startswith("_")},
    }

    salt = os.urandom(16)
    params = {
        "uniqueid": client.identity.uniqueid,
        "uuid": str(uuid.uuid4()),
        "devicename": "roth",
        "updateState": "1",
        "phrase": "getservercert",
        "salt": salt.hex(),
        "clientcert": client.identity.cert_pem.hex(),
    }
    st1, parsed1, _, ms1 = client.request_xml("/pair", params=params, use_https=False, timeout=10.0)
    plaincert_hex = parsed1.get("plaincert", "")
    step1: Dict[str, Any] = {
        "http_status": st1,
        "elapsed_ms": round(ms1, 2),
        "status_code": parsed1.get("_status_code"),
        "paired": parsed1.get("paired"),
        "has_plaincert": bool(plaincert_hex),
        "salt_hex": salt.hex(),
    }
    if plaincert_hex:
        try:
            srv_pem = bytes.fromhex(plaincert_hex)
            step1["server_cert"] = inspect_x509_pem(srv_pem)
            step1["ok"] = True
        except Exception as exc:
            step1["ok"] = False
            step1["cert_parse_error"] = str(exc)
    else:
        step1["ok"] = False
        step1["status_message"] = parsed1.get("_status_message")
    result["step1_getservercert"] = step1

    try:
        result["tls_probe"] = client.tls_handshake_probe(timeout=5.0)
    except Exception as exc:
        result["tls_probe"] = {"ok": False, "error": str(exc)}

    result["ok"] = bool(
        status == 200
        and info.get("SunshineVersion")
        and step1.get("ok")
        and (result["tls_probe"] or {}).get("ok")
    )
    return result


def pair_with_host(
    client: MoonlightHTTPClient,
    pin: Optional[str] = None,
    serverinfo: Optional[Dict[str, Any]] = None,
    interactive: bool = False,
    pair_timeout: float = 120.0,
) -> Dict[str, Any]:
    """Execute the full 5-step Moonlight PIN pairing protocol."""
    if serverinfo is None:
        _, serverinfo, _ = client.serverinfo(use_https=False)
    use_sha256 = _app_uses_sha256(serverinfo)
    hash_len = 32 if use_sha256 else 20

    if pin is None:
        pin = f"{secrets.randbelow(10000):04d}"
        if interactive:
            banner = (
                "\n"
                "============================================================\n"
                f"  Moonlight PIN Pairing — Enter PIN:  {pin}\n"
                "  Open Sunshine Web UI: https://127.0.0.1:47990/pin\n"
                "  (Waiting for you to submit the 4-digit PIN...)\n"
                "============================================================\n"
            )
            print(banner, flush=True)
    else:
        pin = str(pin).strip()
        if not re.fullmatch(r"\d{4}", pin):
            raise ValueError(f"PIN must be exactly 4 digits, got {pin!r}")

    session_uuid = str(uuid.uuid4())
    uid = client.identity.uniqueid
    steps: List[Dict[str, Any]] = []
    report: Dict[str, Any] = {
        "ok": False,
        "pin_mode": "interactive" if interactive else "preset",
        "hash_alg": "SHA-256" if use_sha256 else "SHA-1",
        "client_uniqueid": uid,
        "steps": steps,
        "server_cert": None,
        "server_hash_verified": False,
        "server_sig_verified": False,
    }

    def _base_params() -> Dict[str, str]:
        return {
            "uniqueid": uid,
            "uuid": session_uuid,
            "devicename": "roth",
            "updateState": "1",
        }

    # Step 1: getservercert
    salt = os.urandom(16)
    aes_key = _derive_aes_key(salt, pin, use_sha256=use_sha256)
    p1 = _base_params()
    p1.update({
        "phrase": "getservercert",
        "salt": salt.hex(),
        "clientcert": client.identity.cert_pem.hex(),
    })
    st1, x1, _, ms1 = client.request_xml("/pair", params=p1, use_https=False, timeout=pair_timeout)
    plaincert_hex = x1.get("plaincert", "")
    ok1 = st1 == 200 and x1.get("paired") == "1" and bool(plaincert_hex)
    steps.append({
        "step": 1,
        "name": "getservercert",
        "http_status": st1,
        "paired": x1.get("paired"),
        "ok": ok1,
        "elapsed_ms": round(ms1, 2),
        "detail": {"has_plaincert": bool(plaincert_hex)},
    })
    if not ok1:
        report["error"] = f"Step 1 getservercert failed: {x1}"
        return report

    server_cert_pem = bytes.fromhex(plaincert_hex)
    server_cert_sig = _extract_x509_signature_from_pem(server_cert_pem)
    report["server_cert"] = inspect_x509_pem(server_cert_pem)

    # Step 2: clientchallenge
    client_challenge = os.urandom(16)
    enc_challenge = _aes_128_ecb_encrypt(aes_key, client_challenge)
    p2 = _base_params()
    p2["clientchallenge"] = enc_challenge.hex()
    st2, x2, _, ms2 = client.request_xml("/pair", params=p2, use_https=False, timeout=pair_timeout)
    cr_hex = x2.get("challengeresponse", "")
    ok2 = st2 == 200 and x2.get("paired") == "1" and bool(cr_hex)
    steps.append({
        "step": 2,
        "name": "clientchallenge",
        "http_status": st2,
        "paired": x2.get("paired"),
        "ok": ok2,
        "elapsed_ms": round(ms2, 2),
        "detail": {"challengeresponse_bytes": len(cr_hex) // 2},
    })
    if not ok2:
        report["error"] = f"Step 2 clientchallenge failed: {x2}"
        return report

    cr_plain = _aes_128_ecb_decrypt(aes_key, bytes.fromhex(cr_hex))
    if len(cr_plain) < hash_len + 16:
        report["error"] = f"Step 2 challengeresponse too short: {len(cr_plain)} bytes"
        return report
    server_hash = cr_plain[:hash_len]
    server_challenge = cr_plain[hash_len:hash_len + 16]

    # Step 3: serverchallengeresp
    client_secret = os.urandom(16)
    client_resp_hash = _hash_bytes(server_challenge + client.identity.cert_sig + client_secret, use_sha256)
    enc_resp = _aes_128_ecb_encrypt(aes_key, client_resp_hash)
    p3 = _base_params()
    p3["serverchallengeresp"] = enc_resp.hex()
    st3, x3, _, ms3 = client.request_xml("/pair", params=p3, use_https=False, timeout=pair_timeout)
    ps_hex = x3.get("pairingsecret", "")
    ok3_http = st3 == 200 and x3.get("paired") == "1" and bool(ps_hex)
    if not ok3_http:
        steps.append({
            "step": 3,
            "name": "serverchallengeresp",
            "http_status": st3,
            "paired": x3.get("paired"),
            "ok": False,
            "elapsed_ms": round(ms3, 2),
            "detail": {"pairingsecret_bytes": len(ps_hex) // 2},
        })
        report["error"] = f"Step 3 serverchallengeresp failed: {x3}"
        return report

    ps_raw = bytes.fromhex(ps_hex)
    server_secret = ps_raw[:16]
    server_sig = ps_raw[16:]
    expected_server_hash = _hash_bytes(client_challenge + server_cert_sig + server_secret, use_sha256)
    hash_ok = secrets.compare_digest(server_hash, expected_server_hash)
    sig_ok = _rsa_verify_sha256(server_cert_pem, server_secret, server_sig)
    report["server_hash_verified"] = hash_ok
    report["server_sig_verified"] = sig_ok
    ok3 = hash_ok and sig_ok
    steps.append({
        "step": 3,
        "name": "serverchallengeresp",
        "http_status": st3,
        "paired": x3.get("paired"),
        "ok": ok3,
        "elapsed_ms": round(ms3, 2),
        "detail": {
            "pairingsecret_bytes": len(ps_raw),
            "server_hash_verified": hash_ok,
            "server_sig_verified": sig_ok,
        },
    })
    if not ok3:
        report["error"] = f"Step 3 crypto verification failed: hash_ok={hash_ok}, sig_ok={sig_ok}"
        return report

    # Step 4: clientsecret
    client_sig = client.identity.sign_sha256(client_secret)
    client_pairing_secret = client_secret + client_sig
    p4 = _base_params()
    p4["clientsecret"] = client_pairing_secret.hex()
    st4, x4, _, ms4 = client.request_xml("/pair", params=p4, use_https=False, timeout=pair_timeout)
    ok4 = st4 == 200 and x4.get("paired") == "1"
    steps.append({
        "step": 4,
        "name": "clientsecret",
        "http_status": st4,
        "paired": x4.get("paired"),
        "ok": ok4,
        "elapsed_ms": round(ms4, 2),
        "detail": {"client_pairing_secret_bytes": len(client_pairing_secret)},
    })
    if not ok4:
        report["error"] = f"Step 4 clientsecret failed: {x4}"
        return report

    # Step 5: HTTPS mTLS pairchallenge
    p5 = _base_params()
    p5["phrase"] = "pairchallenge"
    st5, x5, _, ms5 = client.request_xml("/pair", params=p5, use_https=True, timeout=pair_timeout)
    ok5 = st5 == 200 and x5.get("paired") == "1"
    steps.append({
        "step": 5,
        "name": "pairchallenge_mtls",
        "http_status": st5,
        "paired": x5.get("paired"),
        "ok": ok5,
        "elapsed_ms": round(ms5, 2),
        "detail": {"mtls": True},
    })
    if not ok5:
        report["error"] = f"Step 5 mTLS pairchallenge failed: {x5}"
        return report

    report["ok"] = True
    return report


# ---------------------------------------------------------------------------
# TCP RTSP Session Client
# ---------------------------------------------------------------------------

class RTSPSession:
    """Minimal Moonlight TCP RTSP client (OPTIONS/DESCRIBE/SETUP/ANNOUNCE/PLAY)."""

    def __init__(
        self,
        host: str,
        port: int,
        rtsp_url: Optional[str] = None,
        client_video_port: int = 47998,
        client_audio_port: int = 48000,
        client_control_port: int = 47999,
        packet_size: int = 1200,
        bitrate_kbps: int = 15000,
        width: int = 1920,
        height: int = 1080,
        fps: int = 60,
        timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.port = port
        self.rtsp_url = rtsp_url or f"rtsp://{host}:{port}"
        self.client_video_port = client_video_port
        self.client_audio_port = client_audio_port
        self.client_control_port = client_control_port
        self.packet_size = packet_size
        self.bitrate_kbps = bitrate_kbps
        self.width = width
        self.height = height
        self.fps = fps
        self.timeout = timeout
        self._sock: Optional[socket.socket] = None
        self._cseq = 0
        self._session_id: Optional[str] = None
        self.server_ports: Dict[str, int] = {}
        self.steps: List[Dict[str, Any]] = []

    def _connect(self) -> socket.socket:
        if self._sock is None:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            sock.settimeout(self.timeout)
            self._sock = sock
        return self._sock

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _send_cmd(
        self,
        method: str,
        target: str,
        headers: Optional[Dict[str, str]] = None,
        body: bytes = b"",
    ) -> Tuple[int, Dict[str, str], bytes, float]:
        sock = self._connect()
        self._cseq += 1
        hdrs = {
            "CSeq": str(self._cseq),
            "X-GS-ClientVersion": "14",
            "Host": f"{self.host}:{self.port}",
        }
        if self._session_id:
            hdrs["Session"] = self._session_id
        if headers:
            hdrs.update(headers)
        if body:
            hdrs["Content-Length"] = str(len(body))
        lines = [f"{method} {target} RTSP/1.0"] + [f"{k}: {v}" for k, v in hdrs.items()]
        raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body

        t0 = time.perf_counter()
        sock.sendall(raw_req)
        buf = bytearray()
        header_end = -1
        while header_end < 0:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError(f"RTSP connection closed during {method}")
            buf.extend(chunk)
            header_end = buf.find(b"\r\n\r\n")
        head_bytes = bytes(buf[:header_end])
        rest = bytearray(buf[header_end + 4:])
        head_lines = head_bytes.decode("latin-1", "replace").split("\r\n")
        status_parts = head_lines[0].split(" ", 2)
        status_code = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 0
        resp_headers: Dict[str, str] = {}
        for line in head_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()
        content_len = int(resp_headers.get("content-length", "0") or "0")
        while len(rest) < content_len:
            chunk = sock.recv(4096)
            if not chunk:
                break
            rest.extend(chunk)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if "session" in resp_headers and not self._session_id:
            self._session_id = resp_headers["session"].split(";", 1)[0].strip()
        return status_code, resp_headers, bytes(rest[:content_len]), elapsed_ms

    def _parse_server_port(self, resp_headers: Dict[str, str]) -> Optional[int]:
        transport = resp_headers.get("transport", "")
        m = re.search(r"server_port=(\d+)", transport)
        return int(m.group(1)) if m else None

    def _build_sdp(self) -> bytes:
        lines = [
            "v=0",
            "o=android 0 14 IN IPv4 127.0.0.1",
            "s=NVIDIA Streaming Client",
            "a=x-nv-general.featureFlags:167",
            "a=x-nv-general.useReliableUdp:13",
            f"a=x-nv-video[0].clientViewportWd:{self.width}",
            f"a=x-nv-video[0].clientViewportHt:{self.height}",
            f"a=x-nv-video[0].maxFPS:{self.fps}",
            f"a=x-nv-video[0].packetSize:{self.packet_size}",
            "a=x-nv-video[0].rateControlMode:4",
            "a=x-nv-video[0].timeoutLengthMs:7000",
            "a=x-nv-video[0].framesWithInvalidRefThreshold:0",
            f"a=x-nv-video[0].initialBitrateKbps:{self.bitrate_kbps}",
            f"a=x-nv-video[0].initialPeakBitrateKbps:{self.bitrate_kbps}",
            "a=x-nv-video[0].maxNumReferenceFrames:1",
            "a=x-nv-vqos[0].fec.enable:0",
            "a=x-nv-vqos[0].fec.minRequiredFecPackets:0",
            "a=x-nv-vqos[0].bw.minimumBitrateKbps:5000",
            f"a=x-nv-vqos[0].bw.maximumBitrateKbps:{self.bitrate_kbps}",
            "a=x-nv-audio.surround.numChannels:2",
            "a=x-nv-audio.surround.channelMask:3",
            "a=x-nv-audio.surround.enable:0",
            "a=x-nv-clientSupportHevc:1",
            "",
        ]
        return "\r\n".join(lines).encode("ascii")

    def start(self) -> Dict[str, Any]:
        """Run full OPTIONS -> DESCRIBE -> SETUP(video/audio/control) -> ANNOUNCE -> PLAY."""
        try:
            # OPTIONS
            st, _, _, ms = self._send_cmd("OPTIONS", self.rtsp_url)
            self.steps.append({"method": "OPTIONS", "status": st, "elapsed_ms": round(ms, 2)})
            if st != 200:
                return {"ok": False, "error": f"OPTIONS returned {st}", "steps": self.steps}

            # DESCRIBE
            st, _, body, ms = self._send_cmd(
                "DESCRIBE",
                self.rtsp_url,
                headers={"Accept": "application/sdp", "If-Modified-Since": "Thu, 01 Jan 1970 00:00:00 GMT"},
            )
            self.steps.append({"method": "DESCRIBE", "status": st, "elapsed_ms": round(ms, 2), "sdp_bytes": len(body)})
            if st != 200:
                return {"ok": False, "error": f"DESCRIBE returned {st}", "steps": self.steps}

            # SETUP streams
            for name, stream_id, cport in (
                ("video", "streamid=video/0/0", self.client_video_port),
                ("audio", "streamid=audio/0/0", self.client_audio_port),
                ("control", "streamid=control/13/0", self.client_control_port),
            ):
                transport = f"unicast;X-GS-ClientPort={cport}-{cport + 1}"
                st, hdrs, _, ms = self._send_cmd("SETUP", stream_id, headers={"Transport": transport})
                sp = self._parse_server_port(hdrs)
                if sp is not None:
                    self.server_ports[name] = sp
                self.steps.append({
                    "method": "SETUP",
                    "stream": name,
                    "target": stream_id,
                    "status": st,
                    "server_port": sp,
                    "elapsed_ms": round(ms, 2),
                })
                if name == "video" and st != 200:
                    return {"ok": False, "error": f"SETUP video returned {st}", "steps": self.steps}

            # ANNOUNCE
            sdp = self._build_sdp()
            st, _, _, ms = self._send_cmd(
                "ANNOUNCE",
                self.rtsp_url,
                headers={"Content-Type": "application/sdp"},
                body=sdp,
            )
            self.steps.append({
                "method": "ANNOUNCE",
                "status": st,
                "elapsed_ms": round(ms, 2),
                "packet_size": self.packet_size,
                "fec_enable": 0,
            })
            if st != 200:
                return {"ok": False, "error": f"ANNOUNCE returned {st}", "steps": self.steps}

            # PLAY
            st, _, _, ms = self._send_cmd("PLAY", self.rtsp_url)
            self.steps.append({"method": "PLAY", "status": st, "elapsed_ms": round(ms, 2)})
            if st != 200:
                return {"ok": False, "error": f"PLAY returned {st}", "steps": self.steps}

            return {
                "ok": True,
                "session_id": self._session_id,
                "server_ports": self.server_ports,
                "packet_size": self.packet_size,
                "fec_enable": 0,
                "steps": self.steps,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc), "steps": self.steps}


# ---------------------------------------------------------------------------
# Moonlight RTP / NV_VIDEO_PACKET Parser & Frame Consumer
# ---------------------------------------------------------------------------

def _percentile(values: List[float], pct: float) -> Optional[float]:
    if not values:
        return None
    s = sorted(values)
    if len(s) == 1:
        return round(s[0], 3)
    k = (len(s) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    d = k - f
    return round(s[f] + (s[c] - s[f]) * d, 3)


def _payload_has_idr_nal(payload: bytes) -> bool:
    """Best-effort detection of H.264/HEVC IDR NAL unit or mock IDR marker."""
    if not payload:
        return False
    if payload[:4] == b"IDR!":
        return True
    # Check Annex-B start codes in first 128 bytes
    sample = payload[:128]
    i = 0
    n = len(sample)
    while i + 4 < n:
        if sample[i:i + 3] == b"\x00\x00\x01":
            nal_off = i + 3
        elif sample[i:i + 4] == b"\x00\x00\x00\x01":
            nal_off = i + 4
        else:
            i += 1
            continue
        if nal_off < n:
            b = sample[nal_off]
            h264_type = b & 0x1F
            hevc_type = (b >> 1) & 0x3F
            # H.264 IDR=5 (0x65); HEVC IDR_W_RADL=19 (0x26), IDR_N_LP=20 (0x28).
            # Do NOT match HEVC VPS=32 because H.264 non-IDR P slice 0x41 has (0x41 >> 1) == 32!
            if h264_type == 5 or hevc_type in (19, 20):
                return True
        i = nal_off + 1
    return False


def parse_moonlight_rtp_video_packet(datagram: bytes) -> Optional[Dict[str, Any]]:
    """Parse 12B RTP header + 16B Moonlight NV_VIDEO_PACKET header."""
    if len(datagram) < RTP_HEADER_SIZE + NV_VIDEO_PACKET_SIZE:
        return None
    v_p_x_cc, m_pt, rtp_seq, rtp_ts, ssrc = struct.unpack("!BBHII", datagram[:RTP_HEADER_SIZE])
    version = (v_p_x_cc >> 6) & 0x03
    if version != 2:
        return None
    cc = v_p_x_cc & 0x0F
    offset = RTP_HEADER_SIZE + cc * 4
    if v_p_x_cc & 0x10:  # RTP header extension
        if len(datagram) < offset + 4:
            return None
        _, ext_words = struct.unpack("!HH", datagram[offset:offset + 4])
        offset += 4 + ext_words * 4
    if len(datagram) < offset + NV_VIDEO_PACKET_SIZE:
        return None
    (
        raw_stream_pkt_idx,
        frame_idx,
        flags,
        reserved_zero,
        multi_fec_flags,
        multi_fec_blocks,
        fec_info,
    ) = struct.unpack("<IIBBBBI", datagram[offset:offset + NV_VIDEO_PACKET_SIZE])
    # Moonlight/Sunshine packs the 24-bit stream packet index in bits 8..31.
    stream_pkt_idx = (raw_stream_pkt_idx >> 8) & 0x00FFFFFF
    payload = datagram[offset + NV_VIDEO_PACKET_SIZE:]
    is_sof = bool(flags & FLAG_SOF)
    is_eof = bool(flags & FLAG_EOF)
    # Detect IDR via optional flag, or Annex-B NAL unit header
    is_idr = bool(flags & FLAG_IDR) or (is_sof and _payload_has_idr_nal(payload))
    return {
        "rtp_seq": rtp_seq,
        "rtp_ts": rtp_ts,
        "ssrc": ssrc,
        "payload_type": m_pt & 0x7F,
        "marker": bool(m_pt & 0x80),
        "stream_packet_index": stream_pkt_idx,
        "raw_stream_packet_index": raw_stream_pkt_idx,
        "frame_index": frame_idx,
        "flags": flags,
        "reserved_zero": reserved_zero,
        "multi_fec_flags": multi_fec_flags,
        "multi_fec_blocks": multi_fec_blocks,
        "fec_info": fec_info,
        "is_sof": is_sof,
        "is_eof": is_eof,
        "is_idr": is_idr,
        "payload_len": len(payload),
        "total_len": len(datagram),
    }


@dataclasses.dataclass
class _FrameState:
    frame_index: int
    first_ts: float
    last_ts: float
    has_sof: bool = False
    has_eof: bool = False
    is_idr: bool = False
    pkt_indices: Set[int] = dataclasses.field(default_factory=set)
    min_pkt_idx: int = 1 << 62
    max_pkt_idx: int = -1
    total_bytes: int = 0
    payload_bytes: int = 0
    complete: bool = False

    def add(self, pkt: Dict[str, Any], ts: float) -> None:
        self.last_ts = ts
        idx = pkt["stream_packet_index"]
        self.pkt_indices.add(idx)
        if idx < self.min_pkt_idx:
            self.min_pkt_idx = idx
        if idx > self.max_pkt_idx:
            self.max_pkt_idx = idx
        if pkt["is_sof"]:
            self.has_sof = True
        if pkt["is_eof"]:
            self.has_eof = True
        if pkt["is_idr"]:
            self.is_idr = True
        self.total_bytes += pkt["total_len"]
        self.payload_bytes += pkt["payload_len"]

    def check_complete(self) -> bool:
        if not (self.has_sof and self.has_eof):
            return False
        if self.max_pkt_idx < self.min_pkt_idx:
            return False
        expected = self.max_pkt_idx - self.min_pkt_idx + 1
        return len(self.pkt_indices) == expected


def _seq_diff_u16(a: int, b: int) -> int:
    """Signed circular difference a - b for uint16 RTP sequence numbers."""
    d = (a - b) & 0xFFFF
    return d - 0x10000 if d >= 0x8000 else d


class VideoFrameConsumer:
    """Reassembles Moonlight RTP / NV_VIDEO_PACKET streams and collects frame metrics."""

    def __init__(self, expected_fps: float = 60.0) -> None:
        self.expected_fps = expected_fps
        self.rtp_packets_received = 0
        self.rtp_bytes_received = 0
        self.rtp_payload_bytes = 0
        self.non_rtp_packets = 0
        self.duplicate_rtp_packets = 0
        self.out_of_order_packets = 0
        self.stream_pkt_idx_gaps = 0
        self._last_stream_pkt_idx: Optional[int] = None
        self._max_rtp_seq_unwrapped: Optional[int] = None
        self._min_rtp_seq_unwrapped: Optional[int] = None
        self._seen_rtp_unwrapped: Set[int] = set()
        self._frames: Dict[int, _FrameState] = {}
        self._complete_frame_times: List[float] = []
        self._complete_frame_indices: List[int] = []
        self._first_pkt_ts: Optional[float] = None
        self._last_pkt_ts: Optional[float] = None
        self._last_complete_ts: Optional[float] = None
        self._frame_intervals_ms: List[float] = []

    def process_datagram(self, datagram: bytes, now: Optional[float] = None) -> None:
        ts = now if now is not None else time.perf_counter()
        pkt = parse_moonlight_rtp_video_packet(datagram)
        if pkt is None:
            self.non_rtp_packets += 1
            return

        if self._first_pkt_ts is None:
            self._first_pkt_ts = ts
        self._last_pkt_ts = ts

        self.rtp_packets_received += 1
        self.rtp_bytes_received += pkt["total_len"]
        self.rtp_payload_bytes += pkt["payload_len"]

        # Unwrapped RTP seq tracking (handles 16-bit wrap and out-of-order packets)
        seq = pkt["rtp_seq"]
        if self._max_rtp_seq_unwrapped is None:
            unwrapped = seq
            self._max_rtp_seq_unwrapped = unwrapped
            self._min_rtp_seq_unwrapped = unwrapped
            self._seen_rtp_unwrapped.add(unwrapped)
        else:
            last_max_u16 = self._max_rtp_seq_unwrapped & 0xFFFF
            delta = _seq_diff_u16(seq, last_max_u16)
            unwrapped = self._max_rtp_seq_unwrapped + delta
            if unwrapped in self._seen_rtp_unwrapped:
                self.duplicate_rtp_packets += 1
            else:
                self._seen_rtp_unwrapped.add(unwrapped)
                if delta < 0:
                    self.out_of_order_packets += 1
                if unwrapped > self._max_rtp_seq_unwrapped:
                    self._max_rtp_seq_unwrapped = unwrapped
                if self._min_rtp_seq_unwrapped is not None and unwrapped < self._min_rtp_seq_unwrapped:
                    self._min_rtp_seq_unwrapped = unwrapped

        # Stream packet index gap count
        sp_idx = pkt["stream_packet_index"]
        if self._last_stream_pkt_idx is not None and sp_idx > self._last_stream_pkt_idx + 1:
            self.stream_pkt_idx_gaps += sp_idx - self._last_stream_pkt_idx - 1
        if self._last_stream_pkt_idx is None or sp_idx > self._last_stream_pkt_idx:
            self._last_stream_pkt_idx = sp_idx

        # Per-frame reassembly
        fidx = pkt["frame_index"]
        st = self._frames.get(fidx)
        if st is None:
            st = _FrameState(frame_index=fidx, first_ts=ts, last_ts=ts)
            self._frames[fidx] = st
        was_complete = st.complete
        st.add(pkt, ts)
        if not was_complete and st.check_complete():
            st.complete = True
            self._complete_frame_times.append(ts)
            self._complete_frame_indices.append(fidx)
            if self._last_complete_ts is not None:
                self._frame_intervals_ms.append((ts - self._last_complete_ts) * 1000.0)
            self._last_complete_ts = ts

    def summarize(self, duration_s: float) -> Dict[str, Any]:
        eff_dur = max(duration_s, 1e-6)
        active_dur = (
            max(self._last_pkt_ts - self._first_pkt_ts, 1e-6)
            if (self._first_pkt_ts is not None and self._last_pkt_ts is not None)
            else eff_dur
        )

        # Unique RTP seq span vs received
        if self._max_rtp_seq_unwrapped is not None and self._min_rtp_seq_unwrapped is not None:
            rtp_expected_span = self._max_rtp_seq_unwrapped - self._min_rtp_seq_unwrapped + 1
            unique_received = len(self._seen_rtp_unwrapped)
            rtp_lost = max(0, rtp_expected_span - unique_received)
        else:
            rtp_expected_span = 0
            unique_received = 0
            rtp_lost = 0

        rtp_loss_pct = (rtp_lost / rtp_expected_span * 100.0) if rtp_expected_span > 0 else 0.0

        total_frames_seen = len(self._frames)
        complete_frames = sum(1 for f in self._frames.values() if f.complete)
        incomplete_frames = total_frames_seen - complete_frames
        idr_seen = sum(1 for f in self._frames.values() if f.is_idr)
        idr_complete = sum(1 for f in self._frames.values() if f.is_idr and f.complete)
        p_seen = total_frames_seen - idr_seen
        p_complete = complete_frames - idr_complete

        if self._frames:
            min_f = min(self._frames.keys())
            max_f = max(self._frames.keys())
            frame_span = max_f - min_f + 1
        else:
            min_f = None
            max_f = None
            frame_span = 0

        expected_frames_wall = max(1, int(round(duration_s * self.expected_fps)))
        frame_completion_pct_wall = complete_frames / expected_frames_wall * 100.0
        frame_completion_pct_span = (complete_frames / frame_span * 100.0) if frame_span > 0 else 0.0
        idr_completion_pct = (idr_complete / idr_seen * 100.0) if idr_seen > 0 else 0.0

        bitrate_mbps = (self.rtp_bytes_received * 8.0) / eff_dur / 1_000_000.0
        active_bitrate_mbps = (self.rtp_bytes_received * 8.0) / active_dur / 1_000_000.0
        payload_bitrate_mbps = (self.rtp_payload_bytes * 8.0) / eff_dur / 1_000_000.0

        return {
            "duration_s": round(duration_s, 3),
            "active_stream_s": round(active_dur, 3),
            "expected_fps": self.expected_fps,
            "expected_frames_wall": expected_frames_wall,
            "frame_index_min": min_f,
            "frame_index_max": max_f,
            "frame_index_span": frame_span,
            "total_frames_seen": total_frames_seen,
            "complete_frames": complete_frames,
            "incomplete_frames": incomplete_frames,
            "frame_completion_pct": round(frame_completion_pct_span, 2),
            "frame_completion_pct_vs_wall": round(frame_completion_pct_wall, 2),
            "effective_fps": round(complete_frames / eff_dur, 2),
            "idr_frames_seen": idr_seen,
            "idr_frames_complete": idr_complete,
            "idr_completion_pct": round(idr_completion_pct, 2),
            "p_frames_seen": p_seen,
            "p_frames_complete": p_complete,
            "rtp_packets_received": self.rtp_packets_received,
            "rtp_unique_packets": unique_received,
            "rtp_expected_span": rtp_expected_span,
            "rtp_packets_lost": rtp_lost,
            "rtp_loss_pct": round(rtp_loss_pct, 2),
            "duplicate_rtp_packets": self.duplicate_rtp_packets,
            "out_of_order_packets": self.out_of_order_packets,
            "stream_pkt_idx_gaps": self.stream_pkt_idx_gaps,
            "non_rtp_packets": self.non_rtp_packets,
            "rtp_bytes_received": self.rtp_bytes_received,
            "rtp_payload_bytes": self.rtp_payload_bytes,
            "video_bitrate_mbps": round(bitrate_mbps, 4),
            "active_video_bitrate_mbps": round(active_bitrate_mbps, 4),
            "payload_bitrate_mbps": round(payload_bitrate_mbps, 4),
            "frame_interval_p50_ms": _percentile(self._frame_intervals_ms, 50),
            "frame_interval_p95_ms": _percentile(self._frame_intervals_ms, 95),
            "frame_interval_p99_ms": _percentile(self._frame_intervals_ms, 99),
            "frame_interval_max_ms": round(max(self._frame_intervals_ms), 3) if self._frame_intervals_ms else None,
        }


# ---------------------------------------------------------------------------
# Mesh discovery helper (direct HTTP bypassing proxy)
# ---------------------------------------------------------------------------

def query_mesh_hosts(mesh_api_url: str, timeout: float = 5.0) -> Dict[str, Any]:
    p = urlparse(mesh_api_url)
    host = p.hostname or "127.0.0.1"
    port = p.port or 35998
    path = (p.path.rstrip("/") or "") + "/mesh/hosts"
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        resp = conn.getresponse()
        body = resp.read()
        data = json.loads(body.decode("utf-8", "replace"))
        return {"ok": resp.status == 200, "http_status": resp.status, "data": data}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# End-to-end streaming session runner
# ---------------------------------------------------------------------------

def _make_udp_socket(bind_ip: str, bind_port: int, rcvbuf: int = 4 * 1024 * 1024) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    except OSError:
        pass
    sock.bind((bind_ip, bind_port))
    return sock


def run_consumer_session(args: argparse.Namespace) -> Dict[str, Any]:
    state_dir = Path(args.state_dir).expanduser()
    identity = ClientIdentity(state_dir, uniqueid=args.uniqueid)
    client = MoonlightHTTPClient(
        host=args.host,
        http_port=args.http_port,
        https_port=args.https_port,
        identity=identity,
        timeout=args.http_timeout,
        https_timeout=args.http_timeout,
    )

    if args.probe_real_sunshine:
        return probe_real_sunshine(client, mesh_api_url=args.mesh_api_url)

    report: Dict[str, Any] = {
        "mode": "full_session",
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target": {
            "host": args.host,
            "http_port": args.http_port,
            "https_port": args.https_port,
            "rtsp_port": args.rtsp_port,
            "video_port": args.video_port,
            "audio_port": args.audio_port,
            "control_port": args.control_port,
        },
        "client_uniqueid": identity.uniqueid,
        "crypto_backend": "cryptography" if HAS_CRYPTOGRAPHY else "openssl-cli",
        "mesh_discovery": None,
        "serverinfo_pre_pair": None,
        "pairing": None,
        "serverinfo_mtls": None,
        "applist": None,
        "launch": None,
        "rtsp": None,
        "keepalive": None,
        "video_metrics": None,
        "audio_packets_received": 0,
        "control_packets_received": 0,
        "cancel": None,
        "ok": False,
    }

    if args.mesh_api_url:
        try:
            report["mesh_discovery"] = query_mesh_hosts(args.mesh_api_url)
        except Exception as exc:
            report["mesh_discovery"] = {"ok": False, "error": str(exc)}

    # Pre-pair /serverinfo
    st_si, info_pre, ms_si = client.serverinfo(use_https=False)
    report["serverinfo_pre_pair"] = {
        "http_status": st_si,
        "elapsed_ms": round(ms_si, 2),
        "hostname": info_pre.get("hostname"),
        "SunshineVersion": info_pre.get("SunshineVersion"),
        "appversion": info_pre.get("appversion"),
        "PairStatus": info_pre.get("PairStatus"),
        "state": info_pre.get("state"),
    }

    # 5-step PIN pairing (or skip if --skip-pair)
    if not args.skip_pair:
        interactive = args.pin is None
        pair_res = pair_with_host(
            client,
            pin=args.pin,
            serverinfo=info_pre,
            interactive=interactive,
            pair_timeout=args.pair_timeout,
        )
        report["pairing"] = pair_res
        if not pair_res.get("ok"):
            report["error"] = f"Pairing failed: {pair_res.get('error')}"
            return report
    else:
        report["pairing"] = {"ok": True, "skipped": True}

    # mTLS /serverinfo
    st_sm, info_mtls, ms_sm = client.serverinfo(use_https=True)
    report["serverinfo_mtls"] = {
        "http_status": st_sm,
        "elapsed_ms": round(ms_sm, 2),
        "PairStatus": info_mtls.get("PairStatus"),
        "state": info_mtls.get("state"),
        "SunshineVersion": info_mtls.get("SunshineVersion"),
    }

    # mTLS /applist
    st_al, applist, ms_al = client.applist()
    apps = applist.get("apps", [])
    report["applist"] = {
        "http_status": st_al,
        "elapsed_ms": round(ms_al, 2),
        "apps": apps,
    }
    appid = str(args.appid) if args.appid else (apps[0].get("ID", "881448767") if apps else "881448767")

    if args.pair_only:
        report["ok"] = True
        return report

    launched = False
    rtsp_sess: Optional[RTSPSession] = None
    stop_evt = threading.Event()
    audio_pkts = 0
    control_pkts = 0
    udp_pings_sent = 0
    enet_keepalives_sent = 0

    video_sock = _make_udp_socket(args.bind_ip, args.video_port)
    audio_sock = _make_udp_socket(args.bind_ip, args.audio_port)
    control_sock = _make_udp_socket(args.bind_ip, args.control_port)
    video_sock.settimeout(0.25)
    audio_sock.settimeout(0.25)
    control_sock.settimeout(0.25)

    try:
        # mTLS /launch
        st_l, launch_xml, launch_meta, ms_l = client.launch(
            appid=appid,
            width=args.width,
            height=args.height,
            fps=int(args.fps),
        )
        launched = st_l == 200 and launch_xml.get("gamesession") in ("1", "true", "True", None)
        report["launch"] = {
            "http_status": st_l,
            "elapsed_ms": round(ms_l, 2),
            "gamesession": launch_xml.get("gamesession"),
            "sessionUrl0": launch_xml.get("sessionUrl0"),
            "meta": launch_meta,
        }
        if st_l != 200:
            report["error"] = f"/launch returned HTTP {st_l}"
            return report

        # RTSP over bridged port
        rtsp_url = f"rtsp://{args.host}:{args.rtsp_port}"
        rtsp_sess = RTSPSession(
            host=args.host,
            port=args.rtsp_port,
            rtsp_url=rtsp_url,
            client_video_port=args.video_port,
            client_audio_port=args.audio_port,
            client_control_port=args.control_port,
            packet_size=args.packet_size,
            bitrate_kbps=args.bitrate_kbps,
            width=args.width,
            height=args.height,
            fps=int(args.fps),
            timeout=args.http_timeout,
        )
        rtsp_res = rtsp_sess.start()
        report["rtsp"] = rtsp_res
        if not rtsp_res.get("ok"):
            report["error"] = f"RTSP failed: {rtsp_res.get('error')}"
            return report

        srv_ports = rtsp_res.get("server_ports") or {}
        # If targeting a local MoonlightClientBridge, send UDP ping/keepalive to the bridge's
        # configured local forward ports (or RTSP-returned server ports as fallback).
        ping_video_port = args.bridge_video_port or srv_ports.get("video", args.video_port)
        ping_audio_port = args.bridge_audio_port or srv_ports.get("audio", args.audio_port)
        ping_control_port = args.bridge_control_port or srv_ports.get("control", args.control_port)

        def _audio_rx() -> None:
            nonlocal audio_pkts
            while not stop_evt.is_set():
                try:
                    data, _ = audio_sock.recvfrom(4096)
                    if data:
                        audio_pkts += 1
                except socket.timeout:
                    continue
                except OSError:
                    break

        def _control_rx() -> None:
            nonlocal control_pkts
            while not stop_evt.is_set():
                try:
                    data, _ = control_sock.recvfrom(4096)
                    if data:
                        control_pkts += 1
                except socket.timeout:
                    continue
                except OSError:
                    break

        def _keepalive_tx() -> None:
            nonlocal udp_pings_sent, enet_keepalives_sent
            ping_pkt = b"PING"
            # Minimal ENet-like control keepalive (header + seq)
            seq = 0
            next_ping = 0.0
            next_enet = 0.0
            while not stop_evt.is_set():
                now = time.perf_counter()
                if now >= next_ping:
                    for sock, port in ((video_sock, ping_video_port), (audio_sock, ping_audio_port)):
                        try:
                            sock.sendto(ping_pkt, (args.host, int(port)))
                            udp_pings_sent += 1
                        except OSError:
                            pass
                    next_ping = now + 0.5
                if now >= next_enet:
                    seq = (seq + 1) & 0xFFFF
                    enet_pkt = struct.pack("!BHH", 0x01, seq, 0) + b"ENET"
                    try:
                        control_sock.sendto(enet_pkt, (args.host, int(ping_control_port)))
                        enet_keepalives_sent += 1
                    except OSError:
                        pass
                    next_enet = now + 0.25
                time.sleep(0.05)

        t_audio = threading.Thread(target=_audio_rx, daemon=True)
        t_ctrl = threading.Thread(target=_control_rx, daemon=True)
        t_ka = threading.Thread(target=_keepalive_tx, daemon=True)
        t_audio.start()
        t_ctrl.start()
        t_ka.start()

        # Consume video RTP stream for `duration` seconds
        consumer = VideoFrameConsumer(expected_fps=args.fps)
        t_start = time.perf_counter()
        deadline = t_start + args.duration
        while time.perf_counter() < deadline:
            try:
                datagram, _ = video_sock.recvfrom(65535)
                consumer.process_datagram(datagram, time.perf_counter())
            except socket.timeout:
                continue
            except OSError:
                break
        elapsed = time.perf_counter() - t_start

        stop_evt.set()
        t_audio.join(timeout=1.0)
        t_ctrl.join(timeout=1.0)
        t_ka.join(timeout=1.0)

        report["keepalive"] = {
            "udp_pings_sent": udp_pings_sent,
            "enet_keepalives_sent": enet_keepalives_sent,
            "ping_targets": {
                "video": ping_video_port,
                "audio": ping_audio_port,
                "control": ping_control_port,
            },
        }
        report["video_metrics"] = consumer.summarize(elapsed)
        report["audio_packets_received"] = audio_pkts
        report["control_packets_received"] = control_pkts
        report["ok"] = True
        return report
    finally:
        stop_evt.set()
        if rtsp_sess is not None:
            rtsp_sess.close()
        for s in (video_sock, audio_sock, control_sock):
            try:
                s.close()
            except OSError:
                pass
        if launched or args.always_cancel:
            try:
                st_c, c_xml, ms_c = client.cancel()
                report["cancel"] = {
                    "http_status": st_c,
                    "elapsed_ms": round(ms_c, 2),
                    "cancel": c_xml.get("cancel"),
                    "ok": st_c == 200,
                }
            except Exception as exc:
                report["cancel"] = {"ok": False, "error": str(exc)}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Headless Moonlight protocol client & RTP video consumer")
    p.add_argument("--host", default="127.0.0.1", help="Target host (local MoonlightClientBridge)")
    p.add_argument("--bind-ip", default="127.0.0.1", help="Local UDP bind IP for RTP receive sockets")
    p.add_argument("--http-port", type=int, default=47989)
    p.add_argument("--https-port", type=int, default=47984)
    p.add_argument("--rtsp-port", type=int, default=48010)
    p.add_argument("--video-port", type=int, default=47998)
    p.add_argument("--audio-port", type=int, default=48000)
    p.add_argument("--control-port", type=int, default=47999)
    p.add_argument("--bridge-video-port", type=int, default=None, help="Optional bridge UDP video target for PING")
    p.add_argument("--bridge-audio-port", type=int, default=None, help="Optional bridge UDP audio target for PING")
    p.add_argument("--bridge-control-port", type=int, default=None, help="Optional bridge UDP control target for ENet keepalive")
    p.add_argument("--state-dir", default=str(Path.home() / ".hysterianet-moonlight"))
    p.add_argument("--uniqueid", default=None)
    p.add_argument("--pin", default=None, help="4-digit PIN (omit for interactive real Sunshine pairing)")
    p.add_argument("--skip-pair", action="store_true", help="Skip 5-step pairing (already paired identity)")
    p.add_argument("--pair-only", action="store_true", help="Stop after pairing + mTLS /serverinfo + /applist")
    p.add_argument("--probe-real-sunshine", action="store_true", help="Read-only probe: /serverinfo + Step-1 getservercert + TLS check")
    p.add_argument("--always-cancel", action="store_true", help="Send /cancel in finally even if /launch failed")
    p.add_argument("--mesh-api-url", default=None, help="Optional ZTMeshNode HTTP API URL e.g. http://127.0.0.1:35998")
    p.add_argument("--appid", default=None)
    p.add_argument("--width", type=int, default=1920)
    p.add_argument("--height", type=int, default=1080)
    p.add_argument("--fps", type=float, default=60.0)
    p.add_argument("--packet-size", type=int, default=1200)
    p.add_argument("--bitrate-kbps", type=int, default=15000)
    p.add_argument("--duration", type=float, default=30.0)
    p.add_argument("--http-timeout", type=float, default=10.0)
    p.add_argument("--pair-timeout", type=float, default=120.0)
    p.add_argument("--output", default=None, help="Optional JSON output file path")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        report = run_consumer_session(args)
    except Exception as exc:
        report = {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "mode": "probe_real_sunshine" if args.probe_real_sunshine else "full_session",
        }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text + "\n", encoding="utf-8")
    print(text, flush=True)
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
