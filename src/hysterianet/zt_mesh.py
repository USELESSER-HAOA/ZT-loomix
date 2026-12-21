"""ZeroTier-attached multi-node self-discovery mesh module (pure Python 3 stdlib).

Three-layer discovery architecture:
  - L1 (ZeroTier L2 broadcast + multicast): HMAC-SHA256 signed JSON beacons on
    UDP ``<bcast_ip>:35999`` and ``239.255.77.77:35999`` every 2~3 s.
  - L2 (Zero-relay VPS directory fallback): Optional low-rate HTTP ``/register``
    heartbeat (15~30 s, < 500 B/s, 0 B data relay) via ``http.client`` (avoids
    Windows WPAD ~4.6 s delay from ``urllib.request.urlopen``).
  - L3 (P2P Gossip / PEX): Direct UDP peer exchange enabling transitive
    discovery (A<->B<->C), live RTT/loss telemetry, and TTL eviction (12.0 s).

Local control/query HTTP API (default ``127.0.0.1:35998``):
  - ``GET /mesh/status``: Self info, active peers, sunshine hosts, counters.
  - ``GET /mesh/hosts``:  Filtered ``sunshine-host`` nodes (``?exclude_self=1``).
  - ``GET /health``:      Readiness check.

Compatible with Windows Python 3.10+ and Linux Python 3.12+. Zero third-party
dependencies. No admin privileges or ``zerotier-cli`` required.
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass, field
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import os
import platform
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, urlparse
import uuid
import xml.etree.ElementTree as ET

DEFAULT_MESH_PORT = 35999
DEFAULT_API_PORT = 35998
DEFAULT_MCAST_GROUP = "239.255.77.77"
DEFAULT_SUNSHINE_HTTP_PORT = 47989
DEFAULT_ROOM = "zt-mesh-default"
DEFAULT_MESH_KEY = os.environ.get("HYSTERIANET_MESH_KEY", "hysterianet-zt-mesh-v1")
DEFAULT_SIG_URL = ""

MAX_UDP_BYTES = 60000
MAX_PEX_PEERS_PER_PACKET = 16
MAX_VPS_BODY_BYTES = 1800
MAX_VPS_CANDIDATES = 16
MAX_VPS_STR_LEN = 64

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


# ---------------------------------------------------------------------------
# Helpers: time, JSON, HMAC-SHA256 signing & verification
# ---------------------------------------------------------------------------

def _now_ms() -> int:
    return int(time.time() * 1000)


def _canonical_bytes(payload: Dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in payload.items() if k != "sig"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _key_bytes(key: bytes | str) -> bytes:
    if isinstance(key, bytes):
        return key
    return str(key).encode("utf-8")


def sign_message(payload: Dict[str, Any], key: bytes | str) -> Dict[str, Any]:
    """Return a copy of ``payload`` with an HMAC-SHA256 hex ``sig`` field."""
    msg = dict(payload)
    msg.pop("sig", None)
    sig = hmac.new(_key_bytes(key), _canonical_bytes(msg), hashlib.sha256).hexdigest()
    msg["sig"] = sig
    return msg


def encode_signed_message(payload: Dict[str, Any], key: bytes | str) -> bytes:
    """Sign ``payload`` and encode as compact UTF-8 JSON bytes."""
    signed = sign_message(payload, key)
    return json.dumps(signed, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def verify_message(
    data: bytes | Dict[str, Any],
    key: bytes | str,
    max_skew_ms: int = 30000,
    now_ms: Optional[int] = None,
) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """Validate HMAC-SHA256 signature and timestamp skew.

    Returns ``(ok, payload_or_none, reason)``.
    """
    if isinstance(data, (bytes, bytearray)):
        if len(data) > MAX_UDP_BYTES:
            return False, None, "oversized"
        try:
            obj = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False, None, "invalid_json"
    elif isinstance(data, dict):
        obj = data
    else:
        return False, None, "invalid_type"

    if not isinstance(obj, dict):
        return False, None, "not_object"

    sig = obj.get("sig")
    if not isinstance(sig, str) or len(sig) != 64:
        return False, None, "missing_sig"

    expected = hmac.new(_key_bytes(key), _canonical_bytes(obj), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig.lower(), expected):
        return False, None, "bad_hmac"

    node_id = obj.get("node_id")
    msg_type = obj.get("type")
    if not isinstance(node_id, str) or not node_id or len(node_id) > 128:
        return False, None, "invalid_node_id"
    if not isinstance(msg_type, str) or not msg_type:
        return False, None, "invalid_msg_type"

    ts_ms = obj.get("ts_ms")
    if isinstance(ts_ms, bool) or not isinstance(ts_ms, (int, float)):
        return False, None, "invalid_ts"

    if max_skew_ms > 0:
        ref_ms = _now_ms() if now_ms is None else now_ms
        if abs(ref_ms - int(ts_ms)) > max_skew_ms:
            return False, None, "clock_skew"

    return True, obj, "ok"


def parse_seed_peers(spec: Optional[str | Sequence[Tuple[str, int] | str]]) -> List[Tuple[str, int]]:
    """Parse ``"host:port,host2:port2"`` or a sequence into ``[(host, port), ...]``."""
    out: List[Tuple[str, int]] = []
    if not spec:
        return out
    items: Sequence[Any]
    if isinstance(spec, str):
        items = [part.strip() for part in spec.split(",") if part.strip()]
    else:
        items = spec
    for item in items:
        if isinstance(item, tuple) and len(item) == 2:
            host = str(item[0]).strip()
            port = int(item[1])
            if host and 1 <= port <= 65535:
                out.append((host, port))
        elif isinstance(item, str):
            text = item.strip()
            if ":" not in text:
                continue
            host, port_str = text.rsplit(":", 1)
            host = host.strip().strip("[]")
            try:
                port = int(port_str)
            except ValueError:
                continue
            if host and 1 <= port <= 65535:
                out.append((host, port))
    return out


# ---------------------------------------------------------------------------
# ZeroTier interface & IPv4 auto-detection (no admin / no zerotier-cli)
# ---------------------------------------------------------------------------

def _calc_broadcast(ip_str: str, mask_or_prefix: str | int) -> Optional[str]:
    try:
        net = ipaddress.IPv4Network(f"{ip_str}/{mask_or_prefix}", strict=False)
        return str(net.broadcast_address)
    except ValueError:
        return None


def _is_usable_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified)


def _detect_zt_linux() -> Optional[Dict[str, Any]]:
    # 1) Pure stdlib ioctl on /sys/class/net/zt*
    sys_net = "/sys/class/net"
    if os.path.isdir(sys_net):
        try:
            import fcntl  # POSIX only

            SIOCGIFADDR = 0x8915
            SIOCGIFNETMASK = 0x891B
            SIOCGIFBRDADDR = 0x8919

            names = sorted(n for n in os.listdir(sys_net) if n.lower().startswith("zt"))
            if names:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    for name in names:
                        ifreq = struct.pack("256s", name.encode("utf-8")[:15])
                        try:
                            ip_bytes = fcntl.ioctl(sock.fileno(), SIOCGIFADDR, ifreq)[20:24]
                            ip_str = socket.inet_ntoa(ip_bytes)
                        except OSError:
                            continue
                        if not _is_usable_ipv4(ip_str):
                            continue
                        mask_str = "255.255.255.0"
                        try:
                            m_bytes = fcntl.ioctl(sock.fileno(), SIOCGIFNETMASK, ifreq)[20:24]
                            mask_str = socket.inet_ntoa(m_bytes)
                        except OSError:
                            pass
                        bcast_str = None
                        try:
                            b_bytes = fcntl.ioctl(sock.fileno(), SIOCGIFBRDADDR, ifreq)[20:24]
                            cand = socket.inet_ntoa(b_bytes)
                            if cand and cand != "0.0.0.0":
                                bcast_str = cand
                        except OSError:
                            pass
                        if not bcast_str:
                            bcast_str = _calc_broadcast(ip_str, mask_str)
                        return {
                            "zt_ip": ip_str,
                            "netmask": mask_str,
                            "bcast_ip": bcast_str,
                            "iface": name,
                            "source": "linux-ioctl",
                        }
                finally:
                    sock.close()
        except Exception:
            pass

    # 2) Fallback: `ip -4 -o addr show`
    try:
        res = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                iface = parts[1]
                if not iface.lower().startswith("zt"):
                    continue
                if "inet" in parts:
                    idx = parts.index("inet")
                    if idx + 1 < len(parts) and "/" in parts[idx + 1]:
                        ip_str, prefix = parts[idx + 1].split("/", 1)
                        if _is_usable_ipv4(ip_str):
                            bcast_str = _calc_broadcast(ip_str, prefix)
                            if "brd" in parts:
                                bi = parts.index("brd")
                                if bi + 1 < len(parts):
                                    bcast_str = parts[bi + 1]
                            net = ipaddress.IPv4Network(f"{ip_str}/{prefix}", strict=False)
                            return {
                                "zt_ip": ip_str,
                                "netmask": str(net.netmask),
                                "bcast_ip": bcast_str,
                                "iface": iface,
                                "source": "linux-ip-cmd",
                            }
    except Exception:
        pass
    return None


def _detect_zt_windows() -> Optional[Dict[str, Any]]:
    try:
        res = subprocess.run(
            ["ipconfig"],
            capture_output=True,
            timeout=3.0,
            check=False,
        )
        raw = res.stdout or b""
        # Try utf-8 first, then active OEM/mbcs code page (handles Chinese Windows)
        text = None
        for enc in ("utf-8", "gbk", "cp936", "mbcs", "latin-1"):
            try:
                text = raw.decode(enc)
                break
            except (UnicodeDecodeError, LookupError):
                continue
        if not text:
            return None
    except Exception:
        return None

    # Split into adapter sections (lines starting with non-whitespace ending with ':')
    sections: List[Tuple[str, List[str]]] = []
    cur_header = ""
    cur_lines: List[str] = []
    for line in text.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            if cur_header:
                sections.append((cur_header, cur_lines))
            cur_header = line.strip().rstrip(":")
            cur_lines = []
        elif cur_header:
            cur_lines.append(line)
    if cur_header:
        sections.append((cur_header, cur_lines))

    # First pass: explicit ZeroTier adapter name match
    for header, lines in sections:
        if "zerotier" not in header.lower():
            continue
        ip_str: Optional[str] = None
        mask_str: Optional[str] = None
        for ln in lines:
            # Skip gateway line (usually has no "mask" / "掩码", appears after mask)
            m = _IPV4_RE.search(ln)
            if not m:
                continue
            cand = m.group(1)
            low = ln.lower()
            if "mask" in low or "掩码" in ln:
                mask_str = cand
            elif ("ipv4" in low or "ip address" in low or "ip 地址" in low) and ip_str is None:
                if _is_usable_ipv4(cand):
                    ip_str = cand
            elif ip_str is None and _is_usable_ipv4(cand):
                ip_str = cand
        if ip_str:
            eff_mask = mask_str or "255.255.255.0"
            return {
                "zt_ip": ip_str,
                "netmask": eff_mask,
                "bcast_ip": _calc_broadcast(ip_str, eff_mask),
                "iface": header,
                "source": "windows-ipconfig",
            }
    return None


def detect_zerotier_interface() -> Dict[str, Any]:
    """Auto-detect local ZeroTier IPv4, netmask, and broadcast address.

    Never requires administrator privileges or ``zerotier-cli``.
    """
    info: Optional[Dict[str, Any]] = None
    if platform.system().lower().startswith("win"):
        info = _detect_zt_windows()
    else:
        info = _detect_zt_linux()
    if info:
        return info

    # Generic fallback: pick first non-loopback IPv4 from hostname resolution
    fallback_ip = "127.0.0.1"
    try:
        for ai in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            cand = ai[4][0]
            if _is_usable_ipv4(cand):
                fallback_ip = cand
                break
    except OSError:
        pass

    bcast = None if fallback_ip.startswith("127.") else _calc_broadcast(fallback_ip, 24)
    return {
        "zt_ip": fallback_ip,
        "netmask": "255.255.255.0",
        "bcast_ip": bcast,
        "iface": "fallback",
        "source": "hostname-fallback",
    }


# ---------------------------------------------------------------------------
# Local Sunshine /serverinfo auto-detection (http.client, no WPAD delay)
# ---------------------------------------------------------------------------

def parse_sunshine_serverinfo_xml(
    xml_data: bytes | str,
    http_port: int = DEFAULT_SUNSHINE_HTTP_PORT,
) -> Optional[Dict[str, Any]]:
    """Parse a Sunshine ``/serverinfo`` XML payload into structured metadata."""
    if not xml_data:
        return None
    if isinstance(xml_data, bytes):
        try:
            text = xml_data.decode("utf-8", errors="replace")
        except Exception:
            return None
    else:
        text = xml_data

    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None

    def _tag_text(name: str, default: str = "") -> str:
        el = root.find(name)
        if el is None or el.text is None:
            return default
        return el.text.strip()

    def _tag_int(name: str, default: int) -> int:
        raw = _tag_text(name, "")
        try:
            return int(raw)
        except ValueError:
            return default

    version = _tag_text("SunshineVersion")
    uniqueid = _tag_text("uniqueid")
    if not version and not uniqueid:
        return None

    ext_port = _tag_int("ExternalPort", http_port)
    https_port = _tag_int("HttpsPort", 47984)
    rtsp_port = ext_port + 21 if ext_port > 0 else 48010
    status_attr = root.attrib.get("status_code", "200")
    try:
        status_code = int(status_attr)
    except ValueError:
        status_code = 200

    return {
        "hostname": _tag_text("hostname"),
        "uniqueid": uniqueid,
        "version": version,
        "https_port": https_port,
        "external_port": ext_port,
        "http_port": http_port,
        "rtsp_port": rtsp_port,
        "state": _tag_text("state", "UNKNOWN"),
        "pair_status": _tag_int("PairStatus", 0),
        "current_game": _tag_int("currentgame", 0),
        "status_code": status_code,
    }


def probe_local_sunshine(
    host: str = "127.0.0.1",
    http_port: int = DEFAULT_SUNSHINE_HTTP_PORT,
    timeout_sec: float = 0.8,
) -> Optional[Dict[str, Any]]:
    """Probe local Sunshine ``GET /serverinfo`` using ``http.client`` (no WPAD)."""
    if http_port <= 0:
        return None
    conn: Optional[http.client.HTTPConnection] = None
    try:
        conn = http.client.HTTPConnection(host, http_port, timeout=timeout_sec)
        conn.request("GET", "/serverinfo", headers={"Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(16384)
        if resp.status != 200:
            return None
        return parse_sunshine_serverinfo_xml(body, http_port=http_port)
    except OSError:
        return None
    except http.client.HTTPException:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Zero-relay VPS directory client (http.client, no WPAD, strict size cap)
# ---------------------------------------------------------------------------

def _http_post_json_no_proxy(
    url: str,
    payload: Dict[str, Any],
    timeout_sec: float = 3.0,
) -> Tuple[int, Dict[str, Any], int, int]:
    """POST JSON using ``http.client`` bypassing system proxies/WPAD.

    Returns ``(status_code, json_body_dict, tx_bytes, rx_bytes)``.
    """
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"invalid url: {url}")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(body) > MAX_VPS_BODY_BYTES:
        raise ValueError(f"VPS request body {len(body)} exceeds cap {MAX_VPS_BODY_BYTES}")

    conn: Optional[http.client.HTTPConnection] = None
    try:
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout_sec)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout_sec)
        conn.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(32768)
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
            if not isinstance(data, dict):
                data = {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            data = {}
        return resp.status, data, len(body), len(raw)
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Peer record
# ---------------------------------------------------------------------------

@dataclass
class PeerEntry:
    node_id: str
    zt_ip: str
    mesh_port: int
    api_port: int
    roles: List[str]
    services: Dict[str, Any]
    bridge_ports: Dict[str, Any]
    nat_hints: Dict[str, Any]
    metrics: Dict[str, Any]
    ts_ms: int
    seq: int
    udp_addr: Tuple[str, int]
    first_seen_mono: float
    last_seen_mono: float
    discovered_via: set[str] = field(default_factory=set)
    via_node_id: Optional[str] = None
    # RTT / loss tracking
    rtt_ms: Optional[float] = None
    ping_outcomes: Deque[bool] = field(default_factory=lambda: deque(maxlen=20))

    def loss_rate(self) -> float:
        if not self.ping_outcomes:
            return float(self.metrics.get("loss_rate", 0.0) or 0.0)
        lost = sum(1 for ok in self.ping_outcomes if not ok)
        return round(lost / len(self.ping_outcomes), 4)

    def to_public_dict(self, now_mono: float) -> Dict[str, Any]:
        merged_metrics = dict(self.metrics)
        if self.rtt_ms is not None:
            merged_metrics["rtt_ms"] = round(self.rtt_ms, 3)
        if self.ping_outcomes:
            merged_metrics["loss_rate"] = self.loss_rate()
        return {
            "node_id": self.node_id,
            "zt_ip": self.zt_ip,
            "mesh_port": self.mesh_port,
            "api_port": self.api_port,
            "roles": list(self.roles),
            "services": dict(self.services),
            "bridge_ports": dict(self.bridge_ports),
            "nat_hints": dict(self.nat_hints),
            "metrics": merged_metrics,
            "ts_ms": self.ts_ms,
            "seq": self.seq,
            "udp_addr": f"{self.udp_addr[0]}:{self.udp_addr[1]}",
            "discovered_via": sorted(self.discovered_via),
            "via_node_id": self.via_node_id,
            "last_seen_age_sec": round(max(0.0, now_mono - self.last_seen_mono), 3),
            "is_self": False,
        }

    def to_pex_entry(self, now_mono: float) -> Dict[str, Any]:
        merged_metrics = dict(self.metrics)
        if self.rtt_ms is not None:
            merged_metrics["rtt_ms"] = round(self.rtt_ms, 3)
        if self.ping_outcomes:
            merged_metrics["loss_rate"] = self.loss_rate()
        return {
            "node_id": self.node_id,
            "zt_ip": self.zt_ip,
            "mesh_port": self.mesh_port,
            "api_port": self.api_port,
            "roles": list(self.roles),
            "services": dict(self.services),
            "bridge_ports": dict(self.bridge_ports),
            "nat_hints": dict(self.nat_hints),
            "metrics": merged_metrics,
            "ts_ms": self.ts_ms,
            "seq": self.seq,
            "age_ms": int(max(0.0, (now_mono - self.last_seen_mono) * 1000.0)),
            "udp_ip": self.udp_addr[0],
        }


# ---------------------------------------------------------------------------
# Local query HTTP API server
# ---------------------------------------------------------------------------

def _make_api_handler(node: "ZTMeshNode") -> type[http.server.BaseHTTPRequestHandler]:
    class MeshAPIHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "ZTMeshAPI/1.0"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = parse_qs(parsed.query)
            if path == "/health":
                self._send_json(200, {"ok": True, "node_id": node.node_id})
            elif path == "/mesh/status":
                self._send_json(200, node.get_status())
            elif path == "/mesh/hosts":
                exclude_self = qs.get("exclude_self", ["0"])[0] in ("1", "true", "yes")
                hosts = node.get_sunshine_hosts(include_self=not exclude_self)
                self._send_json(200, {"ok": True, "hosts": hosts, "count": len(hosts)})
            else:
                self._send_json(404, {"ok": False, "error": "not_found", "path": path})

    return MeshAPIHandler


class _ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


# ---------------------------------------------------------------------------
# ZTMeshNode
# ---------------------------------------------------------------------------

class ZTMeshNode:
    """ZeroTier-attached multi-node self-discovery mesh node (L1 + L2 + L3)."""

    def __init__(
        self,
        *,
        zt_ip: Optional[str] = None,
        bcast_ip: Optional[str] = None,
        mesh_port: int = DEFAULT_MESH_PORT,
        api_port: int = DEFAULT_API_PORT,
        api_bind: str = "127.0.0.1",
        udp_bind: Optional[str] = None,
        node_id: Optional[str] = None,
        roles: Optional[Sequence[str]] = None,
        sunshine_http_port: int = DEFAULT_SUNSHINE_HTTP_PORT,
        auto_probe_sunshine: bool = True,
        bridge_ports: Optional[Dict[str, Any]] = None,
        nat_hints: Optional[Dict[str, Any]] = None,
        sig_url: Optional[str] = DEFAULT_SIG_URL,
        room: str = DEFAULT_ROOM,
        mesh_key: str | bytes = DEFAULT_MESH_KEY,
        disable_mcast: bool = False,
        disable_bcast: bool = False,
        mcast_group: str = DEFAULT_MCAST_GROUP,
        seed_peers: Optional[str | Sequence[Tuple[str, int] | str]] = None,
        beacon_interval_sec: float = 2.0,
        pex_interval_sec: float = 2.5,
        vps_interval_sec: float = 20.0,
        sunshine_probe_interval_sec: float = 10.0,
        ttl_sec: float = 12.0,
        max_skew_ms: int = 30000,
    ) -> None:
        detected = detect_zerotier_interface()
        self.zt_iface: str = str(detected.get("iface", "unknown"))
        self.zt_detect_source: str = str(detected.get("source", "auto"))
        self.zt_ip: str = zt_ip or str(detected.get("zt_ip") or "127.0.0.1")

        if bcast_ip is not None:
            self.bcast_ip: Optional[str] = bcast_ip or None
        elif self.zt_ip.startswith("127."):
            self.bcast_ip = None
        else:
            self.bcast_ip = detected.get("bcast_ip") or _calc_broadcast(self.zt_ip, 24)

        self.mesh_port: int = int(mesh_port)
        self.api_port: int = int(api_port)
        self.api_bind: str = api_bind
        self.udp_bind: str = udp_bind if udp_bind is not None else (
            "127.0.0.1" if self.zt_ip.startswith("127.") else "0.0.0.0"
        )
        self.mcast_group: str = mcast_group
        self.disable_mcast: bool = bool(disable_mcast)
        self.disable_bcast: bool = bool(disable_bcast)

        self.sunshine_http_port: int = int(sunshine_http_port)
        self.auto_probe_sunshine: bool = bool(auto_probe_sunshine and self.sunshine_http_port > 0)
        self.sig_url: str = (sig_url or "").strip().rstrip("/")
        self.room: str = (room or DEFAULT_ROOM)[:MAX_VPS_STR_LEN]
        self._mesh_key: bytes = _key_bytes(mesh_key)

        self.beacon_interval_sec: float = max(0.05, float(beacon_interval_sec))
        self.pex_interval_sec: float = max(0.05, float(pex_interval_sec))
        self.vps_interval_sec: float = max(1.0, float(vps_interval_sec))
        self.sunshine_probe_interval_sec: float = max(1.0, float(sunshine_probe_interval_sec))
        self.ttl_sec: float = max(0.2, float(ttl_sec))
        self.max_skew_ms: int = int(max_skew_ms)

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._started = False
        self._start_mono = time.monotonic()

        self.roles: List[str] = []
        if roles:
            for r in roles:
                rs = str(r).strip()
                if rs and rs not in self.roles:
                    self.roles.append(rs)

        self.services: Dict[str, Any] = {}
        self.bridge_ports: Dict[str, Any] = dict(bridge_ports or {})
        self.nat_hints: Dict[str, Any] = dict(nat_hints or {})
        self._seed_peers: List[Tuple[str, int]] = parse_seed_peers(seed_peers)
        self._vps_peers: set[Tuple[str, int]] = set()
        self._peers: Dict[str, PeerEntry] = {}
        self._pending_pings: Dict[int, Tuple[str, float]] = {}

        self._seq = 0
        self._ping_seq = 0
        self._counts: Dict[str, int] = {
            "beacon_tx": 0,
            "beacon_rx": 0,
            "beacon_invalid": 0,
            "mcast_tx": 0,
            "mcast_rx": 0,
            "pex_tx": 0,
            "pex_rx": 0,
            "pex_invalid": 0,
            "ping_tx": 0,
            "ping_rx": 0,
            "pong_tx": 0,
            "pong_rx": 0,
            "vps_tx": 0,
            "vps_rx": 0,
            "vps_errors": 0,
            "vps_tx_bytes": 0,
            "vps_rx_bytes": 0,
            "vps_relay_bytes": 0,
            "dropped_hmac": 0,
            "dropped_skew": 0,
            "dropped_invalid": 0,
            "peers_expired": 0,
        }

        if node_id:
            self.node_id = str(node_id).strip()[:MAX_VPS_STR_LEN]
        else:
            host = (platform.node() or "node").replace(" ", "_")[:20]
            short_id = uuid.uuid4().hex[:8]
            self.node_id = f"{host}-{short_id}"[:MAX_VPS_STR_LEN]

        self._udp_sock: Optional[socket.socket] = None
        self._mcast_joined: bool = False
        self._api_server: Optional[_ReusableThreadingHTTPServer] = None
        self._threads: List[threading.Thread] = []

        if self.auto_probe_sunshine:
            self.refresh_sunshine()

    # ------------------------------------------------------------------
    # Context manager & lifecycle
    # ------------------------------------------------------------------

    def __enter__(self) -> "ZTMeshNode":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _open_udp_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if not self.disable_bcast:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            except OSError:
                pass
        # Allow multiple processes on the same port only on POSIX when sharing mcast/bcast
        if self.mesh_port > 0 and not platform.system().lower().startswith("win"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            except OSError:
                pass
        sock.bind((self.udp_bind, self.mesh_port))
        self.mesh_port = int(sock.getsockname()[1])
        sock.settimeout(0.25)

        self._mcast_joined = False
        if not self.disable_mcast:
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
                if not self.zt_ip.startswith("127."):
                    try:
                        sock.setsockopt(
                            socket.IPPROTO_IP,
                            socket.IP_MULTICAST_IF,
                            socket.inet_aton(self.zt_ip),
                        )
                    except OSError:
                        pass
                # Join multicast group directly on the main UDP socket to avoid
                # Windows WSAEADDRINUSE conflicts from binding the same port twice.
                joined = False
                if not self.zt_ip.startswith("127."):
                    try:
                        mreq = socket.inet_aton(self.mcast_group) + socket.inet_aton(self.zt_ip)
                        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                        joined = True
                    except OSError:
                        pass
                if not joined:
                    try:
                        mreq = struct.pack("4sL", socket.inet_aton(self.mcast_group), socket.INADDR_ANY)
                        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                        joined = True
                    except OSError:
                        pass
                self._mcast_joined = joined
            except OSError:
                pass
        return sock

    def _start_api_server(self) -> None:
        if self.api_port < 0:
            return
        handler = _make_api_handler(self)
        srv = _ReusableThreadingHTTPServer((self.api_bind, self.api_port), handler)
        self.api_port = int(srv.server_address[1])
        self._api_server = srv
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        t.start()
        self._threads.append(t)

    def start(self) -> "ZTMeshNode":
        with self._lock:
            if self._started:
                return self
            self._stop_event.clear()
            self._start_mono = time.monotonic()
            self._udp_sock = self._open_udp_socket()
            self._start_api_server()
            self._started = True

        # Start receiver thread (handles unicast + broadcast + multicast)
        t_rx = threading.Thread(target=self._recv_loop, args=(self._udp_sock, False), daemon=True)
        t_rx.start()
        self._threads.append(t_rx)

        t_maint = threading.Thread(target=self._maintenance_loop, daemon=True)
        t_maint.start()
        self._threads.append(t_maint)

        if self.sig_url:
            t_vps = threading.Thread(target=self._vps_loop, daemon=True)
            t_vps.start()
            self._threads.append(t_vps)

        return self

    def stop(self) -> None:
        with self._lock:
            if not self._started:
                return
            self._started = False
            self._stop_event.set()
            api_srv = self._api_server
            self._api_server = None
            udp_sock = self._udp_sock
            self._udp_sock = None
            threads = list(self._threads)
            self._threads.clear()

        if api_srv is not None:
            try:
                api_srv.shutdown()
            except Exception:
                pass
            try:
                api_srv.server_close()
            except Exception:
                pass

        if udp_sock is not None:
            try:
                udp_sock.close()
            except OSError:
                pass

        for t in threads:
            if t is not threading.current_thread():
                t.join(timeout=1.0)

    # ------------------------------------------------------------------
    # Dynamic metadata / service mutation API
    # ------------------------------------------------------------------

    def refresh_sunshine(self) -> Optional[Dict[str, Any]]:
        """Re-probe local Sunshine ``/serverinfo`` and update roles/services."""
        if self.sunshine_http_port <= 0:
            return None
        info = probe_local_sunshine("127.0.0.1", self.sunshine_http_port)
        with self._lock:
            if info is not None:
                self.services["sunshine"] = info
                if "sunshine-host" not in self.roles:
                    self.roles.append("sunshine-host")
                if not self.bridge_ports:
                    self.bridge_ports = {
                        "https": info["https_port"],
                        "http": info["external_port"],
                        "rtsp": info["rtsp_port"],
                    }
            else:
                self.services.pop("sunshine", None)
        return info

    def set_bridge_ports(self, ports: Dict[str, Any]) -> None:
        with self._lock:
            self.bridge_ports = dict(ports)

    def set_nat_hints(self, hints: Dict[str, Any]) -> None:
        with self._lock:
            self.nat_hints = dict(hints)

    def add_role(self, role: str) -> None:
        rs = str(role).strip()
        if not rs:
            return
        with self._lock:
            if rs not in self.roles:
                self.roles.append(rs)

    def set_service(self, name: str, metadata: Dict[str, Any]) -> None:
        with self._lock:
            self.services[str(name)] = dict(metadata)

    def add_seed_peer(self, host: str, port: int) -> None:
        addr = (str(host).strip(), int(port))
        if not addr[0] or not (1 <= addr[1] <= 65535):
            return
        with self._lock:
            if addr not in self._seed_peers:
                self._seed_peers.append(addr)

    # ------------------------------------------------------------------
    # Self snapshot & message construction
    # ------------------------------------------------------------------

    def _next_seq_locked(self) -> int:
        self._seq += 1
        return self._seq

    def _self_metrics_locked(self) -> Dict[str, Any]:
        rtts = [p.rtt_ms for p in self._peers.values() if p.rtt_ms is not None]
        avg_rtt = round(sum(rtts) / len(rtts), 3) if rtts else 0.0
        losses = [p.loss_rate() for p in self._peers.values() if p.ping_outcomes]
        avg_loss = round(sum(losses) / len(losses), 4) if losses else 0.0
        return {
            "rtt_ms": avg_rtt,
            "loss_rate": avg_loss,
            "peer_count": len(self._peers),
            "uptime_s": round(max(0.0, time.monotonic() - self._start_mono), 2),
        }

    def _build_beacon_dict_locked(self) -> Dict[str, Any]:
        return {
            "type": "beacon",
            "node_id": self.node_id,
            "zt_ip": self.zt_ip,
            "mesh_port": self.mesh_port,
            "api_port": self.api_port,
            "roles": list(self.roles),
            "services": dict(self.services),
            "bridge_ports": dict(self.bridge_ports),
            "nat_hints": dict(self.nat_hints),
            "metrics": self._self_metrics_locked(),
            "ts_ms": _now_ms(),
            "seq": self._next_seq_locked(),
        }

    def _self_pex_entry_locked(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "zt_ip": self.zt_ip,
            "mesh_port": self.mesh_port,
            "api_port": self.api_port,
            "roles": list(self.roles),
            "services": dict(self.services),
            "bridge_ports": dict(self.bridge_ports),
            "nat_hints": dict(self.nat_hints),
            "metrics": self._self_metrics_locked(),
            "ts_ms": _now_ms(),
            "seq": self._seq,
            "age_ms": 0,
            "udp_ip": self.zt_ip,
        }

    def _self_public_dict_locked(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "zt_ip": self.zt_ip,
            "bcast_ip": self.bcast_ip,
            "iface": self.zt_iface,
            "detect_source": self.zt_detect_source,
            "mesh_port": self.mesh_port,
            "api_port": self.api_port,
            "roles": list(self.roles),
            "services": dict(self.services),
            "bridge_ports": dict(self.bridge_ports),
            "nat_hints": dict(self.nat_hints),
            "metrics": self._self_metrics_locked(),
            "room": self.room,
            "sig_url": self.sig_url,
            "ttl_sec": self.ttl_sec,
            "is_self": True,
        }

    def _sendto(self, payload: bytes, addr: Tuple[str, int]) -> bool:
        sock = self._udp_sock
        if sock is None:
            return False
        try:
            sock.sendto(payload, addr)
            return True
        except OSError:
            return False

    # ------------------------------------------------------------------
    # L1: Beacon TX (broadcast + multicast + seed/vps unicast)
    # ------------------------------------------------------------------

    def send_beacon_now(self) -> None:
        with self._lock:
            raw = encode_signed_message(self._build_beacon_dict_locked(), self._mesh_key)
            targets: List[Tuple[str, int]] = []
            if not self.disable_bcast and self.bcast_ip:
                targets.append((self.bcast_ip, self.mesh_port))
            for sp in self._seed_peers:
                if sp != (self.zt_ip, self.mesh_port) and sp not in targets:
                    targets.append(sp)
            for vp in self._vps_peers:
                if vp != (self.zt_ip, self.mesh_port) and vp not in targets:
                    targets.append(vp)
            send_mcast = (not self.disable_mcast) and (self.mesh_port > 0)
            mcast_target = (self.mcast_group, self.mesh_port)

        sent_any = False
        for addr in targets:
            if self._sendto(raw, addr):
                sent_any = True
        if send_mcast:
            if self._sendto(raw, mcast_target):
                with self._lock:
                    self._counts["mcast_tx"] += 1
                sent_any = True
        if sent_any:
            with self._lock:
                self._counts["beacon_tx"] += 1

    # ------------------------------------------------------------------
    # L3: PEX gossip & direct RTT/loss ping
    # ------------------------------------------------------------------

    def send_pex_now(self) -> None:
        now_mono = time.monotonic()
        with self._lock:
            self._prune_expired_locked(now_mono)
            targets: set[Tuple[str, int]] = set(self._seed_peers)
            targets.update(self._vps_peers)
            for p in self._peers.values():
                targets.add(p.udp_addr)
            targets.discard((self.zt_ip, self.mesh_port))
            if not targets:
                return

            entries: List[Dict[str, Any]] = [self._self_pex_entry_locked()]
            # Order peers freshest-first for compact chunking
            sorted_peers = sorted(self._peers.values(), key=lambda p: p.last_seen_mono, reverse=True)
            for p in sorted_peers[: MAX_PEX_PEERS_PER_PACKET - 1]:
                entries.append(p.to_pex_entry(now_mono))

            # Build signed PEX packet
            pex_msg = {
                "type": "pex",
                "node_id": self.node_id,
                "zt_ip": self.zt_ip,
                "mesh_port": self.mesh_port,
                "peers": entries,
                "ts_ms": _now_ms(),
                "seq": self._next_seq_locked(),
            }
            raw = encode_signed_message(pex_msg, self._mesh_key)
            # If payload grew large due to service metadata, trim to fit safely in UDP
            while len(raw) > MAX_UDP_BYTES and len(entries) > 1:
                entries.pop()
                pex_msg["peers"] = entries
                raw = encode_signed_message(pex_msg, self._mesh_key)

            # Prepare direct pings for live peers
            ping_items: List[Tuple[Tuple[str, int], bytes]] = []
            for p in sorted_peers:
                self._ping_seq += 1
                pid = self._ping_seq
                self._pending_pings[pid] = (p.node_id, now_mono)
                ping_raw = encode_signed_message(
                    {
                        "type": "ping",
                        "node_id": self.node_id,
                        "mesh_port": self.mesh_port,
                        "ping_id": pid,
                        "ts_ms": _now_ms(),
                        "seq": self._next_seq_locked(),
                    },
                    self._mesh_key,
                )
                ping_items.append((p.udp_addr, ping_raw))

        for addr in targets:
            if self._sendto(raw, addr):
                with self._lock:
                    self._counts["pex_tx"] += 1

        for addr, praw in ping_items:
            if self._sendto(praw, addr):
                with self._lock:
                    self._counts["ping_tx"] += 1

    # ------------------------------------------------------------------
    # Peer table merge & TTL eviction
    # ------------------------------------------------------------------

    def _upsert_peer_locked(
        self,
        rec: Dict[str, Any],
        udp_addr: Tuple[str, int],
        via: str,
        now_mono: float,
        *,
        age_sec: float = 0.0,
        via_node_id: Optional[str] = None,
        direct: bool = True,
    ) -> bool:
        nid = str(rec.get("node_id") or "").strip()
        if not nid or nid == self.node_id:
            return False

        if age_sec >= self.ttl_sec:
            return False

        zt_ip = str(rec.get("zt_ip") or udp_addr[0])
        try:
            mesh_port = int(rec.get("mesh_port") or udp_addr[1])
        except (TypeError, ValueError):
            mesh_port = udp_addr[1]
        try:
            api_port = int(rec.get("api_port") or 0)
        except (TypeError, ValueError):
            api_port = 0
        try:
            seq = int(rec.get("seq") or 0)
        except (TypeError, ValueError):
            seq = 0
        try:
            ts_ms = int(rec.get("ts_ms") or _now_ms())
        except (TypeError, ValueError):
            ts_ms = _now_ms()

        roles = [str(r) for r in (rec.get("roles") or []) if isinstance(r, str)]
        services = rec.get("services") if isinstance(rec.get("services"), dict) else {}
        bridge_ports = rec.get("bridge_ports") if isinstance(rec.get("bridge_ports"), dict) else {}
        nat_hints = rec.get("nat_hints") if isinstance(rec.get("nat_hints"), dict) else {}
        metrics = rec.get("metrics") if isinstance(rec.get("metrics"), dict) else {}

        candidate_last_seen = min(now_mono, now_mono - max(0.0, age_sec))
        existing = self._peers.get(nid)
        if existing is None:
            self._peers[nid] = PeerEntry(
                node_id=nid,
                zt_ip=zt_ip,
                mesh_port=mesh_port,
                api_port=api_port,
                roles=roles,
                services=dict(services),
                bridge_ports=dict(bridge_ports),
                nat_hints=dict(nat_hints),
                metrics=dict(metrics),
                ts_ms=ts_ms,
                seq=seq,
                udp_addr=udp_addr,
                first_seen_mono=now_mono,
                last_seen_mono=candidate_last_seen,
                discovered_via={via},
                via_node_id=via_node_id,
            )
            return True

        existing.discovered_via.add(via)
        if direct:
            existing.last_seen_mono = now_mono
            existing.udp_addr = udp_addr
            existing.via_node_id = None
        else:
            # Never resurrect a stale peer via old gossip; only advance if genuinely fresher
            if candidate_last_seen > existing.last_seen_mono:
                existing.last_seen_mono = candidate_last_seen

        # Update metadata when direct or strictly fresher (seq/ts_ms)
        is_fresher = (
            direct
            or (seq > existing.seq and ts_ms >= existing.ts_ms - 5000)
            or (ts_ms > existing.ts_ms + 500)
        )
        if is_fresher:
            existing.zt_ip = zt_ip
            existing.mesh_port = mesh_port
            existing.api_port = api_port
            existing.roles = roles
            existing.services = dict(services)
            existing.bridge_ports = dict(bridge_ports)
            existing.nat_hints = dict(nat_hints)
            existing.metrics = dict(metrics)
            existing.ts_ms = ts_ms
            existing.seq = max(existing.seq, seq)
            if not direct and via_node_id:
                existing.via_node_id = via_node_id
        return False

    def _prune_expired_locked(self, now_mono: float) -> None:
        expired = [nid for nid, p in self._peers.items() if (now_mono - p.last_seen_mono) >= self.ttl_sec]
        for nid in expired:
            del self._peers[nid]
            self._counts["peers_expired"] += 1

        # Timeout pending pings (> 2.0s or half TTL) to update loss_rate
        ping_timeout = min(2.0, max(0.3, self.ttl_sec * 0.4))
        timed_out = [pid for pid, (_, sent_t) in self._pending_pings.items() if (now_mono - sent_t) >= ping_timeout]
        for pid in timed_out:
            nid, _ = self._pending_pings.pop(pid)
            peer = self._peers.get(nid)
            if peer is not None:
                peer.ping_outcomes.append(False)

    # ------------------------------------------------------------------
    # UDP Receive loop
    # ------------------------------------------------------------------

    def _recv_loop(self, sock: socket.socket, is_mcast: bool) -> None:
        while not self._stop_event.is_set():
            try:
                data, src_addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            ok, msg, reason = verify_message(data, self._mesh_key, max_skew_ms=self.max_skew_ms)
            if not ok or msg is None:
                with self._lock:
                    if reason == "bad_hmac" or reason == "missing_sig":
                        self._counts["dropped_hmac"] += 1
                    elif reason == "clock_skew":
                        self._counts["dropped_skew"] += 1
                    else:
                        self._counts["dropped_invalid"] += 1
                    # Peek only for stats categorization (never trusted)
                    if b'"pex"' in data[:64]:
                        self._counts["pex_invalid"] += 1
                    else:
                        self._counts["beacon_invalid"] += 1
                continue

            sender_id = msg["node_id"]
            if sender_id == self.node_id:
                continue

            now_mono = time.monotonic()
            msg_type = msg["type"]
            try:
                sender_mesh_port = int(msg.get("mesh_port") or src_addr[1])
            except (TypeError, ValueError):
                sender_mesh_port = src_addr[1]
            reply_addr = (src_addr[0], sender_mesh_port)

            if msg_type == "beacon":
                with self._lock:
                    self._counts["beacon_rx"] += 1
                    if is_mcast:
                        self._counts["mcast_rx"] += 1
                    is_new = self._upsert_peer_locked(
                        msg,
                        reply_addr,
                        via="mcast" if is_mcast else "beacon",
                        now_mono=now_mono,
                        direct=True,
                    )
                if is_new:
                    # Opportunistically reply with our beacon/pex for fast convergence
                    self.send_beacon_now()

            elif msg_type == "pex":
                entries = msg.get("peers")
                if not isinstance(entries, list):
                    continue
                with self._lock:
                    self._counts["pex_rx"] += 1
                    for entry in entries:
                        if not isinstance(entry, dict):
                            continue
                        enid = str(entry.get("node_id") or "")
                        if not enid or enid == self.node_id:
                            continue
                        try:
                            e_port = int(entry.get("mesh_port") or 0)
                        except (TypeError, ValueError):
                            e_port = 0
                        if e_port <= 0 or e_port > 65535:
                            continue
                        e_ip = str(entry.get("udp_ip") or entry.get("zt_ip") or "")
                        if enid == sender_id:
                            e_addr = reply_addr
                            self._upsert_peer_locked(
                                entry,
                                e_addr,
                                via="pex",
                                now_mono=now_mono,
                                age_sec=0.0,
                                direct=True,
                            )
                        else:
                            if not e_ip:
                                continue
                            try:
                                age_ms = float(entry.get("age_ms") or 0.0)
                            except (TypeError, ValueError):
                                age_ms = 0.0
                            self._upsert_peer_locked(
                                entry,
                                (e_ip, e_port),
                                via="pex",
                                now_mono=now_mono,
                                age_sec=max(0.0, age_ms / 1000.0),
                                via_node_id=sender_id,
                                direct=False,
                            )

            elif msg_type == "ping":
                with self._lock:
                    self._counts["ping_rx"] += 1
                    pong_raw = encode_signed_message(
                        {
                            "type": "pong",
                            "node_id": self.node_id,
                            "mesh_port": self.mesh_port,
                            "ping_id": msg.get("ping_id", 0),
                            "echo_ts_ms": msg.get("ts_ms", 0),
                            "ts_ms": _now_ms(),
                            "seq": self._next_seq_locked(),
                        },
                        self._mesh_key,
                    )
                if self._sendto(pong_raw, reply_addr):
                    with self._lock:
                        self._counts["pong_tx"] += 1

            elif msg_type == "pong":
                pid = msg.get("ping_id")
                with self._lock:
                    self._counts["pong_rx"] += 1
                    pending = self._pending_pings.pop(pid, None) if isinstance(pid, int) else None
                    peer = self._peers.get(sender_id)
                    if peer is not None:
                        peer.last_seen_mono = now_mono
                        if pending is not None and pending[0] == sender_id:
                            rtt_ms = max(0.0, (now_mono - pending[1]) * 1000.0)
                            if peer.rtt_ms is None:
                                peer.rtt_ms = rtt_ms
                            else:
                                peer.rtt_ms = 0.7 * peer.rtt_ms + 0.3 * rtt_ms
                            peer.ping_outcomes.append(True)

    # ------------------------------------------------------------------
    # L2: Zero-relay VPS directory fallback loop
    # ------------------------------------------------------------------

    def sync_vps_once(self) -> bool:
        if not self.sig_url:
            return False
        url = f"{self.sig_url}/register"
        with self._lock:
            cands: List[str] = [f"zt:{self.zt_ip}:{self.mesh_port}"[:MAX_VPS_STR_LEN]]
            if self.roles:
                cands.append(f"role:{','.join(self.roles)}"[:MAX_VPS_STR_LEN])
            ss = self.services.get("sunshine")
            if isinstance(ss, dict):
                cands.append(
                    f"ss:{ss.get('https_port', 47984)},{ss.get('external_port', 47989)},{ss.get('rtsp_port', 48010)}"[:MAX_VPS_STR_LEN]
                )
            for k, v in list(self.bridge_ports.items())[:8]:
                cands.append(f"bp:{k}={v}"[:MAX_VPS_STR_LEN])
            cands = cands[:MAX_VPS_CANDIDATES]

            payload = {
                "room": self.room,
                "peer_id": self.node_id[:MAX_VPS_STR_LEN],
                "nat_type": str(self.nat_hints.get("nat_type", "zt-mesh"))[:32],
                "pub_ip": str(self.nat_hints.get("pub_ip", self.zt_ip))[:64],
                "mapped_ports": [int(self.mesh_port)] if 1 <= self.mesh_port <= 65535 else [],
                "stride": int(self.nat_hints.get("stride", 0) or 0),
                "candidates": cands,
                "ts_ms": _now_ms(),
            }

        try:
            code, resp, tx_b, rx_b = _http_post_json_no_proxy(url, payload, timeout_sec=3.0)
        except Exception:
            with self._lock:
                self._counts["vps_errors"] += 1
            return False

        with self._lock:
            self._counts["vps_tx"] += 1
            self._counts["vps_tx_bytes"] += tx_b
            self._counts["vps_rx_bytes"] += rx_b
            if code != 200 or not resp.get("ok"):
                self._counts["vps_errors"] += 1
                return False
            self._counts["vps_rx"] += 1

            peers_map = resp.get("peers")
            new_addrs: List[Tuple[str, int]] = []
            if isinstance(peers_map, dict):
                for pid, pinfo in peers_map.items():
                    if pid == self.node_id or not isinstance(pinfo, dict):
                        continue
                    for cand in pinfo.get("candidates") or []:
                        if isinstance(cand, str) and cand.startswith("zt:"):
                            parts = cand[3:].rsplit(":", 1)
                            if len(parts) == 2:
                                try:
                                    addr = (parts[0], int(parts[1]))
                                    if 1 <= addr[1] <= 65535 and addr != (self.zt_ip, self.mesh_port):
                                        self._vps_peers.add(addr)
                                        new_addrs.append(addr)
                                except ValueError:
                                    pass
        if new_addrs:
            self.send_beacon_now()
            self.send_pex_now()
        return True

    def _vps_loop(self) -> None:
        # Initial quick registration
        if not self._stop_event.wait(0.2):
            self.sync_vps_once()
        while not self._stop_event.wait(self.vps_interval_sec):
            self.sync_vps_once()

    # ------------------------------------------------------------------
    # Maintenance loop (beacon + PEX + Sunshine re-probe + TTL prune)
    # ------------------------------------------------------------------

    def _maintenance_loop(self) -> None:
        # Fast initial discovery burst
        self.send_beacon_now()
        if not self._stop_event.wait(min(0.15, self.pex_interval_sec * 0.5)):
            self.send_pex_now()

        now = time.monotonic()
        next_beacon = now + self.beacon_interval_sec
        next_pex = now + self.pex_interval_sec
        next_sunshine = now + self.sunshine_probe_interval_sec

        while not self._stop_event.is_set():
            now = time.monotonic()
            with self._lock:
                self._prune_expired_locked(now)

            if now >= next_beacon:
                self.send_beacon_now()
                next_beacon = now + self.beacon_interval_sec

            if now >= next_pex:
                self.send_pex_now()
                next_pex = now + self.pex_interval_sec

            if self.auto_probe_sunshine and now >= next_sunshine:
                self.refresh_sunshine()
                next_sunshine = now + self.sunshine_probe_interval_sec

            sleep_for = min(0.1, max(0.02, min(next_beacon, next_pex) - time.monotonic()))
            self._stop_event.wait(sleep_for)

    # ------------------------------------------------------------------
    # Public query API
    # ------------------------------------------------------------------

    def get_peers(
        self,
        role: Optional[str] = None,
        include_self: bool = False,
    ) -> List[Dict[str, Any]]:
        now_mono = time.monotonic()
        with self._lock:
            self._prune_expired_locked(now_mono)
            out: List[Dict[str, Any]] = []
            if include_self:
                s = self._self_public_dict_locked()
                if role is None or role in s["roles"]:
                    out.append(s)
            for p in sorted(self._peers.values(), key=lambda x: x.node_id):
                if role is not None and role not in p.roles:
                    continue
                out.append(p.to_public_dict(now_mono))
            return out

    def get_sunshine_hosts(self, include_self: bool = True) -> List[Dict[str, Any]]:
        hosts: List[Dict[str, Any]] = []
        for p in self.get_peers(role="sunshine-host", include_self=include_self):
            services = p.get("services") or {}
            hosts.append(
                {
                    "node_id": p["node_id"],
                    "zt_ip": p["zt_ip"],
                    "mesh_port": p["mesh_port"],
                    "api_port": p["api_port"],
                    "roles": list(p.get("roles") or []),
                    "sunshine": dict(services.get("sunshine") or {}),
                    "services": dict(services),
                    "bridge_ports": dict(p.get("bridge_ports") or {}),
                    "nat_hints": dict(p.get("nat_hints") or {}),
                    "metrics": dict(p.get("metrics") or {}),
                    "discovered_via": list(p.get("discovered_via") or ["self"]),
                    "last_seen_age_sec": p.get("last_seen_age_sec", 0.0),
                    "is_self": bool(p.get("is_self", False)),
                }
            )
        return hosts

    def wait_for_host(
        self,
        timeout_sec: float = 10.0,
        role: str = "sunshine-host",
        include_self: bool = False,
        poll_interval_sec: float = 0.1,
    ) -> Optional[Dict[str, Any]]:
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            if role == "sunshine-host":
                hosts = self.get_sunshine_hosts(include_self=include_self)
                if hosts:
                    return hosts[0]
            else:
                peers = self.get_peers(role=role, include_self=include_self)
                if peers:
                    return peers[0]
            if self._stop_event.is_set():
                return None
            time.sleep(poll_interval_sec)
        return None

    def get_status(self) -> Dict[str, Any]:
        now_mono = time.monotonic()
        with self._lock:
            self._prune_expired_locked(now_mono)
            self_info = self._self_public_dict_locked()
            peers = [p.to_public_dict(now_mono) for p in sorted(self._peers.values(), key=lambda x: x.node_id)]
            counts = dict(self._counts)
            uptime = round(max(0.0, now_mono - self._start_mono), 3)
        sunshine_hosts = self.get_sunshine_hosts(include_self=True)
        counts["active_peers"] = len(peers)
        counts["sunshine_hosts"] = len(sunshine_hosts)
        return {
            "ok": True,
            "self": self_info,
            "peers": peers,
            "sunshine_hosts": sunshine_hosts,
            "counts": counts,
            "uptime_sec": uptime,
        }


# ---------------------------------------------------------------------------
# CLI entry point: python -m hysterianet.zt_mesh
# ---------------------------------------------------------------------------

def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="HysteriaNet ZeroTier multi-node self-discovery mesh")
    p.add_argument("--zt-ip", default=None, help="Override detected ZeroTier IPv4 address")
    p.add_argument("--bcast-ip", default=None, help="Override detected subnet broadcast IPv4")
    p.add_argument("--mesh-port", type=int, default=DEFAULT_MESH_PORT, help="UDP mesh port (default 35999)")
    p.add_argument("--api-port", type=int, default=DEFAULT_API_PORT, help="Local HTTP API port (default 35998, -1 disables)")
    p.add_argument("--api-bind", default="127.0.0.1", help="HTTP API bind host (default 127.0.0.1)")
    p.add_argument("--udp-bind", default=None, help="UDP bind host (default 0.0.0.0 or 127.0.0.1 for loopback)")
    p.add_argument("--node-id", default=None, help="Explicit node_id")
    p.add_argument("--role", action="append", default=[], help="Node role (repeatable)")
    p.add_argument("--sunshine-http-port", type=int, default=DEFAULT_SUNSHINE_HTTP_PORT, help="Local Sunshine HTTP port to probe (0 disables)")
    p.add_argument("--bridge-ports-json", default="", help="JSON dict of bridge ports to advertise")
    p.add_argument("--sig-url", default="", help="Zero-relay VPS signaling URL (e.g. http://<VPS_PUBLIC_IP>/hysteria-sig)")
    p.add_argument("--room", default=DEFAULT_ROOM, help="L2 VPS directory room (default zt-mesh-default)")
    p.add_argument("--mesh-key", default=DEFAULT_MESH_KEY, help="HMAC-SHA256 shared mesh key")
    p.add_argument("--disable-mcast", action="store_true", help="Disable UDP multicast 239.255.77.77")
    p.add_argument("--disable-bcast", action="store_true", help="Disable UDP subnet broadcast")
    p.add_argument("--seed-peers", default="", help="Comma-separated host:port unicast seed peers")
    p.add_argument("--beacon-interval", type=float, default=2.0, help="Beacon interval seconds (default 2.0)")
    p.add_argument("--pex-interval", type=float, default=2.5, help="PEX gossip interval seconds (default 2.5)")
    p.add_argument("--vps-interval", type=float, default=20.0, help="VPS heartbeat interval seconds (default 20.0)")
    p.add_argument("--ttl-sec", type=float, default=12.0, help="Peer TTL seconds (default 12.0)")
    p.add_argument("--duration-sec", type=float, default=0.0, help="Run for N seconds then exit (0 = forever)")
    p.add_argument("--output", default="", help="Write final status JSON to file on exit")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    bridge_ports: Dict[str, Any] = {}
    if args.bridge_ports_json:
        try:
            parsed = json.loads(args.bridge_ports_json)
            if isinstance(parsed, dict):
                bridge_ports = parsed
            else:
                raise ValueError("must be JSON object")
        except (json.JSONDecodeError, ValueError) as exc:
            sys.stderr.write(f"Invalid --bridge-ports-json: {exc}\n")
            return 2

    node = ZTMeshNode(
        zt_ip=args.zt_ip,
        bcast_ip=args.bcast_ip,
        mesh_port=args.mesh_port,
        api_port=args.api_port,
        api_bind=args.api_bind,
        udp_bind=args.udp_bind,
        node_id=args.node_id,
        roles=args.role,
        sunshine_http_port=args.sunshine_http_port,
        bridge_ports=bridge_ports,
        sig_url=args.sig_url,
        room=args.room,
        mesh_key=args.mesh_key,
        disable_mcast=args.disable_mcast,
        disable_bcast=args.disable_bcast,
        seed_peers=args.seed_peers,
        beacon_interval_sec=args.beacon_interval,
        pex_interval_sec=args.pex_interval,
        vps_interval_sec=args.vps_interval,
        ttl_sec=args.ttl_sec,
    )

    stop_flag = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_flag.set()

    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)

    node.start()
    sys.stdout.write(
        f"[zt-mesh] started node_id={node.node_id} zt_ip={node.zt_ip} "
        f"bcast={node.bcast_ip} udp={node.udp_bind}:{node.mesh_port} "
        f"api={node.api_bind}:{node.api_port} roles={node.roles}\n"
    )
    sys.stdout.flush()

    deadline = (time.monotonic() + args.duration_sec) if args.duration_sec > 0 else None
    try:
        while not stop_flag.is_set():
            if deadline is not None and time.monotonic() >= deadline:
                break
            stop_flag.wait(0.25)
    finally:
        final_status = node.get_status()
        node.stop()
        if args.output:
            out_dir = os.path.dirname(os.path.abspath(args.output))
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(final_status, fh, indent=2, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
