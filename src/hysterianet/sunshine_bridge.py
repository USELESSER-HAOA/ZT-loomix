"""Sunshine–Moonlight bridge over HysteriaNet multi-5-tuple anti-QoS underlay.

Provides:
  - ``SunshineHostBridge`` (runs on Sunshine host, e.g. 10.0.0.100):
      * Transparent TCP byte-stream proxies for HTTPS 47984 (end-to-end mTLS,
        NEVER terminated or forged!), HTTP 47989, and RTSP 48010 (sniffs
        ``SETUP`` response ``server_port=`` to discover actual UDP video/audio/
        control ports dynamically).
      * UDP data plane wrapping Sunshine video/audio/control packets into
        HysteriaNet 16B wire frames + adaptive Cauchy GF(256) RS FEC +
        GCRA microsecond pacer & Hybrid Brutal/TWCC rate control +
        K=8 active / S_warm=2 standby multi-5-tuple striping +
        Make-Before-Break proactive port hopping + <1 RTT hard-blackhole failover.
      * Pluggable ``QoSSimulator`` for strictly fair A/B testing between
        ``hysteria`` and ``baseline-single-tuple`` modes.
      * Optional ``ZTMeshNode`` integration publishing ``sunshine-host`` and
        ``bridge_ports``.

  - ``MoonlightClientBridge`` (runs on remote client, e.g. 10.0.0.219):
      * Zero-manual-IP auto-discovery of ``sunshine-host`` via ``ZTMeshNode``
        (or local ``/mesh/hosts`` HTTP API), with ``--host-zt-ip`` override.
      * Local ``127.0.0.1`` virtual Sunshine ports (HTTPS/HTTP/RTSP + UDP
        video/audio/control), rewriting RTSP ``SETUP`` ``server_port=`` to
        local UDP bridge ports when enabled.
      * Multi-5-tuple HysteriaNet receiver with ``ReorderFecBuffer`` recovery,
        ``INPUT_FAST`` dual-send uplink for ENet control/UDP pings, ``TWCC_FB``
        loss/OWD telemetry, and complete JSON stats export.

Pure Python 3 stdlib (zero pip dependencies). Never modifies Sunshine config.
"""

from __future__ import annotations

import argparse
import http.client
import http.server
import json
import math
import os
import queue
import re
import select
import signal
import socket
import struct
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .bandwidth_adapt import (
    BWPhase,
    BandwidthDecision,
    BidirectionalBandwidthManager,
)
from .fec import (
    AdaptiveFecController,
    FEC_LEVELS,
    FecEncoder,
    ReorderFecBuffer,
)
from .pacer import (
    GCRAPacer,
    HybridRateController,
    SubflowInfo,
    SubflowScheduler,
    SubflowState,
    enable_high_res_timer,
)
from .protocol import (
    DEFAULT_SESSION_KEY,
    MsgType,
    decode_packet,
    encode_packet,
)
from .qos_sim import (
    DelayedPacketQueue,
    FiveTuple,
    QoSConfig,
    QoSSimulator,
)

# Bridge stream tags (1 byte inside HysteriaNet payload)
STREAM_VIDEO = 1
STREAM_AUDIO = 2
STREAM_CONTROL = 3

# Internal control frame markers inside CTRL_P2P / INPUT_FAST
_TAG_HELLO = b"\x01"
_TAG_HELLO_ACK = b"\x02"
_TAG_STATS_REQ = b"\x03"
_TAG_STATS_RESP = b"\x04"

# Compact baseline raw frame header (13 bytes): magic(4), stream_tag(u8), seq(u32), ts_us(u32)
_BSLN_MAGIC = b"BSLN"
_BSLN_HDR = struct.Struct("!4sBII")
_BSLN_PING = 250
_BSLN_PONG = 251
_BSLN_HELLO = 252
_BSLN_HELLO_ACK = 253
_BSLN_STATS_REQ = 254
_BSLN_STATS_RESP = 255

# Probe payload (16 bytes): subflow_id(u32), send_ts_us(u64), count_snap(u32)
# In PROBE_PONG, we append echoed_tx_snap(u32) -> 20 bytes for strictly FIFO-exact per-tuple loss!
_PROBE_STRUCT = struct.Struct("!IQI")
_PROBE_PONG_STRUCT = struct.Struct("!IQII")

# TWCC feedback payload header (14 bytes): owd_ms_x100(u32), loss_x10000(u16), burst_x100(u16),
#   delivered_video(u32), nports(u16) -> followed by N * (port(u16), rx_cnt(u32))
#   -> followed by optional Phase 4 extension (8 bytes): rx_bytes_delta(u32), rx_window_ms(u32)
_TWCC_HDR = struct.Struct("!IHHIH")
_TWCC_PORT = struct.Struct("!HI")
_TWCC_EXT = struct.Struct("!II")


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = (len(s) - 1) * (pct / 100.0)
    lo = int(math.floor(idx))
    hi = min(len(s) - 1, lo + 1)
    frac = idx - lo
    return round(s[lo] * (1.0 - frac) + s[hi] * frac, 3)


def _now_us64() -> int:
    return int(time.perf_counter() * 1_000_000) & 0xFFFFFFFFFFFFFFFF


def _write_json(path: Optional[str], data: Dict[str, Any]) -> None:
    if not path:
        return
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def _http_get_json_no_proxy(url: str, timeout_sec: float = 2.0) -> Optional[Dict[str, Any]]:
    """Fetch JSON via http.client bypassing Windows WPAD proxy."""
    parsed = urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn: Optional[http.client.HTTPConnection] = None
    try:
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout_sec)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout_sec)
        conn.request("GET", path, headers={"Connection": "close"})
        resp = conn.getresponse()
        raw = resp.read(65536)
        if resp.status != 200:
            return None
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def _http_post_json_no_proxy(url: str, payload: Dict[str, Any], timeout_sec: float = 1.5) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """POST JSON via http.client bypassing Windows WPAD proxy."""
    parsed = urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    conn: Optional[http.client.HTTPConnection] = None
    try:
        if parsed.scheme == "https":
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
        raw = resp.read(16384)
        if resp.status != 200:
            return False, None
        obj = json.loads(raw.decode("utf-8"))
        return True, (obj if isinstance(obj, dict) else None)
    except Exception:
        return False, None
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def _parse_rtsp_track(req_line_and_hdrs: str) -> Optional[str]:
    low = req_line_and_hdrs.lower()
    if "audio" in low:
        return "audio"
    if "control" in low:
        return "control"
    if "video" in low:
        return "video"
    return None


def _make_stats_http_server(
    bind_ip: str,
    port: int,
    stats_fn: Callable[[], Dict[str, Any]],
    stop_fn: Callable[[], None],
) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            pass

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path in ("/stats", "/health"):
                self._send_json(200, stats_fn())
            else:
                self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path == "/stop":
                self._send_json(200, {"ok": True, "stopping": True})
                threading.Thread(target=stop_fn, daemon=True).start()
            else:
                self._send_json(404, {"ok": False, "error": "not_found"})

    class _Srv(http.server.ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    return _Srv((bind_ip, port), Handler)


# ---------------------------------------------------------------------------
# Generic raw TCP byte-stream transparent relay (NEVER terminates TLS!)
# ---------------------------------------------------------------------------

class _TCPTransparentProxy:
    """Transparent bidirectional TCP relay with optional passive inspection / rewrite."""

    def __init__(
        self,
        listen_host: str,
        listen_port: int,
        target_host: str,
        target_port: int,
        name: str = "tcp-proxy",
        on_c2s_bytes: Optional[Callable[[bytes], bytes]] = None,
        on_s2c_bytes: Optional[Callable[[bytes], bytes]] = None,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.target_host = target_host
        self.target_port = target_port
        self.name = name
        self._on_c2s = on_c2s_bytes
        self._on_s2c = on_s2c_bytes
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.connections = 0
        self.c2s_bytes = 0
        self.s2c_bytes = 0
        self._lock = threading.Lock()

    def start(self) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.listen_host, self.listen_port))
        s.listen(32)
        s.settimeout(0.25)
        self._sock = s
        self.listen_port = s.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, name=self.name, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                client_sock, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self.connections += 1
            t = threading.Thread(
                target=self._relay_conn,
                args=(client_sock,),
                name=f"{self.name}-conn",
                daemon=True,
            )
            t.start()

    def _relay_conn(self, client_sock: socket.socket) -> None:
        upstream: Optional[socket.socket] = None
        try:
            client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            upstream = socket.create_connection((self.target_host, self.target_port), timeout=5.0)
            upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sockets = [client_sock, upstream]
            while not self._stop.is_set():
                try:
                    rlist, _, _ = select.select(sockets, [], [], 0.25)
                except (OSError, ValueError):
                    break
                if not rlist:
                    continue
                for r in rlist:
                    try:
                        data = r.recv(65536)
                    except OSError:
                        return
                    if not data:
                        return
                    if r is client_sock:
                        if self._on_c2s is not None:
                            data = self._on_c2s(data)
                        upstream.sendall(data)
                        with self._lock:
                            self.c2s_bytes += len(data)
                    else:
                        if self._on_s2c is not None:
                            data = self._on_s2c(data)
                        client_sock.sendall(data)
                        with self._lock:
                            self.s2c_bytes += len(data)
        except OSError:
            pass
        finally:
            for s in (client_sock, upstream):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass


# ---------------------------------------------------------------------------
# RTSP SETUP inspector / optional server_port rewriter
# ---------------------------------------------------------------------------

class _RTSPInspector:
    """Stateful lightweight RTSP/1.0 SETUP parser preserving raw TCP stream."""

    def __init__(
        self,
        on_server_port: Optional[Callable[[str, int], None]] = None,
        rewrite_ports: Optional[Dict[str, int]] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._pending_tracks: deque[str] = deque()
        self._on_server_port = on_server_port
        self._rewrite_ports = rewrite_ports
        self._c2s_buf = b""
        self._s2c_buf = b""

    def inspect_c2s(self, data: bytes) -> bytes:
        with self._lock:
            self._c2s_buf += data
            while True:
                sep = self._c2s_buf.find(b"\r\n\r\n")
                if sep < 0:
                    if len(self._c2s_buf) > 16384:
                        self._c2s_buf = self._c2s_buf[-8192:]
                    break
                hdr = self._c2s_buf[:sep].decode("utf-8", errors="ignore")
                self._c2s_buf = self._c2s_buf[sep + 4:]
                first_line = hdr.split("\r\n", 1)[0].upper()
                if first_line.startswith("SETUP "):
                    track = _parse_rtsp_track(first_line) or "video"
                    self._pending_tracks.append(track)
        return data

    def inspect_s2c(self, data: bytes) -> bytes:
        if self._rewrite_ports is None:
            # Passive sniff mode (Host bridge: zero byte modification!)
            with self._lock:
                self._s2c_buf += data
                while True:
                    sep = self._s2c_buf.find(b"\r\n\r\n")
                    if sep < 0:
                        if len(self._s2c_buf) > 16384:
                            self._s2c_buf = self._s2c_buf[-8192:]
                        break
                    hdr = self._s2c_buf[:sep].decode("utf-8", errors="ignore")
                    self._s2c_buf = self._s2c_buf[sep + 4:]
                    m = re.search(r"server_port=(\d+)", hdr, re.IGNORECASE)
                    if m:
                        port = int(m.group(1))
                        track = self._pending_tracks.popleft() if self._pending_tracks else "video"
                        if self._on_server_port is not None:
                            self._on_server_port(track, port)
            return data

        # Rewrite mode (Client bridge: rewrite server_port= in SETUP response)
        out = bytearray()
        with self._lock:
            self._s2c_buf += data
            while True:
                sep = self._s2c_buf.find(b"\r\n\r\n")
                if sep < 0:
                    # Wait only if it looks like an RTSP header in progress
                    if self._s2c_buf.startswith(b"RTSP/") and len(self._s2c_buf) < 4096:
                        break
                    out.extend(self._s2c_buf)
                    self._s2c_buf = b""
                    break
                raw_hdr = self._s2c_buf[:sep + 4]
                self._s2c_buf = self._s2c_buf[sep + 4:]
                hdr_text = raw_hdr.decode("utf-8", errors="ignore")
                if re.search(r"server_port=\d+", hdr_text, re.IGNORECASE):
                    m = re.search(r"server_port=(\d+)", hdr_text, re.IGNORECASE)
                    assert m is not None
                    orig_port = int(m.group(1))
                    track = self._pending_tracks.popleft() if self._pending_tracks else "video"
                    if self._on_server_port is not None:
                        self._on_server_port(track, orig_port)
                    new_port = self._rewrite_ports.get(track)
                    if new_port:
                        hdr_text = re.sub(
                            r"server_port=\d+",
                            f"server_port={new_port}",
                            hdr_text,
                            count=1,
                            flags=re.IGNORECASE,
                        )
                        raw_hdr = hdr_text.encode("utf-8")
                out.extend(raw_hdr)
        return bytes(out) if out else b""


# ---------------------------------------------------------------------------
# Subflow socket wrapper
# ---------------------------------------------------------------------------

@dataclass
class _HostSubflowSocket:
    subflow_id: int
    sock: socket.socket
    local_addr: Tuple[str, int]
    remote_addr: Tuple[str, int]
    tx_packets_total: int = 0
    prev_probe_tx_snap: int = -1
    prev_probe_rx_cnt: int = -1
    prev_twcc_tx_snap: int = -1
    prev_twcc_rx_cnt: int = -1
    tx_history: deque[Tuple[float, int]] = field(default_factory=lambda: deque(maxlen=512))


# ---------------------------------------------------------------------------
# SunshineHostBridge
# ---------------------------------------------------------------------------

class SunshineHostBridge:
    """Host-side bridge exposing local Sunshine via HysteriaNet multi-5-tuple underlay."""

    def __init__(
        self,
        *,
        bind_ip: str = "127.0.0.1",
        sunshine_host: str = "127.0.0.1",
        sunshine_http_port: int = 47989,
        sunshine_https_port: int = 47984,
        sunshine_rtsp_port: int = 48010,
        sunshine_video_port: int = 47998,
        sunshine_audio_port: int = 48000,
        sunshine_control_port: int = 47999,
        bridge_http_port: int = 37989,
        bridge_https_port: int = 37984,
        bridge_rtsp_port: int = 38010,
        ctrl_port: int = 36000,
        mode: str = "hysteria",  # "hysteria" | "baseline-single-tuple"
        active_subflows: int = 8,
        warm_standby: int = 2,
        per_subflow_cap_mbps: float = 3.8,
        target_bitrate_mbps: float = 15.0,
        t_hop_sec: float = 15.0,
        cooldown_sec: float = 240.0,
        hard_blackhole_silence_sec: float = 0.250,
        initial_fec_level: int = 0,
        qos_config: Optional[QoSConfig] = None,
        session_key: bytes = DEFAULT_SESSION_KEY,
        mesh_node: Optional[Any] = None,
        stats_port: int = 0,
        enable_bw_adapt: bool = True,
        bw_initial_mbps: float = 10.0,
        bw_min_mbps: float = 2.0,
        bw_max_mbps: float = 1000.0,
        bw_k_min: int = 4,
        bw_k_max: int = 32,
        bw_probe_interval_sec: float = 5.0,
        enable_bitrate_control: bool = True,
        bitrate_control_url: str = "",
    ) -> None:
        if mode not in ("hysteria", "baseline-single-tuple"):
            raise ValueError(f"Unsupported mode: {mode}")
        self.bind_ip = bind_ip
        self.sunshine_host = sunshine_host
        self.sunshine_http_port = sunshine_http_port
        self.sunshine_https_port = sunshine_https_port
        self.sunshine_rtsp_port = sunshine_rtsp_port
        self.sunshine_video_port = sunshine_video_port
        self.sunshine_audio_port = sunshine_audio_port
        self.sunshine_control_port = sunshine_control_port

        self.bridge_http_port = bridge_http_port
        self.bridge_https_port = bridge_https_port
        self.bridge_rtsp_port = bridge_rtsp_port
        self.ctrl_port = ctrl_port

        self.mode = mode
        self.active_subflows = max(1, int(active_subflows))
        self.warm_standby = max(1, int(warm_standby))
        self.per_subflow_cap_mbps = float(per_subflow_cap_mbps)
        self.target_bitrate_mbps = float(target_bitrate_mbps)
        self.t_hop_sec = float(t_hop_sec)
        self.cooldown_sec = float(cooldown_sec)
        self.hard_blackhole_silence_sec = float(hard_blackhole_silence_sec)
        self.initial_fec_level = max(0, min(len(FEC_LEVELS) - 1, int(initial_fec_level)))
        self.qos_cfg = qos_config if qos_config is not None else QoSConfig(enabled=False)
        self.session_key = session_key
        self.mesh_node = mesh_node
        self.stats_port = stats_port

        self.enable_bw_adapt = bool(enable_bw_adapt) and (self.mode == "hysteria")
        self.bw_initial_mbps = float(bw_initial_mbps)
        self.bw_min_mbps = float(bw_min_mbps)
        self.bw_max_mbps = float(bw_max_mbps)
        self.bw_k_min = max(1, int(bw_k_min))
        self.bw_k_max = max(self.bw_k_min, int(bw_k_max))
        self.bw_probe_interval_sec = max(0.5, float(bw_probe_interval_sec))
        self.enable_bitrate_control = bool(enable_bitrate_control) and self.enable_bw_adapt
        self.bitrate_control_url = (
            bitrate_control_url
            if bitrate_control_url
            else f"http://{self.sunshine_host}:{self.sunshine_http_port}/control/bitrate"
        )

        self._stop_event = threading.Event()
        self._lock = threading.RLock()
        self._qos = QoSSimulator(self.qos_cfg)
        self._delay_q: Optional[DelayedPacketQueue] = None

        # Learned dynamic Sunshine UDP ports (updated by RTSP SETUP inspector)
        self.discovered_udp_ports: Dict[str, int] = {
            "video": sunshine_video_port,
            "audio": sunshine_audio_port,
            "control": sunshine_control_port,
        }

        # TCP proxies
        self._rtsp_inspector = _RTSPInspector(on_server_port=self._on_sunshine_udp_port)
        self._http_proxy: Optional[_TCPTransparentProxy] = None
        self._https_proxy: Optional[_TCPTransparentProxy] = None
        self._rtsp_proxy: Optional[_TCPTransparentProxy] = None

        # Local UDP sockets talking to Sunshine
        self._local_video_sock: Optional[socket.socket] = None
        self._local_audio_sock: Optional[socket.socket] = None
        self._local_control_sock: Optional[socket.socket] = None
        self._ctrl_sock: Optional[socket.socket] = None  # bootstrap / baseline socket
        self._stats_srv: Optional[http.server.ThreadingHTTPServer] = None

        # Remote client data endpoint (learned from HELLO)
        self._client_data_addr: Optional[Tuple[str, int]] = None
        self._client_seen_input_seqs: deque[int] = deque(maxlen=1024)
        self._client_seen_input_set: set[int] = set()

        # HysteriaNet data plane
        self._scheduler = SubflowScheduler(
            per_subflow_cap_mbps=self.per_subflow_cap_mbps,
            t_hop_sec=self.t_hop_sec,
            cooldown_sec=self.cooldown_sec,
            hard_blackhole_silence_sec=max(self.hard_blackhole_silence_sec, 0.350),
        )
        self._fec_ctrl = AdaptiveFecController(initial_level=self.initial_fec_level)
        init_lvl = self._fec_ctrl.current
        self._fec_enc = FecEncoder(k=init_lvl.k, m=init_lvl.m)
        max_pool_cap = self.active_subflows * self.per_subflow_cap_mbps
        if self.enable_bw_adapt:
            init_rate = min(max_pool_cap, max(self.bw_min_mbps, self.bw_initial_mbps))
            self._rate_ctrl = HybridRateController(
                target_mbps=init_rate,
                min_mbps=min(self.bw_min_mbps, init_rate),
            )
        else:
            self._rate_ctrl = HybridRateController(
                target_mbps=min(max_pool_cap, max(self.target_bitrate_mbps * 1.15, 2.0)),
                min_mbps=min(max_pool_cap, max(2.0, self.target_bitrate_mbps * 1.02)),
            )
        self._pacer = GCRAPacer(rate_mbps=self._rate_ctrl.current_mbps, burst_packets=3, ref_packet_bytes=1300)

        # Phase 4: Bidirectional adaptive bandwidth controller (zero hardcoded 20M/50M ceiling!)
        self._bw_mgr = BidirectionalBandwidthManager(
            initial_mbps=self.bw_initial_mbps,
            min_mbps=self.bw_min_mbps,
            max_mbps=self.bw_max_mbps,
            encap_overhead=1.12,
            per_tuple_limit_mbps=self.per_subflow_cap_mbps,
            k_min=self.bw_k_min,
            k_max=self.bw_k_max,
            probe_interval_sec=self.bw_probe_interval_sec,
            history_maxlen=512,
        )
        self._latest_bw_decision: Optional[BandwidthDecision] = None
        self._last_downlink_bw_ts: float = 0.0
        self._last_uplink_bw_ts: float = 0.0
        self._tx_wire_history: deque[Tuple[float, int]] = deque(maxlen=4000)
        self._rx_twcc_samples: deque[Tuple[float, int, float]] = deque(maxlen=128)  # (ts, rx_bytes_delta, rx_win_s)
        self._uplink_rx_bytes_total: int = 0
        self._last_uplink_rx_bytes: int = 0
        self._target_active_subflows: int = self.active_subflows
        self._scale_down_since: Optional[float] = None
        self._last_sent_bitrate_mbps: float = self.target_bitrate_mbps
        self._last_bitrate_post_ts: float = 0.0
        self._bitrate_post_inflight: bool = False
        self.bitrate_control_history: List[Dict[str, Any]] = []
        self.bw_adapt_trace: List[Dict[str, Any]] = []
        self.fec_gated_events: int = 0

        self._sf_sockets: Dict[int, _HostSubflowSocket] = {}
        self._sf_by_port: Dict[int, _HostSubflowSocket] = {}
        self._next_sf_id = 1
        self._tx_queue: queue.Queue[Tuple[int, bytes]] = queue.Queue(maxsize=1024 if self.enable_bw_adapt else 4096)
        self._global_seq = 0
        self._bsln_seq = 0
        self._epoch = 0

        # Stats
        self.started_at: float = 0.0
        self.stopped_at: Optional[float] = None
        self.video_in_packets = 0
        self.video_in_bytes = 0
        self.audio_in_packets = 0
        self.control_in_packets = 0
        self.tx_data_packets = 0
        self.tx_parity_packets = 0
        self.tx_input_fast_replies = 0
        self.tx_wire_bytes = 0
        self.rx_input_fast_packets = 0
        self.rx_twcc_packets = 0
        self.probe_rtt_samples_ms: deque[float] = deque(maxlen=4000)
        self.fec_level_history: List[Tuple[float, str]] = []
        self.tx_queue_drops = 0

        self._threads: List[threading.Thread] = []

    def _on_sunshine_udp_port(self, track: str, port: int) -> None:
        with self._lock:
            if track in ("video", "audio", "control") and port > 0:
                self.discovered_udp_ports[track] = port

    def bridge_ports_dict(self) -> Dict[str, Any]:
        return {
            "https_port": self.bridge_https_port,
            "http_port": self.bridge_http_port,
            "rtsp_port": self.bridge_rtsp_port,
            "ctrl_port": self.ctrl_port,
            "sunshine_https_port": self.sunshine_https_port,
            "sunshine_http_port": self.sunshine_http_port,
            "sunshine_rtsp_port": self.sunshine_rtsp_port,
            "mode": self.mode,
            "active_subflows": self.active_subflows if self.mode == "hysteria" else 1,
            "warm_standby": self.warm_standby if self.mode == "hysteria" else 0,
        }

    # ------------------------------------------------------------------
    # Subflow pool management
    # ------------------------------------------------------------------

    def _create_subflow_socket(self, remote_addr: Tuple[str, int], state: SubflowState, stagger_index: int = 0) -> _HostSubflowSocket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((self.bind_ip, 0))
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 * 1024 * 1024)
        except OSError:
            pass
        sock.settimeout(0.05)
        local_addr = (self.bind_ip, sock.getsockname()[1])
        with self._lock:
            sf_id = self._next_sf_id
            self._next_sf_id += 1
            entry = _HostSubflowSocket(
                subflow_id=sf_id,
                sock=sock,
                local_addr=local_addr,
                remote_addr=remote_addr,
            )
            self._sf_sockets[sf_id] = entry
            self._sf_by_port[local_addr[1]] = entry
            sf_info = SubflowInfo(
                subflow_id=sf_id,
                local_addr=local_addr,
                remote_addr=remote_addr,
                state=state,
                rtt_ms=max(1.0, self.qos_cfg.extra_owd_ms * 2.0),
                owd_ms=max(0.5, self.qos_cfg.extra_owd_ms),
                base_rtt_ms=max(1.0, self.qos_cfg.extra_owd_ms * 2.0),
                max_mbps=self.per_subflow_cap_mbps,
            )
            self._scheduler.add_subflow(sf_info, stagger_index=stagger_index)
        t = threading.Thread(
            target=self._subflow_rx_loop,
            args=(entry,),
            name=f"hn-host-sf-{sf_id}",
            daemon=True,
        )
        t.start()
        return entry

    def _init_subflow_pool(self, remote_addr: Tuple[str, int]) -> None:
        with self._lock:
            if self._client_data_addr == remote_addr and self._sf_sockets:
                return
            self._client_data_addr = remote_addr
        if self.mode == "hysteria":
            with self._lock:
                already = len(self._sf_sockets)
            if already == 0:
                for i in range(self.active_subflows):
                    self._create_subflow_socket(remote_addr, SubflowState.ACTIVE, stagger_index=i)
                for _ in range(self.warm_standby):
                    self._create_subflow_socket(remote_addr, SubflowState.STANDBY)
        else:
            # Single-tuple baseline uses self._ctrl_sock as the exact single 5-tuple!
            pass

    def _replenish_standbys(self) -> None:
        if self.mode != "hysteria":
            return
        with self._lock:
            remote = self._client_data_addr
            if remote is None:
                return
            desired_active = self._target_active_subflows if self.enable_bw_adapt else self.active_subflows
            cur_active = len(self._scheduler.active_subflows())
            cur_standby = len(self._scheduler.standby_subflows())
        while cur_active < desired_active:
            self._create_subflow_socket(remote, SubflowState.ACTIVE, stagger_index=cur_active)
            cur_active += 1
        while cur_standby < self.warm_standby:
            self._create_subflow_socket(remote, SubflowState.STANDBY)
            cur_standby += 1

    def _adjust_active_subflows(self, recommended_k: int, now: float) -> None:
        """Dynamically scale active UDP subflow count to match recommended_k."""
        if not self.enable_bw_adapt:
            return
        rec_k = max(self.bw_k_min, min(self.bw_k_max, int(recommended_k)))
        to_retire: List[socket.socket] = []
        need_replenish = False
        with self._lock:
            actives = self._scheduler.active_subflows()
            cur_active = len(actives)
            if rec_k > cur_active:
                self._target_active_subflows = rec_k
                self._scale_down_since = None
                need_replenish = True
            elif rec_k < cur_active:
                if self._scale_down_since is None:
                    self._scale_down_since = now
                elif (now - self._scale_down_since) >= 3.0:
                    self._target_active_subflows = rec_k
                    self._scale_down_since = now
                    excess = cur_active - rec_k
                    # Retire worst-performing subflows cleanly to COOLDOWN
                    worst = sorted(actives, key=lambda s: (s.loss_ewma, s.rtt_ms), reverse=True)[:excess]
                    for sf in worst:
                        sf.state = SubflowState.COOLDOWN
                        sf.drain_until = now
                        sf.cooldown_until = now + self.cooldown_sec
            else:
                self._target_active_subflows = rec_k
                self._scale_down_since = None
        if need_replenish:
            self._replenish_standbys()
        for s in to_retire:
            try:
                s.close()
            except OSError:
                pass

    def _maybe_post_bitrate_control(self, decision: BandwidthDecision, now: float) -> None:
        """Dynamically adjust mock_sunshine encoder bitrate via POST /control/bitrate.

        NEVER commands the encoder ABOVE self.target_bitrate_mbps (the session's
        requested max bitrate) — only steps down when the link budget is smaller,
        and steps back up toward target_bitrate_mbps as capacity recovers.
        """
        if not self.enable_bitrate_control:
            return
        max_app_mbps = max(1.0, self.target_bitrate_mbps)
        new_target = max(1.0, min(max_app_mbps, self.bw_max_mbps, decision.video_target_mbps))
        # Avoid spuriously throttling down at t=0 before STARTUP gets its first few rounds
        if (
            self._bw_mgr.downlink.updates < 3
            and decision.phase == BWPhase.STARTUP
            and not decision.is_congested
            and new_target < self._last_sent_bitrate_mbps
        ):
            return
        with self._lock:
            if self._bitrate_post_inflight:
                return
            last_br = max(1.0, self._last_sent_bitrate_mbps)
            rel_diff = abs(new_target - last_br) / last_br
            if rel_diff < 0.05:
                return
            if (now - self._last_bitrate_post_ts) < 0.18:
                return
            self._bitrate_post_inflight = True
            self._last_bitrate_post_ts = now
            url = self.bitrate_control_url
            t_rel = round(now - self.started_at, 3)

        def _worker() -> None:
            ok, resp = _http_post_json_no_proxy(url, {"bitrate_mbps": round(new_target, 3)}, timeout_sec=1.5)
            applied = float(resp["bitrate_mbps"]) if (ok and resp and "bitrate_mbps" in resp) else new_target
            with self._lock:
                self._bitrate_post_inflight = False
                if ok:
                    self._last_sent_bitrate_mbps = applied
                if len(self.bitrate_control_history) < 512:
                    self.bitrate_control_history.append({
                        "t_sec": t_rel,
                        "video_target_mbps": round(new_target, 3),
                        "applied_mbps": round(applied, 3) if ok else None,
                        "wire_budget_mbps": round(decision.wire_budget_mbps, 3),
                        "c_est_mbps": round(decision.c_est_mbps, 3),
                        "phase": decision.phase.value,
                        "ok": ok,
                    })

        threading.Thread(target=_worker, name="hn-host-br-ctrl", daemon=True).start()

    # ------------------------------------------------------------------
    # Outbound packet dispatch (exact same QoSSimulator path for A & B!)
    # ------------------------------------------------------------------

    def _dispatch_wire_packet(self, sock: socket.socket, five_tuple: FiveTuple, dst: Tuple[str, int], raw: bytes) -> bool:
        allowed, _reason = self._qos.filter_packet(five_tuple, len(raw))
        if not allowed:
            return False
        if self._delay_q is not None:
            self._delay_q.enqueue((sock, dst, raw))
        else:
            try:
                sock.sendto(raw, dst)
            except OSError:
                return False
        return True

    def _delayed_send_cb(self, item: Tuple[socket.socket, Tuple[str, int], bytes]) -> None:
        sock, dst, raw = item
        try:
            sock.sendto(raw, dst)
        except OSError:
            pass

    def _next_seq(self) -> int:
        with self._lock:
            s = self._global_seq
            self._global_seq = (self._global_seq + 1) & 0xFFFFFFFF
            return s

    def _send_hysteria_on_sf(self, entry: _HostSubflowSocket, raw: bytes, count_as_data: bool = True) -> None:
        ft = (entry.local_addr[0], entry.local_addr[1], entry.remote_addr[0], entry.remote_addr[1])
        self._dispatch_wire_packet(entry.sock, ft, entry.remote_addr, raw)
        now = time.monotonic()
        with self._lock:
            self.tx_wire_bytes += len(raw)
            if count_as_data:
                self._tx_wire_history.append((now, self.tx_wire_bytes))
                entry.tx_packets_total += 1
                entry.tx_history.append((now, entry.tx_packets_total))

    def _send_input_fast_reply(self, stream_tag: int, payload: bytes) -> None:
        with self._lock:
            remote = self._client_data_addr
        if remote is None:
            return
        if self.mode == "baseline-single-tuple":
            assert self._ctrl_sock is not None
            with self._lock:
                seq = self._bsln_seq
                self._bsln_seq = (self._bsln_seq + 1) & 0xFFFFFFFF
            raw = _BSLN_HDR.pack(_BSLN_MAGIC, stream_tag, seq, _now_us64() & 0xFFFFFFFF) + payload
            ft = (self.bind_ip, self.ctrl_port, remote[0], remote[1])
            self._dispatch_wire_packet(self._ctrl_sock, ft, remote, raw)
            with self._lock:
                self.tx_wire_bytes += len(raw)
                self.tx_input_fast_replies += 1
            return

        # HysteriaNet: INPUT_FAST dual-send across 2 healthiest active subflows (zero FEC wait!)
        seq = self._next_seq()
        wire = encode_packet(
            MsgType.INPUT_FAST,
            bytes((stream_tag,)) + payload,
            seq=seq,
            epoch=self._epoch,
            dual_send_overlap=True,
            session_key=self.session_key,
        )
        with self._lock:
            actives = sorted(self._scheduler.active_subflows(), key=lambda s: (s.loss_ewma, s.rtt_ms))
            chosen = actives[:2] if len(actives) >= 2 else actives[:1]
            entries = [self._sf_sockets[s.subflow_id] for s in chosen if s.subflow_id in self._sf_sockets]
        for entry in entries:
            self._send_hysteria_on_sf(entry, wire, count_as_data=False)
        with self._lock:
            self.tx_input_fast_replies += 1

    # ------------------------------------------------------------------
    # Local Sunshine UDP listeners -> tx pipeline
    # ------------------------------------------------------------------

    def _local_udp_rx_loop(self, sock: socket.socket, stream_tag: int) -> None:
        sock.settimeout(0.25)
        while not self._stop_event.is_set():
            try:
                data, _addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                continue
            if stream_tag == STREAM_VIDEO:
                with self._lock:
                    self.video_in_packets += 1
                    self.video_in_bytes += len(data)
                try:
                    self._tx_queue.put_nowait((STREAM_VIDEO, data))
                except queue.Full:
                    with self._lock:
                        self.tx_queue_drops += 1
            elif stream_tag == STREAM_AUDIO:
                with self._lock:
                    self.audio_in_packets += 1
                self._send_input_fast_reply(STREAM_AUDIO, data)
            else:
                with self._lock:
                    self.control_in_packets += 1
                self._send_input_fast_reply(STREAM_CONTROL, data)

    def _tx_sender_loop(self) -> None:
        with enable_high_res_timer():
            while not self._stop_event.is_set():
                try:
                    stream_tag, payload = self._tx_queue.get(timeout=0.05)
                except queue.Empty:
                    continue

                with self._lock:
                    remote = self._client_data_addr
                if remote is None:
                    continue

                if self.mode == "baseline-single-tuple":
                    assert self._ctrl_sock is not None
                    with self._lock:
                        seq = self._bsln_seq
                        self._bsln_seq = (self._bsln_seq + 1) & 0xFFFFFFFF
                    raw = _BSLN_HDR.pack(_BSLN_MAGIC, stream_tag, seq, _now_us64() & 0xFFFFFFFF) + payload
                    ft = (self.bind_ip, self.ctrl_port, remote[0], remote[1])
                    self._dispatch_wire_packet(self._ctrl_sock, ft, remote, raw)
                    with self._lock:
                        self.tx_data_packets += 1
                        self.tx_wire_bytes += len(raw)
                    continue

                # HysteriaNet mode: streaming systematic GF(256) RS FEC (zero encode wait!)
                tagged = bytes((stream_tag,)) + payload
                with self._lock:
                    # Apply adaptive FEC parameter changes cleanly at block boundary
                    if not self._fec_enc._pending:
                        desired = self._fec_ctrl.current
                        if self.enable_bw_adapt and self._latest_bw_decision is not None:
                            cap_lvl = self._latest_bw_decision.max_allowed_fec_level
                            if desired.level > cap_lvl:
                                self._fec_ctrl.level_idx = cap_lvl
                                desired = self._fec_ctrl.current
                        if desired.k != self._fec_enc.k or desired.m != self._fec_enc.m:
                            self._fec_enc.set_params(desired.k, desired.m)
                    src_shard, par_shards = self._fec_enc.push_source(tagged)
                    cur_fec = self._fec_ctrl.current
                    active_cnt = max(1, len(self._scheduler.active_subflows()))
                    max_pool_cap = active_cnt * self.per_subflow_cap_mbps
                    if self.enable_bw_adapt:
                        # Strictly respect AdaptiveBandwidthController wire_budget_mbps!
                        # NEVER inflate min_mbps with FEC redundancy (fixes Phase 3 L4 death spiral).
                        if self._latest_bw_decision is not None:
                            wire_budget = self._latest_bw_decision.wire_budget_mbps
                        else:
                            wire_budget = self.bw_initial_mbps
                        eff_rate = min(max_pool_cap, max(self.bw_min_mbps, wire_budget))
                        self._rate_ctrl.target_mbps = eff_rate
                        self._rate_ctrl.min_mbps = min(self.bw_min_mbps, eff_rate)
                        self._rate_ctrl.current_mbps = eff_rate
                        self._pacer.set_rate_mbps(eff_rate)
                    else:
                        # Legacy non-adaptive mode
                        needed_mbps = self.target_bitrate_mbps * (1.0 + cur_fec.redundancy) * 1.18
                        self._rate_ctrl.target_mbps = min(max_pool_cap, max(needed_mbps, 2.0))
                        self._rate_ctrl.min_mbps = min(max_pool_cap, max(2.0, self.target_bitrate_mbps * (1.0 + cur_fec.redundancy) * 1.02))
                        if self._rate_ctrl.current_mbps < self._rate_ctrl.target_mbps * 0.99 and self._rate_ctrl.mode.value == "HOLD":
                            self._rate_ctrl.current_mbps = self._rate_ctrl.target_mbps
                        self._pacer.set_rate_mbps(min(max_pool_cap, max(self._rate_ctrl.current_mbps, self._rate_ctrl.min_mbps)))

                shards = [(MsgType.DATA, src_shard.payload, False)]
                for ps in par_shards:
                    shards.append((MsgType.FEC_PARITY, ps.payload, True))

                for mtype, spayload, is_par in shards:
                    seq = self._next_seq()
                    wire = encode_packet(
                        mtype,
                        spayload,
                        seq=seq,
                        epoch=self._epoch,
                        session_key=self.session_key,
                    )
                    self._pacer.pace(len(wire))
                    with self._lock:
                        sf = self._scheduler.pick_subflow(len(wire))
                        entry = self._sf_sockets.get(sf.subflow_id) if sf is not None else None
                    if entry is None:
                        continue
                    self._send_hysteria_on_sf(entry, wire, count_as_data=True)
                    with self._lock:
                        if is_par:
                            self.tx_parity_packets += 1
                        else:
                            self.tx_data_packets += 1

    # ------------------------------------------------------------------
    # Control plane / probes / TWCC / MBB maintenance loop
    # ------------------------------------------------------------------

    def _maintenance_loop(self) -> None:
        last_probe = 0.0
        while not self._stop_event.is_set():
            now = time.monotonic()
            with self._lock:
                remote = self._client_data_addr
            if remote is not None:
                if self.mode == "hysteria":
                    if (now - last_probe) >= 0.080:
                        last_probe = now
                        self._send_probes()
                    with self._lock:
                        events = self._scheduler.maintenance_tick(now=now)
                    if events:
                        self._replenish_standbys()
                else:
                    if (now - last_probe) >= 0.100:
                        last_probe = now
                        assert self._ctrl_sock is not None
                        raw = _BSLN_HDR.pack(_BSLN_MAGIC, _BSLN_PING, 0, _now_us64() & 0xFFFFFFFF)
                        ft = (self.bind_ip, self.ctrl_port, remote[0], remote[1])
                        self._dispatch_wire_packet(self._ctrl_sock, ft, remote, raw)
            time.sleep(0.020)

    def _send_probes(self) -> None:
        ts_us = _now_us64()
        with self._lock:
            to_probe = [
                (sf, self._sf_sockets[sf.subflow_id])
                for sf in self._scheduler.subflows.values()
                if sf.allow_keepalive() and sf.subflow_id in self._sf_sockets
            ]
        for sf, entry in to_probe:
            snap = entry.tx_packets_total
            body = _PROBE_STRUCT.pack(sf.subflow_id, ts_us, snap)
            wire = encode_packet(
                MsgType.PROBE_PING,
                body,
                seq=self._next_seq(),
                epoch=self._epoch,
                session_key=self.session_key,
            )
            self._send_hysteria_on_sf(entry, wire, count_as_data=False)

    def _dispatch_to_sunshine(self, stream_tag: int, payload: bytes) -> None:
        with self._lock:
            ports = dict(self.discovered_udp_ports)
        if stream_tag == STREAM_VIDEO and self._local_video_sock is not None:
            try:
                self._local_video_sock.sendto(payload, (self.sunshine_host, ports["video"]))
            except OSError:
                pass
        elif stream_tag == STREAM_AUDIO and self._local_audio_sock is not None:
            try:
                self._local_audio_sock.sendto(payload, (self.sunshine_host, ports["audio"]))
            except OSError:
                pass
        elif stream_tag == STREAM_CONTROL and self._local_control_sock is not None:
            try:
                self._local_control_sock.sendto(payload, (self.sunshine_host, ports["control"]))
            except OSError:
                pass

    def _ctrl_rx_loop(self) -> None:
        assert self._ctrl_sock is not None
        self._ctrl_sock.settimeout(0.1)
        while not self._stop_event.is_set():
            try:
                raw, addr = self._ctrl_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self._handle_inbound_from_client(raw, addr, self._ctrl_sock)

    def _subflow_rx_loop(self, entry: _HostSubflowSocket) -> None:
        sock = entry.sock
        while not self._stop_event.is_set():
            try:
                raw, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self._handle_inbound_from_client(raw, addr, sock)

    def _handle_inbound_from_client(self, raw: bytes, addr: Tuple[str, int], via_sock: socket.socket) -> None:
        # Handle baseline raw frames
        if len(raw) >= _BSLN_HDR.size and raw[:4] == _BSLN_MAGIC:
            _magic, tag, seq, ts_us = _BSLN_HDR.unpack_from(raw, 0)
            body = raw[_BSLN_HDR.size:]
            if tag == _BSLN_HELLO:
                if self.mode != "baseline-single-tuple":
                    return
                self._init_subflow_pool(addr)
                ack = _BSLN_HDR.pack(_BSLN_MAGIC, _BSLN_HELLO_ACK, 0, ts_us) + json.dumps(
                    {"mode": self.mode}
                ).encode("utf-8")
                via_sock.sendto(ack, addr)
                return
            if tag == _BSLN_PONG:
                now_us = _now_us64() & 0xFFFFFFFF
                rtt_ms = ((now_us - ts_us) & 0xFFFFFFFF) / 1000.0
                if 0.0 <= rtt_ms < 5000.0:
                    with self._lock:
                        self.probe_rtt_samples_ms.append(rtt_ms)
                return
            if tag == _BSLN_STATS_REQ:
                stats_bytes = json.dumps(self.get_compact_stats()).encode("utf-8")
                resp = _BSLN_HDR.pack(_BSLN_MAGIC, _BSLN_STATS_RESP, 0, 0) + stats_bytes
                via_sock.sendto(resp, addr)
                return
            if tag in (STREAM_VIDEO, STREAM_AUDIO, STREAM_CONTROL):
                with self._lock:
                    self.rx_input_fast_packets += 1
                self._dispatch_to_sunshine(tag, body)
                return
            return

        # HysteriaNet wire frame
        dec = decode_packet(raw, session_key=self.session_key)
        if dec is None:
            return
        hdr, payload = dec

        if hdr.msg_type == MsgType.P2P_PUNCH_REQ:
            if payload.startswith(_TAG_HELLO):
                if self.mode != "hysteria":
                    return
                try:
                    info = json.loads(payload[1:].decode("utf-8"))
                    cport = int(info.get("data_port", addr[1]))
                except Exception:
                    cport = addr[1]
                client_addr = (addr[0], cport)
                self._init_subflow_pool(client_addr)
                ack = encode_packet(
                    MsgType.P2P_PUNCH_ACK,
                    _TAG_HELLO_ACK + json.dumps({"mode": self.mode, "active": self.active_subflows}).encode("utf-8"),
                    seq=self._next_seq(),
                    epoch=self._epoch,
                    session_key=self.session_key,
                )
                try:
                    via_sock.sendto(ack, addr)
                except OSError:
                    pass
                return
            if payload.startswith(_TAG_STATS_REQ):
                stats_bytes = json.dumps(self.get_compact_stats()).encode("utf-8")
                resp = encode_packet(
                    MsgType.P2P_PUNCH_ACK,
                    _TAG_STATS_RESP + stats_bytes,
                    seq=self._next_seq(),
                    epoch=self._epoch,
                    session_key=self.session_key,
                )
                try:
                    via_sock.sendto(resp, addr)
                except OSError:
                    pass
                return

        elif hdr.msg_type == MsgType.PROBE_PONG:
            if len(payload) >= _PROBE_PONG_STRUCT.size:
                sf_id, send_ts_us, rx_cnt, echoed_tx_snap = _PROBE_PONG_STRUCT.unpack_from(payload, 0)
            elif len(payload) >= _PROBE_STRUCT.size:
                sf_id, send_ts_us, rx_cnt = _PROBE_STRUCT.unpack_from(payload, 0)
                echoed_tx_snap = -1
            else:
                return
            rtt_ms = (_now_us64() - send_ts_us) / 1000.0
            ev = None
            if 0.0 <= rtt_ms < 5000.0:
                with self._lock:
                    self.probe_rtt_samples_ms.append(rtt_ms)
                    self._scheduler.record_probe_ack(sf_id, rtt_ms)
                    entry = self._sf_sockets.get(sf_id)
                    if entry is not None and echoed_tx_snap >= 0:
                        if entry.prev_probe_tx_snap < 0:
                            # First pong establishes exact FIFO baseline
                            entry.prev_probe_tx_snap = echoed_tx_snap
                            entry.prev_probe_rx_cnt = rx_cnt
                        else:
                            d_tx = echoed_tx_snap - entry.prev_probe_tx_snap
                            d_rx = rx_cnt - entry.prev_probe_rx_cnt
                            if d_tx >= 12 and d_rx >= 0:
                                entry.prev_probe_tx_snap = echoed_tx_snap
                                entry.prev_probe_rx_cnt = rx_cnt
                                loss = max(0.0, min(1.0, (d_tx - d_rx) / d_tx))
                                ev = self._scheduler.record_feedback(sf_id, loss, rtt_ms=rtt_ms)
            if ev is not None:
                self._replenish_standbys()

        elif hdr.msg_type == MsgType.TWCC_FB:
            if len(payload) >= _TWCC_HDR.size:
                owd_x100, loss_x10000, burst_x100, _deliv, nports = _TWCC_HDR.unpack_from(payload, 0)
                loss_rate = loss_x10000 / 10000.0
                burst_len = burst_x100 / 100.0
                ext_off = _TWCC_HDR.size + nports * _TWCC_PORT.size
                rx_bytes_delta: Optional[int] = None
                rx_window_ms: Optional[int] = None
                if len(payload) >= ext_off + _TWCC_EXT.size:
                    rx_bytes_delta, rx_window_ms = _TWCC_EXT.unpack_from(payload, ext_off)
                now = time.monotonic()
                decision_to_apply: Optional[BandwidthDecision] = None
                with self._lock:
                    self.rx_twcc_packets += 1
                    self._uplink_rx_bytes_total += len(raw)

                    if rx_bytes_delta is not None and rx_window_ms is not None and rx_window_ms > 0:
                        self._rx_twcc_samples.append((now, int(rx_bytes_delta), max(0.001, rx_window_ms / 1000.0)))
                        cutoff = now - 0.240
                        while self._rx_twcc_samples and self._rx_twcc_samples[0][0] < cutoff:
                            self._rx_twcc_samples.popleft()

                    # Feed smoothed lower-quartile RTT (immune to Python/GIL/OS scheduler jitter spikes;
                    # a real standing queue lifts the whole distribution, including its lower quartile).
                    if len(self.probe_rtt_samples_ms) >= 4:
                        # ~64 samples = several hundred ms across K+S subflows probing every 80 ms
                        recent_rtts = list(self.probe_rtt_samples_ms)[-64:]
                        smooth_owd_ms: Optional[float] = _percentile(recent_rtts, 20.0) * 0.5
                    elif self.probe_rtt_samples_ms:
                        smooth_owd_ms = self.probe_rtt_samples_ms[-1] * 0.5
                    else:
                        smooth_owd_ms = None

                    corr_cong = self._scheduler.correlated_congestion_active
                    if (
                        corr_cong
                        and self.enable_bw_adapt
                        and smooth_owd_ms is not None
                        and self._bw_mgr.downlink.min_owd_ms is not None
                        and (smooth_owd_ms - self._bw_mgr.downlink.min_owd_ms) < 2.0
                    ):
                        # Shared-path loss without any standing queue is a correlated loss burst
                        # (e.g. ISP policer / random loss), NOT bottleneck saturation: do not
                        # force the bandwidth controller into DRAIN.
                        corr_cong = False

                    if self.enable_bw_adapt:
                        # Update downlink adaptive bandwidth controller every >= 80ms over ~200ms rolling window
                        # Wait until we have a real RTT probe sample AND received bytes so we never pin min_owd to a fake fallback!
                        tot_rx_bytes = sum(s[1] for s in self._rx_twcc_samples)
                        tot_rx_sec = sum(s[2] for s in self._rx_twcc_samples)
                        if (
                            (now - self._last_downlink_bw_ts) >= 0.080
                            and smooth_owd_ms is not None
                            and len(self.probe_rtt_samples_ms) >= 2
                            and tot_rx_bytes > 0
                            and tot_rx_sec > 0
                        ):
                            self._last_downlink_bw_ts = now
                            deliv_mbps = (tot_rx_bytes * 8.0 / 1_000_000.0 / tot_rx_sec)

                            # Offered wire rate over matching rolling window
                            tx_cut = now - max(0.120, min(0.500, tot_rx_sec))
                            while len(self._tx_wire_history) > 2 and self._tx_wire_history[1][0] < tx_cut:
                                self._tx_wire_history.popleft()
                            if len(self._tx_wire_history) >= 2:
                                t0, b0 = self._tx_wire_history[0]
                                t1, b1 = self._tx_wire_history[-1]
                                dt_tx = max(0.010, t1 - t0)
                                offered_mbps = max(0.0, (b1 - b0) * 8.0 / 1_000_000.0 / dt_tx)
                            else:
                                offered_mbps = self._rate_ctrl.current_mbps

                            prev_lvl = self._fec_ctrl.level_idx
                            cur_fec = self._fec_ctrl.current
                            decision = self._bw_mgr.on_downlink_feedback(
                                delivery_mbps=deliv_mbps,
                                offered_mbps=offered_mbps,
                                owd_ms=smooth_owd_ms,
                                loss_rate=loss_rate,
                                burst_len=burst_len,
                                correlated_congestion=corr_cong,
                                current_fec_redundancy=cur_fec.redundancy,
                                current_fec_level=prev_lvl,
                                now=now,
                            )
                            self._latest_bw_decision = decision
                            decision_to_apply = decision

                            # Update adaptive FEC, then enforce congestion gate immediately!
                            new_lvl = self._fec_ctrl.update(loss_rate, burst_len=burst_len, now=now)
                            if self._fec_ctrl.level_idx > decision.max_allowed_fec_level:
                                self._fec_ctrl.level_idx = decision.max_allowed_fec_level
                                self.fec_gated_events += 1
                                new_lvl = self._fec_ctrl.current
                            if new_lvl.level != prev_lvl:
                                self.fec_level_history.append((round(now - self.started_at, 3), new_lvl.name))

                            # Record concise adaptation trace for Phase 4 report
                            if len(self.bw_adapt_trace) < 400:
                                self.bw_adapt_trace.append({
                                    "t_sec": round(now - self.started_at, 3),
                                    "phase": decision.phase.value,
                                    "c_est_mbps": round(decision.c_est_mbps, 3),
                                    "wire_budget_mbps": round(decision.wire_budget_mbps, 3),
                                    "video_target_mbps": round(decision.video_target_mbps, 3),
                                    "delivery_mbps": round(deliv_mbps, 3),
                                    "offered_mbps": round(offered_mbps, 3),
                                    "dq_ms": round(decision.dq_ms, 3),
                                    "loss_pct": round(loss_rate * 100.0, 2),
                                    "fec": new_lvl.name,
                                    "k_rec": decision.recommended_k_active,
                                    "k_act": len(self._scheduler.active_subflows()),
                                    "congested": decision.is_congested,
                                    "corr_cong": corr_cong,
                                })

                        # Independent uplink bandwidth tracking (Client->Host control/TWCC/probes)
                        if (now - self._last_uplink_bw_ts) >= 0.250 and smooth_owd_ms is not None:
                            dt_up = max(0.050, now - (self._last_uplink_bw_ts or self.started_at))
                            d_up_bytes = max(0, self._uplink_rx_bytes_total - self._last_uplink_rx_bytes)
                            up_deliv_mbps = d_up_bytes * 8.0 / 1_000_000.0 / dt_up
                            self._last_uplink_bw_ts = now
                            self._last_uplink_rx_bytes = self._uplink_rx_bytes_total
                            self._bw_mgr.on_uplink_feedback(
                                delivery_mbps=up_deliv_mbps,
                                offered_mbps=up_deliv_mbps,
                                owd_ms=smooth_owd_ms,
                                loss_rate=0.0,
                                correlated_congestion=False,
                                current_fec_redundancy=0.0,
                                current_fec_level=0,
                                now=now,
                            )
                    else:
                        prev_lvl = self._fec_ctrl.level_idx
                        new_lvl = self._fec_ctrl.update(loss_rate, burst_len=burst_len, now=now)
                        if new_lvl.level != prev_lvl:
                            self.fec_level_history.append((round(now - self.started_at, 3), new_lvl.name))
                        self._rate_ctrl.update(
                            owd_ms=smooth_owd_ms if smooth_owd_ms is not None else (owd_x100 / 100.0),
                            loss_rate=loss_rate,
                            now=now,
                        )

                if decision_to_apply is not None:
                    self._adjust_active_subflows(decision_to_apply.recommended_k_active, now)
                    self._maybe_post_bitrate_control(decision_to_apply, now)

        elif hdr.msg_type == MsgType.INPUT_FAST:
            # Deduplicate dual-sent INPUT_FAST packets by GlobalSeq
            with self._lock:
                self._uplink_rx_bytes_total += len(raw)
                if hdr.seq in self._client_seen_input_set:
                    return
                if len(self._client_seen_input_seqs) == self._client_seen_input_seqs.maxlen:
                    oldest = self._client_seen_input_seqs.popleft()
                    self._client_seen_input_set.discard(oldest)
                self._client_seen_input_seqs.append(hdr.seq)
                self._client_seen_input_set.add(hdr.seq)
                self.rx_input_fast_packets += 1
            if payload:
                self._dispatch_to_sunshine(payload[0], payload[1:])

    # ------------------------------------------------------------------
    # Lifecycle & Stats
    # ------------------------------------------------------------------

    def start(self) -> None:
        self.started_at = time.monotonic()
        # Delay queue for simulated one-way latency
        if self.qos_cfg.extra_owd_ms > 0:
            self._delay_q = DelayedPacketQueue(self.qos_cfg.extra_owd_ms, self._delayed_send_cb)
            self._delay_q.start()

        # Bind control/bootstrap UDP socket
        self._ctrl_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._ctrl_sock.bind((self.bind_ip, self.ctrl_port))
        try:
            self._ctrl_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
            self._ctrl_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 * 1024 * 1024)
        except OSError:
            pass
        self.ctrl_port = self._ctrl_sock.getsockname()[1]

        # Bind local UDP sockets facing Sunshine
        for attr in ("_local_video_sock", "_local_audio_sock", "_local_control_sock"):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((self.sunshine_host, 0))
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            except OSError:
                pass
            setattr(self, attr, s)

        # Start TCP transparent proxies (HTTPS 47984 is strictly raw byte-stream passthrough!)
        self._http_proxy = _TCPTransparentProxy(
            self.bind_ip, self.bridge_http_port, self.sunshine_host, self.sunshine_http_port, name="host-http-proxy",
        )
        self._http_proxy.start()
        self.bridge_http_port = self._http_proxy.listen_port

        self._https_proxy = _TCPTransparentProxy(
            self.bind_ip, self.bridge_https_port, self.sunshine_host, self.sunshine_https_port, name="host-https-mtls-proxy",
        )
        self._https_proxy.start()
        self.bridge_https_port = self._https_proxy.listen_port

        self._rtsp_proxy = _TCPTransparentProxy(
            self.bind_ip,
            self.bridge_rtsp_port,
            self.sunshine_host,
            self.sunshine_rtsp_port,
            name="host-rtsp-proxy",
            on_c2s_bytes=self._rtsp_inspector.inspect_c2s,
            on_s2c_bytes=self._rtsp_inspector.inspect_s2c,
        )
        self._rtsp_proxy.start()
        self.bridge_rtsp_port = self._rtsp_proxy.listen_port

        if self.stats_port > 0:
            self._stats_srv = _make_stats_http_server(
                "127.0.0.1",
                self.stats_port,
                self.get_stats,
                getattr(self, "_request_stop_cb", self.stop),
            )
            self.stats_port = self._stats_srv.server_address[1]
            threading.Thread(target=self._stats_srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()

        # Publish into ZTMeshNode if attached
        if self.mesh_node is not None:
            try:
                self.mesh_node.add_role("sunshine-host")
                self.mesh_node.set_bridge_ports(self.bridge_ports_dict())
            except Exception:
                pass

        assert self._local_video_sock and self._local_audio_sock and self._local_control_sock
        threads = [
            threading.Thread(target=self._local_udp_rx_loop, args=(self._local_video_sock, STREAM_VIDEO), name="hn-host-vid-in", daemon=True),
            threading.Thread(target=self._local_udp_rx_loop, args=(self._local_audio_sock, STREAM_AUDIO), name="hn-host-aud-in", daemon=True),
            threading.Thread(target=self._local_udp_rx_loop, args=(self._local_control_sock, STREAM_CONTROL), name="hn-host-ctl-in", daemon=True),
            threading.Thread(target=self._tx_sender_loop, name="hn-host-tx-pacer", daemon=True),
            threading.Thread(target=self._ctrl_rx_loop, name="hn-host-ctrl-rx", daemon=True),
            threading.Thread(target=self._maintenance_loop, name="hn-host-maint", daemon=True),
        ]
        for t in threads:
            t.start()
        self._threads = threads

    def stop(self) -> None:
        if self._stop_event.is_set():
            return
        self._stop_event.set()
        self.stopped_at = time.monotonic()
        for p in (self._http_proxy, self._https_proxy, self._rtsp_proxy):
            if p is not None:
                p.stop()
        if self._stats_srv is not None:
            try:
                self._stats_srv.shutdown()
                self._stats_srv.server_close()
            except Exception:
                pass
        if self._delay_q is not None:
            self._delay_q.stop()
        for s in (self._ctrl_sock, self._local_video_sock, self._local_audio_sock, self._local_control_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        with self._lock:
            sfs = list(self._sf_sockets.values())
        for entry in sfs:
            try:
                entry.sock.close()
            except OSError:
                pass
        for t in self._threads:
            t.join(timeout=1.0)
        self._threads.clear()

    def get_compact_stats(self) -> Dict[str, Any]:
        """Single-UDP-datagram-safe summary (< 1200 B) for in-band stats sync."""
        now = self.stopped_at if self.stopped_at is not None else time.monotonic()
        qos_report = self._qos.export_report(now=now)
        with self._lock:
            rtt_list = list(self.probe_rtt_samples_ms)
            sched_summary = self._scheduler.summary() if self.mode == "hysteria" else {
                "proactive_hops": 0,
                "failover_switches": 0,
                "correlated_congestion_events": 0,
                "suppressed_failovers": 0,
                "correlated_congestion_active": False,
                "switch_events": [],
            }
            cur_fec = self._fec_ctrl.current
            dec = self._latest_bw_decision
            return {
                "role": "host",
                "mode": self.mode,
                "tx_data_packets": self.tx_data_packets,
                "tx_parity_packets": self.tx_parity_packets,
                "tx_wire_bytes": self.tx_wire_bytes,
                "video_in_packets": self.video_in_packets,
                "video_in_bytes": self.video_in_bytes,
                "current_fec": f"{cur_fec.name} ({cur_fec.k},{cur_fec.m})",
                "fec_gated_events": self.fec_gated_events,
                "max_single_tuple_mbps": qos_report["summary"]["max_single_tuple_mbps"],
                "trips": qos_report["summary"]["total_trips"],
                "total_dropped_blocked": qos_report["summary"]["total_dropped_blocked"],
                "total_dropped_base": qos_report["summary"]["total_dropped_base"],
                "total_dropped_forced": qos_report["summary"]["total_dropped_forced"],
                "proactive_hops": sched_summary["proactive_hops"],
                "failover_switches": sched_summary["failover_switches"],
                "correlated_congestion_events": sched_summary["correlated_congestion_events"],
                "suppressed_failovers": sched_summary["suppressed_failovers"],
                "correlated_congestion_active": sched_summary["correlated_congestion_active"],
                "c_est_mbps": round(dec.c_est_mbps, 3) if dec else 0.0,
                "wire_budget_mbps": round(dec.wire_budget_mbps, 3) if dec else 0.0,
                "video_target_mbps": round(dec.video_target_mbps, 3) if dec else 0.0,
                "bw_phase": dec.phase.value if dec else "DISABLED",
                "k_active": len(self._scheduler.active_subflows()) if self.mode == "hysteria" else 1,
                "switch_events": sched_summary["switch_events"][-3:],
                "rtt_p50_ms": _percentile(rtt_list, 50.0),
                "rtt_p95_ms": _percentile(rtt_list, 95.0),
                "rtt_p99_ms": _percentile(rtt_list, 99.0),
            }

    def get_stats(self) -> Dict[str, Any]:
        now = self.stopped_at if self.stopped_at is not None else time.monotonic()
        qos_report = self._qos.export_report(now=now)
        with self._lock:
            rtt_list = list(self.probe_rtt_samples_ms)
            sched_summary = self._scheduler.summary() if self.mode == "hysteria" else {
                "active_count": 1,
                "standby_count": 0,
                "cooldown_count": 0,
                "proactive_hops": 0,
                "failover_switches": 0,
                "correlated_congestion_events": 0,
                "suppressed_failovers": 0,
                "correlated_congestion_active": False,
                "switch_events": [],
            }
            dur = max(0.001, now - self.started_at) if self.started_at > 0 else 0.001
            cur_fec = self._fec_ctrl.current
            return {
                "role": "host",
                "mode": self.mode,
                "bind_ip": self.bind_ip,
                "bridge_ports": self.bridge_ports_dict(),
                "discovered_sunshine_udp_ports": dict(self.discovered_udp_ports),
                "duration_sec": round(dur, 3),
                "video_in_packets": self.video_in_packets,
                "video_in_bytes": self.video_in_bytes,
                "video_in_mbps": round(self.video_in_bytes * 8.0 / 1_000_000.0 / dur, 4),
                "audio_in_packets": self.audio_in_packets,
                "control_in_packets": self.control_in_packets,
                "tx_data_packets": self.tx_data_packets,
                "tx_parity_packets": self.tx_parity_packets,
                "tx_wire_bytes": self.tx_wire_bytes,
                "tx_queue_drops": self.tx_queue_drops,
                "rx_input_fast_packets": self.rx_input_fast_packets,
                "rx_twcc_packets": self.rx_twcc_packets,
                "current_fec": f"{cur_fec.name} ({cur_fec.k},{cur_fec.m})",
                "fec_level_history": list(self.fec_level_history),
                "fec_gated_events": self.fec_gated_events,
                "cc_mode": self._rate_ctrl.mode.value,
                "cc_backoff_events": self._rate_ctrl.backoff_events,
                "cc_drain_events": self._rate_ctrl.drain_events,
                "pacing_rate_mbps": round(self._rate_ctrl.current_mbps, 3),
                "enable_bw_adapt": self.enable_bw_adapt,
                "bw_adapt": self._bw_mgr.summary(),
                "bw_adapt_trace": list(self.bw_adapt_trace),
                "bitrate_control_history": list(self.bitrate_control_history),
                "target_active_subflows": self._target_active_subflows,
                "current_video_target_mbps": round(self._last_sent_bitrate_mbps, 3),
                "max_single_tuple_mbps": qos_report["summary"]["max_single_tuple_mbps"],
                "trips": qos_report["summary"]["total_trips"],
                "proactive_hops": sched_summary["proactive_hops"],
                "failover_switches": sched_summary["failover_switches"],
                "correlated_congestion_events": sched_summary["correlated_congestion_events"],
                "suppressed_failovers": sched_summary["suppressed_failovers"],
                "correlated_congestion_active": sched_summary["correlated_congestion_active"],
                "switch_events": sched_summary["switch_events"],
                "scheduler": sched_summary,
                "rtt_p50_ms": _percentile(rtt_list, 50.0),
                "rtt_p95_ms": _percentile(rtt_list, 95.0),
                "rtt_p99_ms": _percentile(rtt_list, 99.0),
                "tcp_proxies": {
                    "http_conns": self._http_proxy.connections if self._http_proxy else 0,
                    "https_conns": self._https_proxy.connections if self._https_proxy else 0,
                    "rtsp_conns": self._rtsp_proxy.connections if self._rtsp_proxy else 0,
                },
                "qos": qos_report,
            }


# ---------------------------------------------------------------------------
# MoonlightClientBridge
# ---------------------------------------------------------------------------

class MoonlightClientBridge:
    """Client-side bridge exposing virtual local Sunshine ports via ZTMesh + HysteriaNet."""

    def __init__(
        self,
        *,
        bind_ip: str = "127.0.0.1",
        local_bind_ip: str = "127.0.0.1",
        host_zt_ip: str = "",
        host_http_port: int = 37989,
        host_https_port: int = 37984,
        host_rtsp_port: int = 38010,
        host_ctrl_port: int = 36000,
        local_http_port: int = 47989,
        local_https_port: int = 47984,
        local_rtsp_port: int = 48010,
        local_video_port: int = 47998,
        local_audio_port: int = 48000,
        local_control_port: int = 47999,
        data_port: int = 36100,
        extra_owd_ms: float = 0.0,
        session_key: bytes = DEFAULT_SESSION_KEY,
        mesh_node: Optional[Any] = None,
        mesh_api_url: str = "",
        discovery_timeout_sec: float = 10.0,
        rewrite_rtsp_server_port: bool = True,
        stats_port: int = 0,
    ) -> None:
        self.bind_ip = bind_ip
        self.local_bind_ip = local_bind_ip
        self.host_zt_ip = host_zt_ip
        self.host_http_port = host_http_port
        self.host_https_port = host_https_port
        self.host_rtsp_port = host_rtsp_port
        self.host_ctrl_port = host_ctrl_port

        self.local_http_port = local_http_port
        self.local_https_port = local_https_port
        self.local_rtsp_port = local_rtsp_port
        self.local_video_port = local_video_port
        self.local_audio_port = local_audio_port
        self.local_control_port = local_control_port
        self.data_port = data_port
        self.extra_owd_ms = max(0.0, float(extra_owd_ms))
        self.session_key = session_key
        self.mesh_node = mesh_node
        self.mesh_api_url = mesh_api_url
        self.discovery_timeout_sec = discovery_timeout_sec
        self.rewrite_rtsp_server_port = rewrite_rtsp_server_port
        self.stats_port = stats_port

        self.discovered_host: Optional[Dict[str, Any]] = None
        self.host_mode: str = "unknown"

        self._stop_event = threading.Event()
        self._lock = threading.RLock()
        self._delay_q: Optional[DelayedPacketQueue] = None

        self._data_sock: Optional[socket.socket] = None
        self._local_video_sock: Optional[socket.socket] = None
        self._local_audio_sock: Optional[socket.socket] = None
        self._local_control_sock: Optional[socket.socket] = None
        self._http_proxy: Optional[_TCPTransparentProxy] = None
        self._https_proxy: Optional[_TCPTransparentProxy] = None
        self._rtsp_proxy: Optional[_TCPTransparentProxy] = None
        self._rtsp_inspector: Optional[_RTSPInspector] = None
        self._stats_srv: Optional[http.server.ThreadingHTTPServer] = None

        # Learned consumer UDP addresses
        self._consumer_video_addr: Optional[Tuple[str, int]] = None
        self._consumer_audio_addr: Optional[Tuple[str, int]] = None
        self._consumer_control_addr: Optional[Tuple[str, int]] = None

        # Recovery & telemetry
        self._reorder_buf = ReorderFecBuffer(rtt_ms=max(1.0, self.extra_owd_ms * 2.0))
        self._rx_count_by_host_port: Dict[int, int] = {}
        self._host_connected = threading.Event()
        self._host_stats_event = threading.Event()
        self._host_stats: Optional[Dict[str, Any]] = None
        self._input_seq = 0

        # Pre/post FEC & burst loss estimation
        self._rx_src_raw = 0
        self._rx_par_raw = 0
        self._rx_wire_bytes_total = 0
        self._last_twcc_rx_bytes = 0
        self._last_twcc_ts = 0.0
        self._delivered_video_packets = 0
        self._delivered_video_bytes = 0
        self._delivered_audio_packets = 0
        self._delivered_control_packets = 0
        self._baseline_rx_packets = 0
        self._baseline_max_seq = -1
        self._baseline_loss_window: deque[bool] = deque(maxlen=200)
        self._seen_src_keys: deque[Tuple[int, int]] = deque(maxlen=4096)
        self._seen_src_set: set[Tuple[int, int]] = set()
        self._last_seq: Optional[int] = None
        self._max_seq_seen: Optional[int] = None
        self._seq_eval_cursor: Optional[int] = None
        self._seq_seen_set: set[int] = set()
        self._window_outcomes: deque[bool] = deque(maxlen=400)  # True=received, False=lost (reorder-safe!)
        self._last_owd_ms: float = self.extra_owd_ms

        self.started_at: float = 0.0
        self.first_video_at: Optional[float] = None
        self.last_video_at: Optional[float] = None
        self.stopped_at: Optional[float] = None
        self._threads: List[threading.Thread] = []

    def _discover_host(self) -> None:
        if self.host_zt_ip:
            return
        deadline = time.monotonic() + self.discovery_timeout_sec
        while time.monotonic() < deadline and not self._stop_event.is_set():
            if self.mesh_node is not None:
                hosts = self.mesh_node.get_sunshine_hosts(include_self=False)
                if not hosts:
                    hosts = self.mesh_node.get_sunshine_hosts(include_self=True)
                if hosts:
                    self._apply_discovered_host(hosts[0])
                    return
            elif self.mesh_api_url:
                url = self.mesh_api_url.rstrip("/")
                if not url.endswith("/mesh/hosts"):
                    url = url + "/mesh/hosts"
                data = _http_get_json_no_proxy(url, timeout_sec=1.5)
                if data and data.get("hosts"):
                    self._apply_discovered_host(data["hosts"][0])
                    return
            time.sleep(0.1)
        raise RuntimeError("Failed to auto-discover sunshine-host via ZTMesh; pass --host-zt-ip to override")

    def _apply_discovered_host(self, host_entry: Dict[str, Any]) -> None:
        self.discovered_host = host_entry
        self.host_zt_ip = str(host_entry["zt_ip"])
        bp = host_entry.get("bridge_ports") or {}
        if bp.get("http_port"):
            self.host_http_port = int(bp["http_port"])
        if bp.get("https_port"):
            self.host_https_port = int(bp["https_port"])
        if bp.get("rtsp_port"):
            self.host_rtsp_port = int(bp["rtsp_port"])
        if bp.get("ctrl_port"):
            self.host_ctrl_port = int(bp["ctrl_port"])
        if bp.get("mode"):
            self.host_mode = str(bp["mode"])

    def _delayed_send_cb(self, item: Tuple[socket.socket, Tuple[str, int], bytes]) -> None:
        sock, dst, raw = item
        try:
            sock.sendto(raw, dst)
        except OSError:
            pass

    def _send_to_host(self, raw: bytes, dst: Optional[Tuple[str, int]] = None) -> None:
        assert self._data_sock is not None
        target = dst if dst is not None else (self.host_zt_ip, self.host_ctrl_port)
        if self._delay_q is not None:
            self._delay_q.enqueue((self._data_sock, target, raw))
        else:
            try:
                self._data_sock.sendto(raw, target)
            except OSError:
                pass

    def _next_input_seq(self) -> int:
        with self._lock:
            s = self._input_seq
            self._input_seq = (self._input_seq + 1) & 0xFFFFFFFF
            return s

    def _send_hello(self) -> None:
        # Send both HysteriaNet and baseline hello frames until host replies (auto-detects host mode!)
        info = json.dumps({"data_port": self.data_port}).encode("utf-8")
        if self.host_mode != "baseline-single-tuple":
            wire = encode_packet(
                MsgType.P2P_PUNCH_REQ,
                _TAG_HELLO + info,
                seq=self._next_input_seq(),
                session_key=self.session_key,
            )
            self._send_to_host(wire)
        if self.host_mode in ("unknown", "baseline-single-tuple"):
            raw = _BSLN_HDR.pack(_BSLN_MAGIC, _BSLN_HELLO, 0, _now_us64() & 0xFFFFFFFF) + info
            self._send_to_host(raw)

    def _request_host_stats(self, timeout_sec: float = 1.5) -> Optional[Dict[str, Any]]:
        if not self.host_zt_ip or self._data_sock is None or self._stop_event.is_set():
            with self._lock:
                return self._host_stats
        per_try = max(0.35, min(0.7, timeout_sec / 3.0))
        for _ in range(3):
            self._host_stats_event.clear()
            if self.host_mode == "baseline-single-tuple":
                raw = _BSLN_HDR.pack(_BSLN_MAGIC, _BSLN_STATS_REQ, 0, 0)
                self._send_to_host(raw)
            else:
                wire = encode_packet(
                    MsgType.P2P_PUNCH_REQ,
                    _TAG_STATS_REQ,
                    seq=self._next_input_seq(),
                    session_key=self.session_key,
                )
                self._send_to_host(wire)
            if self._host_stats_event.wait(timeout=per_try):
                break
        with self._lock:
            return self._host_stats

    def _send_input_fast_uplink(self, stream_tag: int, payload: bytes) -> None:
        if self.host_mode == "baseline-single-tuple":
            raw = _BSLN_HDR.pack(_BSLN_MAGIC, stream_tag, self._next_input_seq(), _now_us64() & 0xFFFFFFFF) + payload
            self._send_to_host(raw)
            return
        # Dual-send INPUT_FAST (zero FEC wait, resilient to single-tuple drop!)
        wire = encode_packet(
            MsgType.INPUT_FAST,
            bytes((stream_tag,)) + payload,
            seq=self._next_input_seq(),
            dual_send_overlap=True,
            session_key=self.session_key,
        )
        self._send_to_host(wire)
        self._send_to_host(wire)

    def _deliver_stream_packet(self, tagged: bytes) -> None:
        if len(tagged) < 1:
            return
        stream_tag = tagged[0]
        payload = tagged[1:]
        now = time.monotonic()
        if stream_tag == STREAM_VIDEO:
            with self._lock:
                self._delivered_video_packets += 1
                self._delivered_video_bytes += len(payload)
                if self.first_video_at is None:
                    self.first_video_at = now
                self.last_video_at = now
                dst = self._consumer_video_addr
            if dst is not None and self._local_video_sock is not None:
                try:
                    self._local_video_sock.sendto(payload, dst)
                except OSError:
                    pass
        elif stream_tag == STREAM_AUDIO:
            with self._lock:
                self._delivered_audio_packets += 1
                dst = self._consumer_audio_addr
            if dst is not None and self._local_audio_sock is not None:
                try:
                    self._local_audio_sock.sendto(payload, dst)
                except OSError:
                    pass
        elif stream_tag == STREAM_CONTROL:
            with self._lock:
                self._delivered_control_packets += 1
                dst = self._consumer_control_addr
            if dst is not None and self._local_control_sock is not None:
                try:
                    self._local_control_sock.sendto(payload, dst)
                except OSError:
                    pass

    def _consumer_udp_rx_loop(self, sock: socket.socket, stream_tag: int) -> None:
        sock.settimeout(0.2)
        while not self._stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                if stream_tag == STREAM_VIDEO:
                    self._consumer_video_addr = addr
                elif stream_tag == STREAM_AUDIO:
                    self._consumer_audio_addr = addr
                elif stream_tag == STREAM_CONTROL:
                    self._consumer_control_addr = addr
            if data:
                self._send_input_fast_uplink(stream_tag, data)

    def _data_rx_loop(self) -> None:
        assert self._data_sock is not None
        self._data_sock.settimeout(0.05)
        while not self._stop_event.is_set():
            try:
                raw, addr = self._data_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            # Baseline raw frame
            if len(raw) >= _BSLN_HDR.size and raw[:4] == _BSLN_MAGIC:
                _magic, tag, seq, ts_us = _BSLN_HDR.unpack_from(raw, 0)
                body = raw[_BSLN_HDR.size:]
                if tag == _BSLN_HELLO_ACK:
                    try:
                        info = json.loads(body.decode("utf-8"))
                        self.host_mode = str(info.get("mode", "baseline-single-tuple"))
                    except Exception:
                        self.host_mode = "baseline-single-tuple"
                    self._host_connected.set()
                    continue
                if tag == _BSLN_PING:
                    pong = _BSLN_HDR.pack(_BSLN_MAGIC, _BSLN_PONG, 0, ts_us)
                    self._send_to_host(pong, dst=addr)
                    continue
                if tag == _BSLN_STATS_RESP:
                    try:
                        with self._lock:
                            self._host_stats = json.loads(body.decode("utf-8"))
                    except Exception:
                        pass
                    self._host_stats_event.set()
                    continue
                if tag in (STREAM_VIDEO, STREAM_AUDIO, STREAM_CONTROL):
                    with self._lock:
                        self._baseline_rx_packets += 1
                        if seq > self._baseline_max_seq:
                            gap = seq - self._baseline_max_seq - 1 if self._baseline_max_seq >= 0 else 0
                            for _ in range(min(gap, 50)):
                                self._baseline_loss_window.append(False)
                            self._baseline_loss_window.append(True)
                            self._baseline_max_seq = seq
                    self._deliver_stream_packet(bytes((tag,)) + body)
                continue

            # HysteriaNet wire frame
            dec = decode_packet(raw, session_key=self.session_key)
            if dec is None:
                continue
            hdr, payload = dec
            if self.host_mode == "unknown":
                self.host_mode = "hysteria"

            if hdr.msg_type in (MsgType.DATA, MsgType.FEC_PARITY):
                with self._lock:
                    self._rx_count_by_host_port[addr[1]] = self._rx_count_by_host_port.get(addr[1], 0) + 1
                    self._rx_wire_bytes_total += len(raw)
                    if hdr.msg_type == MsgType.DATA:
                        if len(payload) >= 6:
                            bid, s_idx, _k = struct.unpack_from("!IBB", payload, 0)
                            key = (bid, s_idx)
                            if key not in self._seen_src_set:
                                if len(self._seen_src_keys) == self._seen_src_keys.maxlen:
                                    self._seen_src_set.discard(self._seen_src_keys.popleft())
                                self._seen_src_keys.append(key)
                                self._seen_src_set.add(key)
                                self._rx_src_raw += 1
                                # Reorder-safe loss tracking using FEC shard ordinal (bid * nominal + s_idx? no, track exact per-block gaps!)
                                self._record_seq_seen(bid, s_idx, _k)
                        out = self._reorder_buf.push_source(payload)
                    else:
                        self._rx_par_raw += 1
                        out = self._reorder_buf.push_parity(payload)

                for item in out:
                    self._deliver_stream_packet(item)

            elif hdr.msg_type == MsgType.INPUT_FAST:
                if payload:
                    self._deliver_stream_packet(payload)

            elif hdr.msg_type == MsgType.PROBE_PING:
                if len(payload) >= _PROBE_STRUCT.size:
                    sf_id, send_ts_us, tx_snap = _PROBE_STRUCT.unpack_from(payload, 0)
                    with self._lock:
                        rx_cnt = self._rx_count_by_host_port.get(addr[1], 0)
                    pong = encode_packet(
                        MsgType.PROBE_PONG,
                        _PROBE_PONG_STRUCT.pack(sf_id, send_ts_us, rx_cnt, tx_snap),
                        seq=self._next_input_seq(),
                        session_key=self.session_key,
                    )
                    self._send_to_host(pong, dst=addr)

            elif hdr.msg_type == MsgType.P2P_PUNCH_ACK:
                if payload.startswith(_TAG_HELLO_ACK):
                    try:
                        info = json.loads(payload[1:].decode("utf-8"))
                        self.host_mode = str(info.get("mode", "hysteria"))
                    except Exception:
                        self.host_mode = "hysteria"
                    self._host_connected.set()
                elif payload.startswith(_TAG_STATS_RESP):
                    try:
                        with self._lock:
                            self._host_stats = json.loads(payload[1:].decode("utf-8"))
                    except Exception:
                        pass
                    self._host_stats_event.set()

    def _drain_and_feedback_loop(self) -> None:
        last_fb = 0.0
        last_hello = 0.0
        last_stats_poll = 0.0
        while not self._stop_event.is_set():
            now = time.monotonic()
            if not self._host_connected.is_set() and (now - last_hello) >= 0.25:
                last_hello = now
                self._send_hello()

            # Drain reorder buffer promptly (every 1-2ms)
            with self._lock:
                out = self._reorder_buf.drain(now=now)
            for item in out:
                self._deliver_stream_packet(item)

            # Send periodic TWCC_FB every 40ms in hysteria mode
            if self.host_mode == "hysteria" and (now - last_fb) >= 0.040:
                last_fb = now
                self._send_twcc_feedback()

            # Periodically refresh cached host_stats so shutdown never yields null
            if self._host_connected.is_set() and (now - last_stats_poll) >= 2.0:
                last_stats_poll = now
                if self.host_mode == "baseline-single-tuple":
                    self._send_to_host(_BSLN_HDR.pack(_BSLN_MAGIC, _BSLN_STATS_REQ, 0, 0))
                else:
                    self._send_to_host(encode_packet(
                        MsgType.P2P_PUNCH_REQ,
                        _TAG_STATS_REQ,
                        seq=self._next_input_seq(),
                        session_key=self.session_key,
                    ))

            time.sleep(0.002)

    def _record_seq_seen(self, bid: int, s_idx: int, k: int) -> None:
        """Reorder-safe loss tracker over completed FEC blocks (zero false loss from multi-path skew)."""
        if not hasattr(self, "_blk_seen"):
            self._blk_seen: Dict[int, set[int]] = {}
            self._blk_max_k: Dict[int, int] = {}
            self._blk_highest: int = -1
        self._blk_seen.setdefault(bid, set()).add(s_idx)
        if k > self._blk_max_k.get(bid, 0):
            self._blk_max_k[bid] = k
        if bid > self._blk_highest:
            self._blk_highest = bid
        # Finalize blocks that are at least 2 behind highest (well past multi-subflow reorder window)
        stale = [b for b in self._blk_seen if b <= self._blk_highest - 2]
        for b in sorted(stale):
            seen = self._blk_seen.pop(b)
            exact_k = self._blk_max_k.pop(b, max(seen) + 1)
            for idx in range(exact_k):
                self._window_outcomes.append(idx in seen)

    def _estimate_loss_and_burst(self) -> Tuple[float, float]:
        outcomes = list(self._window_outcomes)
        if not outcomes:
            return 0.0, 1.0
        lost = sum(1 for ok in outcomes if not ok)
        loss_rate = lost / len(outcomes)
        # Mean burst length
        bursts: List[int] = []
        cur = 0
        for ok in outcomes:
            if not ok:
                cur += 1
            elif cur > 0:
                bursts.append(cur)
                cur = 0
        if cur > 0:
            bursts.append(cur)
        burst_len = (sum(bursts) / len(bursts)) if bursts else 1.0
        return loss_rate, burst_len

    def _send_twcc_feedback(self) -> None:
        now = time.monotonic()
        with self._lock:
            loss_rate, burst_len = self._estimate_loss_and_burst()
            deliv = self._delivered_video_packets
            owd_ms = self._last_owd_ms
            port_items = list(self._rx_count_by_host_port.items())[-32:]
            rx_bytes_delta = max(0, self._rx_wire_bytes_total - self._last_twcc_rx_bytes)
            if self._last_twcc_ts <= 0.0:
                rx_window_ms = 40
            else:
                rx_window_ms = int(max(1.0, min(60000.0, (now - self._last_twcc_ts) * 1000.0)))
            self._last_twcc_rx_bytes = self._rx_wire_bytes_total
            self._last_twcc_ts = now
        body = bytearray(_TWCC_HDR.pack(
            int(min(50000, max(0.0, owd_ms) * 100)),
            int(min(10000, max(0.0, loss_rate) * 10000)),
            int(min(65535, max(1.0, burst_len) * 100)),
            deliv & 0xFFFFFFFF,
            len(port_items),
        ))
        for port, cnt in port_items:
            body.extend(_TWCC_PORT.pack(port & 0xFFFF, cnt & 0xFFFFFFFF))
        body.extend(_TWCC_EXT.pack(rx_bytes_delta & 0xFFFFFFFF, rx_window_ms & 0xFFFFFFFF))
        wire = encode_packet(
            MsgType.TWCC_FB,
            bytes(body),
            seq=self._next_input_seq(),
            session_key=self.session_key,
        )
        self._send_to_host(wire)

    # ------------------------------------------------------------------
    # Lifecycle & Stats
    # ------------------------------------------------------------------

    def start(self) -> None:
        self.started_at = time.monotonic()
        self._discover_host()

        if self.extra_owd_ms > 0:
            self._delay_q = DelayedPacketQueue(self.extra_owd_ms, self._delayed_send_cb)
            self._delay_q.start()

        # Bind HysteriaNet data UDP socket
        self._data_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._data_sock.bind((self.bind_ip, self.data_port))
        try:
            self._data_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            self._data_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
        except OSError:
            pass
        self.data_port = self._data_sock.getsockname()[1]

        # Bind local virtual Sunshine UDP ports facing Moonlight / consumer
        self._local_video_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._local_video_sock.bind((self.local_bind_ip, self.local_video_port))
        self.local_video_port = self._local_video_sock.getsockname()[1]

        self._local_audio_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._local_audio_sock.bind((self.local_bind_ip, self.local_audio_port))
        self.local_audio_port = self._local_audio_sock.getsockname()[1]

        self._local_control_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._local_control_sock.bind((self.local_bind_ip, self.local_control_port))
        self.local_control_port = self._local_control_sock.getsockname()[1]

        for s in (self._local_video_sock, self._local_audio_sock, self._local_control_sock):
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
            except OSError:
                pass

        # Start local TCP proxies (HTTPS mTLS is strictly raw byte-stream passthrough!)
        self._http_proxy = _TCPTransparentProxy(
            self.local_bind_ip, self.local_http_port, self.host_zt_ip, self.host_http_port, name="client-http-proxy",
        )
        self._http_proxy.start()
        self.local_http_port = self._http_proxy.listen_port

        self._https_proxy = _TCPTransparentProxy(
            self.local_bind_ip, self.local_https_port, self.host_zt_ip, self.host_https_port, name="client-https-mtls-proxy",
        )
        self._https_proxy.start()
        self.local_https_port = self._https_proxy.listen_port

        rewrite_map = (
            {
                "video": self.local_video_port,
                "audio": self.local_audio_port,
                "control": self.local_control_port,
            }
            if self.rewrite_rtsp_server_port
            else None
        )
        self._rtsp_inspector = _RTSPInspector(rewrite_ports=rewrite_map)
        self._rtsp_proxy = _TCPTransparentProxy(
            self.local_bind_ip,
            self.local_rtsp_port,
            self.host_zt_ip,
            self.host_rtsp_port,
            name="client-rtsp-proxy",
            on_c2s_bytes=self._rtsp_inspector.inspect_c2s,
            on_s2c_bytes=self._rtsp_inspector.inspect_s2c,
        )
        self._rtsp_proxy.start()
        self.local_rtsp_port = self._rtsp_proxy.listen_port

        if self.stats_port > 0:
            self._stats_srv = _make_stats_http_server(
                "127.0.0.1",
                self.stats_port,
                self.get_stats,
                getattr(self, "_request_stop_cb", self.stop),
            )
            self.stats_port = self._stats_srv.server_address[1]
            threading.Thread(target=self._stats_srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()

        threads = [
            threading.Thread(target=self._data_rx_loop, name="hn-cli-data-rx", daemon=True),
            threading.Thread(target=self._drain_and_feedback_loop, name="hn-cli-drain-fb", daemon=True),
            threading.Thread(target=self._consumer_udp_rx_loop, args=(self._local_video_sock, STREAM_VIDEO), name="hn-cli-vid-up", daemon=True),
            threading.Thread(target=self._consumer_udp_rx_loop, args=(self._local_audio_sock, STREAM_AUDIO), name="hn-cli-aud-up", daemon=True),
            threading.Thread(target=self._consumer_udp_rx_loop, args=(self._local_control_sock, STREAM_CONTROL), name="hn-cli-ctl-up", daemon=True),
        ]
        for t in threads:
            t.start()
        self._threads = threads

        # Bootstrap handshake with Host bridge
        self._send_hello()
        self._host_connected.wait(timeout=3.0)

    def stop(self) -> None:
        if self._stop_event.is_set():
            return
        self._stop_event.set()
        self.stopped_at = time.monotonic()
        for p in (self._http_proxy, self._https_proxy, self._rtsp_proxy):
            if p is not None:
                p.stop()
        if self._stats_srv is not None:
            try:
                self._stats_srv.shutdown()
                self._stats_srv.server_close()
            except Exception:
                pass
        if self._delay_q is not None:
            self._delay_q.stop()
        for s in (self._data_sock, self._local_video_sock, self._local_audio_sock, self._local_control_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        for t in self._threads:
            t.join(timeout=1.0)
        self._threads.clear()

    def get_stats(self, fetch_host: bool = False) -> Dict[str, Any]:
        host_stats = self._request_host_stats() if fetch_host else self._host_stats
        with self._lock:
            now = self.stopped_at if self.stopped_at is not None else time.monotonic()
            if self.first_video_at is not None and self.last_video_at is not None and self.last_video_at > self.first_video_at:
                stream_dur = self.last_video_at - self.first_video_at
            else:
                stream_dur = max(0.001, now - self.started_at)
            goodput_mbps = (self._delivered_video_bytes * 8.0 / 1_000_000.0 / stream_dur) if stream_dur > 0 else 0.0
            rx_src = self._rx_src_raw
            deliv_vid = self._delivered_video_packets
            fec_rec = self._reorder_buf.decoder.recovered_packets
            base_rx = self._baseline_rx_packets
            phys_rtt = max(0.0, self.extra_owd_ms * 2.0)

        pre_fec_loss = 0.0
        post_fec_loss = 0.0
        tx_src = int((host_stats or {}).get("tx_data_packets", 0) or 0)
        if self.host_mode == "baseline-single-tuple":
            if tx_src > 0:
                loss = max(0.0, min(1.0, (tx_src - base_rx) / tx_src))
                pre_fec_loss = loss
                post_fec_loss = loss
        elif tx_src > 0:
            pre_fec_loss = max(0.0, min(1.0, (tx_src - rx_src) / tx_src))
            post_fec_loss = max(0.0, min(1.0, (tx_src - deliv_vid) / tx_src))

        rtt_p50 = float((host_stats or {}).get("rtt_p50_ms", 0.0) or 0.0)
        rtt_p95 = float((host_stats or {}).get("rtt_p95_ms", 0.0) or 0.0)
        rtt_p99 = float((host_stats or {}).get("rtt_p99_ms", 0.0) or 0.0)
        rtt_ratio_pct = round((rtt_p50 / phys_rtt) * 100.0, 2) if (phys_rtt > 0 and rtt_p50 > 0) else 0.0

        return {
            "role": "client",
            "mode": self.host_mode,
            "host_zt_ip": self.host_zt_ip,
            "discovered_host": self.discovered_host,
            "local_ports": {
                "http_port": self.local_http_port,
                "https_port": self.local_https_port,
                "rtsp_port": self.local_rtsp_port,
                "video_port": self.local_video_port,
                "audio_port": self.local_audio_port,
                "control_port": self.local_control_port,
                "data_port": self.data_port,
            },
            "host_connected": self._host_connected.is_set(),
            "stream_duration_sec": round(stream_dur, 3),
            "goodput_mbps": round(goodput_mbps, 4),
            "delivered_video_packets": deliv_vid,
            "delivered_video_bytes": self._delivered_video_bytes,
            "delivered_audio_packets": self._delivered_audio_packets,
            "delivered_control_packets": self._delivered_control_packets,
            "rx_src_raw": rx_src,
            "rx_par_raw": self._rx_par_raw,
            "rx_wire_bytes_total": self._rx_wire_bytes_total,
            "fec_recovered_packets": fec_rec,
            "fec_gated_events": (host_stats or {}).get("fec_gated_events", 0),
            "pre_fec_loss_rate": round(pre_fec_loss, 6),
            "post_fec_loss_rate": round(post_fec_loss, 6),
            "max_single_tuple_mbps": (host_stats or {}).get("max_single_tuple_mbps", 0.0),
            "trips": (host_stats or {}).get("trips", 0),
            "proactive_hops": (host_stats or {}).get("proactive_hops", 0),
            "failover_switches": (host_stats or {}).get("failover_switches", 0),
            "correlated_congestion_events": (host_stats or {}).get("correlated_congestion_events", 0),
            "suppressed_failovers": (host_stats or {}).get("suppressed_failovers", 0),
            "c_est_mbps": (host_stats or {}).get("c_est_mbps", 0.0),
            "wire_budget_mbps": (host_stats or {}).get("wire_budget_mbps", 0.0),
            "video_target_mbps": (host_stats or {}).get("video_target_mbps", 0.0),
            "bw_phase": (host_stats or {}).get("bw_phase", ""),
            "k_active": (host_stats or {}).get("k_active", 0),
            "switch_events": (host_stats or {}).get("switch_events", []),
            "physical_rtt_ms": round(phys_rtt, 3),
            "rtt_p50_ms": rtt_p50,
            "rtt_p95_ms": rtt_p95,
            "rtt_p99_ms": rtt_p99,
            "rtt_ratio_pct": rtt_ratio_pct,
            "host_stats": host_stats,
        }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _add_common_qos_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--no-qos", action="store_true")
    p.add_argument("--block-threshold-mbps", type=float, default=5.0)
    p.add_argument("--blocked-drop-rate", type=float, default=0.80)
    p.add_argument("--cooldown-sec", type=float, default=60.0)
    p.add_argument("--base-loss-rate", type=float, default=0.0)
    p.add_argument("--burst-prob", type=float, default=0.0)
    p.add_argument("--burst-len", type=float, default=1.0)
    p.add_argument("--extra-owd-ms", type=float, default=0.0)
    p.add_argument("--blackhole-at-sec", type=float, default=None)
    p.add_argument("--blackhole-dur-sec", type=float, default=0.0)
    p.add_argument("--blackhole-drop-rate", type=float, default=0.80)
    p.add_argument("--blackhole-tuple-index", type=int, default=0)
    p.add_argument("--seed", type=int, default=None)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Sunshine-Moonlight HysteriaNet Bridge")
    sub = p.add_subparsers(dest="cmd", required=True)

    # host subcommand
    ph = sub.add_parser("host", help="Run SunshineHostBridge on Sunshine host")
    ph.add_argument("--bind-ip", default="127.0.0.1")
    ph.add_argument("--sunshine-host", default="127.0.0.1")
    ph.add_argument("--sunshine-http-port", type=int, default=47989)
    ph.add_argument("--sunshine-https-port", type=int, default=47984)
    ph.add_argument("--sunshine-rtsp-port", type=int, default=48010)
    ph.add_argument("--sunshine-video-port", type=int, default=47998)
    ph.add_argument("--sunshine-audio-port", type=int, default=48000)
    ph.add_argument("--sunshine-control-port", type=int, default=47999)
    ph.add_argument("--bridge-http-port", type=int, default=37989)
    ph.add_argument("--bridge-https-port", type=int, default=37984)
    ph.add_argument("--bridge-rtsp-port", type=int, default=38010)
    ph.add_argument("--ctrl-port", type=int, default=36000)
    ph.add_argument("--mode", choices=("hysteria", "baseline-single-tuple"), default="hysteria")
    ph.add_argument("--active-subflows", type=int, default=8)
    ph.add_argument("--warm-standby", type=int, default=2)
    ph.add_argument("--per-subflow-cap-mbps", type=float, default=3.8)
    ph.add_argument("--target-bitrate-mbps", type=float, default=15.0)
    ph.add_argument("--t-hop-sec", type=float, default=15.0)
    ph.add_argument("--initial-fec-level", type=int, default=0)
    ph.add_argument("--no-bw-adapt", action="store_true")
    ph.add_argument("--bw-initial-mbps", type=float, default=10.0)
    ph.add_argument("--bw-min-mbps", type=float, default=2.0)
    ph.add_argument("--bw-max-mbps", type=float, default=1000.0)
    ph.add_argument("--bw-k-min", type=int, default=4)
    ph.add_argument("--bw-k-max", type=int, default=32)
    ph.add_argument("--bw-probe-interval-sec", type=float, default=5.0)
    ph.add_argument("--no-bitrate-control", action="store_true")
    ph.add_argument("--bitrate-control-url", default="")
    ph.add_argument("--enable-mesh", action="store_true")
    ph.add_argument("--mesh-port", type=int, default=35999)
    ph.add_argument("--mesh-api-port", type=int, default=35998)
    ph.add_argument("--mesh-sig-url", default="")
    ph.add_argument("--mesh-room", default="zt-mesh-default")
    ph.add_argument("--mesh-seed-peers", default="")
    ph.add_argument("--mesh-disable-mcast", action="store_true")
    ph.add_argument("--stats-port", type=int, default=0)
    ph.add_argument("--duration-sec", type=float, default=0.0)
    ph.add_argument("--output", default="")
    _add_common_qos_args(ph)

    # client subcommand
    pc = sub.add_parser("client", help="Run MoonlightClientBridge on remote client")
    pc.add_argument("--bind-ip", default="127.0.0.1")
    pc.add_argument("--local-bind-ip", default="127.0.0.1")
    pc.add_argument("--host-zt-ip", default="")
    pc.add_argument("--host-http-port", type=int, default=37989)
    pc.add_argument("--host-https-port", type=int, default=37984)
    pc.add_argument("--host-rtsp-port", type=int, default=38010)
    pc.add_argument("--host-ctrl-port", type=int, default=36000)
    pc.add_argument("--local-http-port", type=int, default=47989)
    pc.add_argument("--local-https-port", type=int, default=47984)
    pc.add_argument("--local-rtsp-port", type=int, default=48010)
    pc.add_argument("--local-video-port", type=int, default=47998)
    pc.add_argument("--local-audio-port", type=int, default=48000)
    pc.add_argument("--local-control-port", type=int, default=47999)
    pc.add_argument("--data-port", type=int, default=36100)
    pc.add_argument("--extra-owd-ms", type=float, default=0.0)
    pc.add_argument("--no-rewrite-rtsp-port", action="store_true")
    pc.add_argument("--enable-mesh", action="store_true")
    pc.add_argument("--mesh-port", type=int, default=35999)
    pc.add_argument("--mesh-api-port", type=int, default=35998)
    pc.add_argument("--mesh-api-url", default="")
    pc.add_argument("--mesh-sig-url", default="")
    pc.add_argument("--mesh-room", default="zt-mesh-default")
    pc.add_argument("--mesh-seed-peers", default="")
    pc.add_argument("--mesh-disable-mcast", action="store_true")
    pc.add_argument("--discovery-timeout-sec", type=float, default=12.0)
    pc.add_argument("--stats-port", type=int, default=0)
    pc.add_argument("--duration-sec", type=float, default=0.0)
    pc.add_argument("--output", default="")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    stop_evt = threading.Event()

    def _on_sig(_sig: int, _frame: Any) -> None:
        stop_evt.set()

    signal.signal(signal.SIGINT, _on_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_sig)

    mesh_node = None
    if args.cmd == "host":
        if args.enable_mesh:
            from .zt_mesh import ZTMeshNode
            mesh_node = ZTMeshNode(
                zt_ip=args.bind_ip,
                mesh_port=args.mesh_port,
                api_port=args.mesh_api_port,
                roles=["sunshine-host"],
                sunshine_http_port=args.sunshine_http_port,
                sig_url=args.mesh_sig_url,
                room=args.mesh_room,
                seed_peers=args.mesh_seed_peers or None,
                disable_mcast=args.mesh_disable_mcast,
            ).start()
        qos_cfg = QoSConfig(
            enabled=not args.no_qos,
            block_threshold_mbps=args.block_threshold_mbps,
            blocked_drop_rate=args.blocked_drop_rate,
            cooldown_sec=args.cooldown_sec,
            base_loss_rate=args.base_loss_rate,
            burst_prob=args.burst_prob,
            burst_len=args.burst_len,
            extra_owd_ms=args.extra_owd_ms,
            blackhole_at_sec=args.blackhole_at_sec,
            blackhole_dur_sec=args.blackhole_dur_sec,
            blackhole_drop_rate=args.blackhole_drop_rate,
            blackhole_tuple_index=args.blackhole_tuple_index,
            seed=args.seed,
        )
        bridge = SunshineHostBridge(
            bind_ip=args.bind_ip,
            sunshine_host=args.sunshine_host,
            sunshine_http_port=args.sunshine_http_port,
            sunshine_https_port=args.sunshine_https_port,
            sunshine_rtsp_port=args.sunshine_rtsp_port,
            sunshine_video_port=args.sunshine_video_port,
            sunshine_audio_port=args.sunshine_audio_port,
            sunshine_control_port=args.sunshine_control_port,
            bridge_http_port=args.bridge_http_port,
            bridge_https_port=args.bridge_https_port,
            bridge_rtsp_port=args.bridge_rtsp_port,
            ctrl_port=args.ctrl_port,
            mode=args.mode,
            active_subflows=args.active_subflows,
            warm_standby=args.warm_standby,
            per_subflow_cap_mbps=args.per_subflow_cap_mbps,
            target_bitrate_mbps=args.target_bitrate_mbps,
            t_hop_sec=args.t_hop_sec,
            initial_fec_level=args.initial_fec_level,
            qos_config=qos_cfg,
            mesh_node=mesh_node,
            stats_port=args.stats_port,
            enable_bw_adapt=not args.no_bw_adapt,
            bw_initial_mbps=args.bw_initial_mbps,
            bw_min_mbps=args.bw_min_mbps,
            bw_max_mbps=args.bw_max_mbps,
            bw_k_min=args.bw_k_min,
            bw_k_max=args.bw_k_max,
            bw_probe_interval_sec=args.bw_probe_interval_sec,
            enable_bitrate_control=not args.no_bitrate_control,
            bitrate_control_url=args.bitrate_control_url,
        )
        # Allow HTTP /stop to signal graceful exit BEFORE closing sockets
        bridge._request_stop_cb = stop_evt.set
        bridge.start()
        print(f"[host-bridge] ready mode={bridge.mode} ports={bridge.bridge_ports_dict()}", flush=True)
        t0 = time.monotonic()
        try:
            while not stop_evt.is_set() and not bridge._stop_event.is_set():
                if args.duration_sec > 0 and (time.monotonic() - t0) >= args.duration_sec:
                    break
                stop_evt.wait(timeout=0.2)
        finally:
            stats = bridge.get_stats()
            bridge.stop()
            if mesh_node is not None:
                mesh_node.stop()
            _write_json(args.output, stats)
            print(
                f"[host-bridge] stopped mode={stats['mode']} max_tuple={stats['max_single_tuple_mbps']}Mbps "
                f"trips={stats['trips']} hops={stats['proactive_hops']} failovers={stats['failover_switches']}",
                flush=True,
            )
        return 0

    # client subcommand
    if args.enable_mesh and not args.host_zt_ip:
        from .zt_mesh import ZTMeshNode
        mesh_node = ZTMeshNode(
            zt_ip=args.bind_ip,
            mesh_port=args.mesh_port,
            api_port=args.mesh_api_port,
            roles=["moonlight-client"],
            auto_probe_sunshine=False,
            sig_url=args.mesh_sig_url,
            room=args.mesh_room,
            seed_peers=args.mesh_seed_peers or None,
            disable_mcast=args.mesh_disable_mcast,
        ).start()
    cbridge = MoonlightClientBridge(
        bind_ip=args.bind_ip,
        local_bind_ip=args.local_bind_ip,
        host_zt_ip=args.host_zt_ip,
        host_http_port=args.host_http_port,
        host_https_port=args.host_https_port,
        host_rtsp_port=args.host_rtsp_port,
        host_ctrl_port=args.host_ctrl_port,
        local_http_port=args.local_http_port,
        local_https_port=args.local_https_port,
        local_rtsp_port=args.local_rtsp_port,
        local_video_port=args.local_video_port,
        local_audio_port=args.local_audio_port,
        local_control_port=args.local_control_port,
        data_port=args.data_port,
        extra_owd_ms=args.extra_owd_ms,
        mesh_node=mesh_node,
        mesh_api_url=args.mesh_api_url,
        discovery_timeout_sec=args.discovery_timeout_sec,
        rewrite_rtsp_server_port=not args.no_rewrite_rtsp_port,
        stats_port=args.stats_port,
    )
    # Allow HTTP /stop to signal graceful exit so get_stats(fetch_host=True) runs while socket is alive!
    cbridge._request_stop_cb = stop_evt.set
    try:
        cbridge.start()
        print(
            f"[client-bridge] ready host={cbridge.host_zt_ip} mode={cbridge.host_mode} "
            f"local_ports={cbridge.get_stats()['local_ports']}",
            flush=True,
        )
        t0 = time.monotonic()
        while not stop_evt.is_set() and not cbridge._stop_event.is_set():
            if args.duration_sec > 0 and (time.monotonic() - t0) >= args.duration_sec:
                break
            stop_evt.wait(timeout=0.2)
    finally:
        stats = cbridge.get_stats(fetch_host=True)
        cbridge.stop()
        if mesh_node is not None:
            mesh_node.stop()
        _write_json(args.output, stats)
        print(
            f"[client-bridge] stopped mode={stats['mode']} goodput={stats['goodput_mbps']}Mbps "
            f"pre_loss={stats['pre_fec_loss_rate']*100:.2f}% post_loss={stats['post_fec_loss_rate']*100:.2f}% "
            f"trips={stats['trips']} rtt_p50={stats['rtt_p50_ms']}ms ({stats['rtt_ratio_pct']}%)",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
