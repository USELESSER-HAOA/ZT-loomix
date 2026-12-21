"""HysteriaNet P2P engine & CLI benchmark runner (pure Python 3 stdlib).

Subcommands:
  - baseline-server / baseline-client : single-5-tuple raw UDP via qos_sim
  - hysteria-server / hysteria-client : multi-5-tuple HysteriaNet via qos_sim
  - stress-50m                        : loopback dual-process 50+ Mbps stress test
  - punch-only                        : two-phase NAT4-to-NAT4 UDP hole punching
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import select
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .fec import (
    AdaptiveFecController,
    FEC_LEVELS,
    FecDecoder,
    FecEncoder,
    ReorderFecBuffer,
)
from .nat4_punch import (
    DEFAULT_SIG_URL,
    PunchedChannel,
    run_nat4_two_phase_punch,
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

# Tiny raw baseline header (16 bytes): magic(4), kind(1), pad(3), seq(4), send_ns_lo(4) -> actually use 20B
_BASE_HDR = struct.Struct("!4sB3xIQ")  # 20 bytes: b"BSLN", kind, seq, send_ts_us
_BASE_MAGIC = b"BSLN"
_BASE_DATA = 1
_BASE_PING = 2
_BASE_PONG = 3
_BASE_STOP = 4
_BASE_STATS = 5

_CTRL_STOP_TAG = b"__HN_STOP__"
_CTRL_STATS_TAG = b"__HN_STATS__"


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = (len(s) - 1) * (pct / 100.0)
    lo = int(math.floor(idx))
    hi = min(len(s) - 1, lo + 1)
    frac = idx - lo
    return round(s[lo] * (1.0 - frac) + s[hi] * frac, 3)


def _parse_host_port(text: str) -> Tuple[str, int]:
    if ":" not in text:
        raise ValueError(f"Expected host:port, got {text!r}")
    host, port_s = text.rsplit(":", 1)
    return host.strip(), int(port_s)


def _write_json(path: Optional[str], data: Dict[str, Any]) -> None:
    if not path:
        return
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def _make_qos_config(args: argparse.Namespace) -> QoSConfig:
    return QoSConfig(
        enabled=not getattr(args, "no_qos", False),
        block_threshold_mbps=float(getattr(args, "block_threshold_mbps", 5.0)),
        blocked_drop_rate=float(getattr(args, "blocked_drop_rate", 0.80)),
        cooldown_sec=float(getattr(args, "cooldown_sec", 60.0)),
        renew_on_traffic=not getattr(args, "no_renew_on_traffic", False),
        base_loss_rate=float(getattr(args, "base_loss_rate", 0.0)),
        burst_prob=float(getattr(args, "burst_prob", 0.0)),
        burst_len=float(getattr(args, "burst_len", 1.0)),
        extra_owd_ms=float(getattr(args, "extra_owd_ms", 0.0)),
        blackhole_at_sec=getattr(args, "blackhole_at_sec", None),
        blackhole_dur_sec=float(getattr(args, "blackhole_dur_sec", 0.0)),
        blackhole_drop_rate=float(getattr(args, "blackhole_drop_rate", 0.80)),
        blackhole_tuple_index=int(getattr(args, "blackhole_tuple_index", 0)),
        seed=getattr(args, "seed", None),
    )


def _gen_frame_burst_schedule(target_mbps: float, payload_bytes: int, fps: int = 60, gop_frames: int = 120):
    """Generator yielding (payload_bytes, is_iframe_burst_hint) mimicking 60fps video + periodic I-frame bursts."""
    # Average bytes per frame = target_mbps * 1e6 / 8 / fps
    # Make every `gop_frames`th frame ~2.5x larger (I-frame burst) and scale P-frames accordingly
    # Total weight per GOP = (gop_frames - 1) * 1.0 + 2.5
    avg_frame_bytes = (target_mbps * 1_000_000.0) / 8.0 / fps
    gop_total = avg_frame_bytes * gop_frames
    denom = (gop_frames - 1) + 2.5
    p_frame_bytes = gop_total / denom
    i_frame_bytes = p_frame_bytes * 2.5
    frame_idx = 0
    while True:
        is_i = (frame_idx % gop_frames == 0 and frame_idx > 0)
        fbytes = i_frame_bytes if is_i else p_frame_bytes
        n_pkts = max(1, int(round(fbytes / payload_bytes)))
        for _ in range(n_pkts):
            yield payload_bytes, is_i
        frame_idx += 1


# ---------------------------------------------------------------------------
# Baseline Single-5-Tuple Raw UDP Server & Client
# ---------------------------------------------------------------------------

def run_baseline_server(
    *,
    bind_ip: str = "0.0.0.0",
    port: int = 38000,
    idle_timeout_sec: float = 10.0,
    extra_owd_ms: float = 0.0,
    output_path: Optional[str] = None,
    max_duration_sec: Optional[float] = None,
) -> Dict[str, Any]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 * 1024 * 1024)
    sock.bind((bind_ip, port))
    sock.settimeout(0.25)

    def _raw_send(item: Tuple[bytes, Tuple[str, int]]) -> None:
        data, addr = item
        try:
            sock.sendto(data, addr)
        except OSError:
            pass

    delay_q = DelayedPacketQueue(extra_owd_ms, _raw_send)
    delay_q.start()

    rx_data_pkts = 0
    rx_data_bytes = 0
    rx_pings = 0
    first_rx_ts: Optional[float] = None
    last_rx_ts: float = time.monotonic()
    max_seq = -1
    stop_received = False
    client_addr: Optional[Tuple[str, int]] = None
    start_ts = time.monotonic()

    try:
        while True:
            if max_duration_sec is not None and (time.monotonic() - start_ts) >= max_duration_sec:
                break
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                if first_rx_ts is not None and (time.monotonic() - last_rx_ts) >= idle_timeout_sec:
                    break
                continue
            except OSError:
                continue

            if len(data) < _BASE_HDR.size:
                continue
            magic, kind, seq, ts_us = _BASE_HDR.unpack_from(data, 0)
            if magic != _BASE_MAGIC:
                continue

            now = time.monotonic()
            last_rx_ts = now
            client_addr = addr

            if kind == _BASE_DATA:
                if first_rx_ts is None:
                    first_rx_ts = now
                rx_data_pkts += 1
                rx_data_bytes += len(data) - _BASE_HDR.size
                if seq > max_seq:
                    max_seq = seq
            elif kind == _BASE_PING:
                rx_pings += 1
                pong = _BASE_HDR.pack(_BASE_MAGIC, _BASE_PONG, seq, ts_us)
                delay_q.enqueue((pong, addr), now=now)
            elif kind == _BASE_STOP:
                stop_received = True
                dur = max(0.001, (last_rx_ts - first_rx_ts)) if first_rx_ts is not None else 0.0
                summary = {
                    "rx_data_pkts": rx_data_pkts,
                    "rx_data_bytes": rx_data_bytes,
                    "rx_pings": rx_pings,
                    "max_seq": max_seq,
                    "rx_duration_sec": round(dur, 4),
                    "rx_goodput_mbps": round((rx_data_bytes * 8.0) / (dur * 1_000_000.0), 4) if dur > 0 else 0.0,
                }
                pkt = _BASE_HDR.pack(_BASE_MAGIC, _BASE_STATS, 0, 0) + json.dumps(summary).encode("utf-8")
                _raw_send((pkt, addr))
                break
    finally:
        delay_q.stop()
        sock.close()

    dur = max(0.001, (last_rx_ts - first_rx_ts)) if first_rx_ts is not None else 0.0
    report = {
        "role": "baseline-server",
        "bind": f"{bind_ip}:{port}",
        "extra_owd_ms": extra_owd_ms,
        "client_addr": f"{client_addr[0]}:{client_addr[1]}" if client_addr else "",
        "stop_received": stop_received,
        "rx_data_pkts": rx_data_pkts,
        "rx_data_bytes": rx_data_bytes,
        "rx_pings": rx_pings,
        "max_seq": max_seq,
        "rx_duration_sec": round(dur, 4),
        "rx_goodput_mbps": round((rx_data_bytes * 8.0) / (dur * 1_000_000.0), 4) if dur > 0 else 0.0,
    }
    _write_json(output_path, report)
    return report


def run_baseline_client(
    *,
    peer_ip: str,
    peer_port: int,
    local_ip: str = "0.0.0.0",
    local_port: int = 38100,
    target_mbps: float = 15.0,
    duration_sec: float = 30.0,
    payload_bytes: int = 1200,
    qos_cfg: Optional[QoSConfig] = None,
    output_path: Optional[str] = None,
    physical_rtt_ms: Optional[float] = None,
) -> Dict[str, Any]:
    qos = QoSSimulator(qos_cfg if qos_cfg is not None else QoSConfig())
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 * 1024 * 1024)
    sock.bind((local_ip, local_port))
    sock.setblocking(False)
    local_addr = sock.getsockname()
    remote_addr = (peer_ip, peer_port)
    ft: FiveTuple = (local_addr[0], local_addr[1], remote_addr[0], remote_addr[1])

    def _raw_send(pkt: bytes) -> None:
        try:
            sock.sendto(pkt, remote_addr)
        except OSError:
            pass

    delay_q = DelayedPacketQueue(qos.cfg.extra_owd_ms, _raw_send)
    delay_q.start()

    stop_rx = threading.Event()
    rtt_samples: List[float] = []
    calib_rtts: List[float] = []
    server_stats: Dict[str, Any] = {}
    in_calib = True

    def _rx_loop() -> None:
        while not stop_rx.is_set():
            try:
                rd, _, _ = select.select([sock], [], [], 0.05)
            except OSError:
                break
            for s in rd:
                while True:
                    try:
                        data, _ = s.recvfrom(8192)
                    except (BlockingIOError, OSError):
                        break
                    if len(data) < _BASE_HDR.size:
                        continue
                    magic, kind, seq, ts_us = _BASE_HDR.unpack_from(data, 0)
                    if magic != _BASE_MAGIC:
                        continue
                    if kind == _BASE_PONG:
                        now_us = time.perf_counter_ns() // 1000
                        rtt = max(0.05, (now_us - ts_us) / 1000.0)
                        if in_calib:
                            calib_rtts.append(rtt)
                        else:
                            rtt_samples.append(rtt)
                    elif kind == _BASE_STATS:
                        try:
                            server_stats.update(json.loads(data[_BASE_HDR.size:].decode("utf-8")))
                        except Exception:
                            pass

    rx_thread = threading.Thread(target=_rx_loop, name="base-rx", daemon=True)
    rx_thread.start()

    sent_data_pkts = 0
    sent_data_bytes = 0
    wire_sent_bytes = 0
    offered_bytes = 0
    pacer = GCRAPacer(target_mbps * ((payload_bytes + _BASE_HDR.size) / payload_bytes), burst_packets=3, ref_packet_bytes=payload_bytes + _BASE_HDR.size)
    payload_buf = os.urandom(payload_bytes)
    frame_gen = _gen_frame_burst_schedule(target_mbps, payload_bytes)

    with enable_high_res_timer():
        # Idle RTT calibration (8 probes)
        for i in range(8):
            ts_us = time.perf_counter_ns() // 1000
            ping = _BASE_HDR.pack(_BASE_MAGIC, _BASE_PING, i, ts_us)
            delay_q.enqueue(ping)
            time.sleep(0.06)
        time.sleep(0.15)
        in_calib = False

        if physical_rtt_ms is None:
            if calib_rtts:
                physical_rtt_ms = min(calib_rtts)
            elif qos.cfg.extra_owd_ms > 0:
                physical_rtt_ms = qos.cfg.extra_owd_ms * 2.0
            else:
                physical_rtt_ms = 1.0

        # Reset QoS start clock right before load begins
        qos.reset()
        t_start = time.monotonic()
        t_end = t_start + duration_sec
        last_ping = 0.0
        ping_seq = 100

        while True:
            now = time.monotonic()
            if now >= t_end:
                break

            # Send periodic RTT probe every 100ms through the exact same QoS 5-tuple!
            if (now - last_ping) >= 0.100:
                last_ping = now
                ts_us = time.perf_counter_ns() // 1000
                ping = _BASE_HDR.pack(_BASE_MAGIC, _BASE_PING, ping_seq, ts_us)
                ping_seq += 1
                offered_bytes += len(ping)
                ok, _ = qos.filter_packet(ft, len(ping), now=now)
                if ok:
                    wire_sent_bytes += len(ping)
                    delay_q.enqueue(ping, now=now)

            plen, _ = next(frame_gen)
            hdr = _BASE_HDR.pack(_BASE_MAGIC, _BASE_DATA, sent_data_pkts, time.perf_counter_ns() // 1000)
            pkt = hdr + payload_buf[:plen]
            pacer.pace(len(pkt))

            now = time.monotonic()
            sent_data_pkts += 1
            sent_data_bytes += plen
            offered_bytes += len(pkt)
            ok, _ = qos.filter_packet(ft, len(pkt), now=now)
            if ok:
                wire_sent_bytes += len(pkt)
                delay_q.enqueue(pkt, now=now)

        elapsed = max(0.001, time.monotonic() - t_start)

        # Wait briefly for in-flight pongs, then send STOP to fetch server stats
        time.sleep(max(0.15, qos.cfg.extra_owd_ms * 0.003))
        stop_pkt = _BASE_HDR.pack(_BASE_MAGIC, _BASE_STOP, sent_data_pkts, 0)
        for _ in range(12):
            if server_stats:
                break
            _raw_send(stop_pkt)
            time.sleep(0.10)

    stop_rx.set()
    rx_thread.join(timeout=1.0)
    delay_q.stop()
    sock.close()

    qos_report = qos.export_report()
    rx_pkts = int(server_stats.get("rx_data_pkts", 0))
    rx_bytes = int(server_stats.get("rx_data_bytes", 0))
    if not server_stats:
        # Fallback if server stats reply was lost
        passed_est = qos_report["summary"]["total_tx_packets"] - (
            qos_report["summary"]["total_dropped_blocked"]
            + qos_report["summary"]["total_dropped_base"]
            + qos_report["summary"]["total_dropped_forced"]
        )
        rx_pkts = max(0, passed_est)
        rx_bytes = rx_pkts * payload_bytes

    loss_rate = (1.0 - (rx_pkts / sent_data_pkts)) if sent_data_pkts > 0 else 0.0
    net_goodput_mbps = (rx_bytes * 8.0) / (elapsed * 1_000_000.0)
    offered_mbps = (offered_bytes * 8.0) / (elapsed * 1_000_000.0)
    wire_sent_mbps = (wire_sent_bytes * 8.0) / (elapsed * 1_000_000.0)

    p50 = _percentile(rtt_samples, 50)
    p95 = _percentile(rtt_samples, 95)
    p99 = _percentile(rtt_samples, 99)
    rtt_ratio_pct = (p50 / physical_rtt_ms * 100.0) if physical_rtt_ms and physical_rtt_ms > 0 else 0.0

    report = {
        "role": "baseline-client",
        "mode": "baseline_single_5tuple",
        "target_mbps": target_mbps,
        "duration_sec": round(elapsed, 4),
        "peer": f"{peer_ip}:{peer_port}",
        "local": f"{local_addr[0]}:{local_addr[1]}",
        "sent_data_pkts": sent_data_pkts,
        "sent_data_bytes": sent_data_bytes,
        "rx_data_pkts": rx_pkts,
        "rx_data_bytes": rx_bytes,
        "offered_mbps": round(offered_mbps, 4),
        "wire_sent_mbps": round(wire_sent_mbps, 4),
        "net_goodput_mbps": round(net_goodput_mbps, 4),
        "loss_rate": round(max(0.0, loss_rate), 6),
        "physical_rtt_ms": round(physical_rtt_ms, 3),
        "rtt_samples_count": len(rtt_samples),
        "rtt_p50_ms": p50,
        "rtt_p95_ms": p95,
        "rtt_p99_ms": p99,
        "rtt_ratio_pct": round(rtt_ratio_pct, 2),
        "server_stats": server_stats,
        "qos_report": qos_report,
    }
    _write_json(output_path, report)
    return report


# ---------------------------------------------------------------------------
# HysteriaNet Multi-5-Tuple Server & Client
# ---------------------------------------------------------------------------

def _bind_direct_sockets(local_ip: str, port_base: int, count: int) -> List[socket.socket]:
    socks: List[socket.socket] = []
    for i in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        s.bind((local_ip, port_base + i))
        s.setblocking(False)
        socks.append(s)
    return socks


def run_hysteria_server(
    *,
    bind_ip: str = "0.0.0.0",
    port_base: int = 39000,
    total_ports: int = 16,
    sig_url: Optional[str] = None,
    room: str = "hn-room",
    peer_id: str = "server",
    extra_owd_ms: float = 0.0,
    idle_timeout_sec: float = 12.0,
    output_path: Optional[str] = None,
    max_duration_sec: Optional[float] = None,
    verify_tag: bool = True,
) -> Dict[str, Any]:
    punch_report_dict: Optional[Dict[str, Any]] = None
    sock_to_cid: Dict[socket.socket, int] = {}
    socks: List[socket.socket] = []

    if sig_url:
        channels, prep = run_nat4_two_phase_punch(
            sig_url=sig_url,
            room=room,
            peer_id=peer_id,
            total_channels=total_ports,
            bind_ip=bind_ip,
        )
        punch_report_dict = prep.__dict__
        if not channels:
            report = {
                "role": "hysteria-server",
                "ok": False,
                "error": "nat4_punch_failed",
                "punch_report": punch_report_dict,
            }
            _write_json(output_path, report)
            return report
        for ch in channels:
            ch.sock.setblocking(False)
            socks.append(ch.sock)
            sock_to_cid[ch.sock] = ch.channel_id
    else:
        socks = _bind_direct_sockets(bind_ip, port_base, total_ports)
        for i, s in enumerate(socks):
            sock_to_cid[s] = i

    def _raw_send(item: Tuple[socket.socket, bytes, Tuple[str, int]]) -> None:
        s, data, addr = item
        try:
            s.sendto(data, addr)
        except OSError:
            pass

    delay_q = DelayedPacketQueue(extra_owd_ms, _raw_send)
    delay_q.start()

    fec_decoder = FecDecoder(max_blocks=256)
    seen_direct_src: set[Tuple[int, int]] = set()
    seen_delivered: set[Tuple[int, int]] = set()
    delivered_src_bytes = 0
    direct_src_bytes = 0
    direct_src_pkts = 0
    par_pkts = 0
    probe_pkts = 0
    bad_tag_pkts = 0
    first_data_ts: Optional[float] = None
    last_rx_ts = time.monotonic()
    start_ts = time.monotonic()

    # Per-channel loss stats for TWCC_FB
    ch_seq_seen: Dict[int, List[int]] = {}
    last_fb_ts = time.monotonic()
    primary_addr: Optional[Tuple[str, int]] = None
    primary_sock: socket.socket = socks[0]

    # Track global seq per subflow for rough loss estimation
    subflow_rx_cnt: Dict[int, int] = {}
    subflow_first_seen: Dict[int, float] = {}
    subflow_last_fb_cnt: Dict[int, int] = {}

    try:
        while True:
            if max_duration_sec is not None and (time.monotonic() - start_ts) >= max_duration_sec:
                break
            try:
                rd, _, _ = select.select(socks, [], [], 0.05)
            except OSError:
                break

            now = time.monotonic()
            if not rd:
                if first_data_ts is not None and (now - last_rx_ts) >= idle_timeout_sec:
                    break
                continue

            for s in rd:
                cid = sock_to_cid[s]
                while True:
                    try:
                        data, addr = s.recvfrom(4096)
                    except (BlockingIOError, OSError):
                        break

                    now = time.monotonic()
                    last_rx_ts = now

                    # Check lightweight stop/stats control message
                    if data.startswith(_CTRL_STOP_TAG):
                        dur = max(0.001, (last_rx_ts - first_data_ts)) if first_data_ts is not None else 0.0
                        summary = {
                            "direct_src_pkts": len(seen_direct_src),
                            "direct_src_bytes": direct_src_bytes,
                            "fec_par_pkts": par_pkts,
                            "fec_recovered_pkts": fec_decoder.recovered_packets,
                            "total_delivered_pkts": len(seen_delivered),
                            "delivered_user_bytes": delivered_src_bytes,
                            "bad_tag_pkts": bad_tag_pkts,
                            "rx_duration_sec": round(dur, 4),
                            "rx_goodput_mbps": round((delivered_src_bytes * 8.0) / (dur * 1_000_000.0), 4) if dur > 0 else 0.0,
                        }
                        resp = _CTRL_STATS_TAG + json.dumps(summary).encode("utf-8")
                        _raw_send((s, resp, addr))
                        # Give client time to receive ACK or finish cleanly
                        first_data_ts = first_data_ts  # keep
                        if data == _CTRL_STOP_TAG + b"FINAL":
                            raise StopIteration
                        continue

                    dec = decode_packet(data, verify_tag=verify_tag)
                    if dec is None:
                        bad_tag_pkts += 1
                        continue
                    hdr, body = dec

                    if hdr.msg_type == MsgType.DATA:
                        if first_data_ts is None:
                            first_data_ts = now
                        primary_addr = primary_addr or addr
                        direct_src_pkts += 1
                        subflow_rx_cnt[cid] = subflow_rx_cnt.get(cid, 0) + 1
                        subflow_first_seen.setdefault(cid, now)
                        if len(body) >= 6:
                            bid, s_idx, _k = struct.unpack_from("!IBB", body, 0)
                            key = (bid, s_idx)
                            user_len = len(body) - 6
                            if key not in seen_direct_src:
                                seen_direct_src.add(key)
                                direct_src_bytes += user_len
                            if key not in seen_delivered:
                                seen_delivered.add(key)
                                delivered_src_bytes += user_len
                        # Feed FEC decoder (may emit newly recovered packets from previously received parity)
                        rec = fec_decoder.push_source_shard(body, now=now)
                        for _bid, _si, u_bytes in rec:
                            rkey = (_bid, _si)
                            if rkey not in seen_delivered:
                                seen_delivered.add(rkey)
                                delivered_src_bytes += len(u_bytes)

                    elif hdr.msg_type == MsgType.FEC_PARITY:
                        par_pkts += 1
                        subflow_rx_cnt[cid] = subflow_rx_cnt.get(cid, 0) + 1
                        rec = fec_decoder.push_parity_shard(body, now=now)
                        for _bid, _si, u_bytes in rec:
                            rkey = (_bid, _si)
                            if rkey not in seen_delivered:
                                seen_delivered.add(rkey)
                                delivered_src_bytes += len(u_bytes)

                    elif hdr.msg_type == MsgType.PROBE_PING:
                        probe_pkts += 1
                        # Echo payload (contains client send timestamp & subflow id) immediately via delay_q
                        pong = encode_packet(
                            MsgType.PROBE_PONG,
                            body,
                            seq=hdr.seq,
                            anti_corrupt_tag=False,
                            pad_len=0,
                        )
                        delay_q.enqueue((s, pong, addr), now=now)

                    elif hdr.msg_type == MsgType.P2P_PUNCH_REQ:
                        # Respond to direct-peer calibration ping
                        try:
                            info = json.loads(body.decode("utf-8"))
                            ack_body = json.dumps({
                                "r": info.get("r", "direct"),
                                "p": peer_id,
                                "c": info.get("c", cid),
                                "e": info.get("t", 0.0),
                            }, separators=(",", ":")).encode("utf-8")
                            ack = encode_packet(MsgType.P2P_PUNCH_ACK, ack_body, seq=hdr.seq, pad_len=0)
                            delay_q.enqueue((s, ack, addr), now=now)
                        except Exception:
                            pass

                    elif hdr.msg_type == MsgType.SWITCH_PREPARE:
                        ack = encode_packet(MsgType.SWITCH_ACK, body, seq=hdr.seq, pad_len=0)
                        delay_q.enqueue((s, ack, addr), now=now)

            # Periodic TWCC_FB (every 50ms) back to client over primary channel
            if primary_addr is not None and (now - last_fb_ts) >= 0.050:
                last_fb_ts = now
                fb_obj = {
                    "src_ok": len(seen_direct_src),
                    "fec_rec": fec_decoder.recovered_packets,
                    "sf_rx": {str(k): v for k, v in subflow_rx_cnt.items()},
                }
                fb_pkt = encode_packet(
                    MsgType.TWCC_FB,
                    json.dumps(fb_obj, separators=(",", ":")).encode("utf-8"),
                    anti_corrupt_tag=False,
                    pad_len=0,
                )
                delay_q.enqueue((primary_sock, fb_pkt, primary_addr), now=now)

    except StopIteration:
        pass
    finally:
        delay_q.stop()
        for s in socks:
            try:
                s.close()
            except OSError:
                pass

    dur = max(0.001, (last_rx_ts - first_data_ts)) if first_data_ts is not None else 0.0
    report = {
        "role": "hysteria-server",
        "ok": True,
        "bind": f"{bind_ip}:{port_base}..{port_base + len(socks) - 1}",
        "total_ports": len(socks),
        "extra_owd_ms": extra_owd_ms,
        "direct_src_pkts": len(seen_direct_src),
        "direct_src_bytes": direct_src_bytes,
        "fec_par_pkts": par_pkts,
        "fec_recovered_pkts": fec_decoder.recovered_packets,
        "total_delivered_pkts": len(seen_delivered),
        "delivered_user_bytes": delivered_src_bytes,
        "bad_tag_pkts": bad_tag_pkts,
        "rx_duration_sec": round(dur, 4),
        "rx_goodput_mbps": round((delivered_src_bytes * 8.0) / (dur * 1_000_000.0), 4) if dur > 0 else 0.0,
    }
    if punch_report_dict is not None:
        report["punch_report"] = punch_report_dict
    _write_json(output_path, report)
    return report


def run_hysteria_client(
    *,
    peer_ip: str = "127.0.0.1",
    peer_port_base: int = 39000,
    local_ip: str = "0.0.0.0",
    local_port_base: int = 39100,
    k_active: int = 8,
    s_warm: int = 2,
    extra_spare_ports: int = 6,
    sig_url: Optional[str] = None,
    room: str = "hn-room",
    peer_id: str = "client",
    target_mbps: float = 15.0,
    per_subflow_cap_mbps: float = 3.8,
    duration_sec: float = 45.0,
    payload_bytes: int = 1200,
    t_hop_sec: float = 15.0,
    cooldown_sec: float = 240.0,
    fec_level_fixed: Optional[int] = None,
    max_fec_level: int = 3,
    anti_corrupt_tag: bool = True,
    pad_len_override: Optional[int] = None,
    qos_cfg: Optional[QoSConfig] = None,
    output_path: Optional[str] = None,
    physical_rtt_ms: Optional[float] = None,
) -> Dict[str, Any]:
    qos = QoSSimulator(qos_cfg if qos_cfg is not None else QoSConfig())
    punch_report_dict: Optional[Dict[str, Any]] = None

    sf_socks: Dict[int, socket.socket] = {}
    sock_to_sfid: Dict[socket.socket, int] = {}
    all_socks: List[socket.socket] = []

    scheduler = SubflowScheduler(
        per_subflow_cap_mbps=per_subflow_cap_mbps,
        delta_rtt_max_ms=4.0,
        t_hop_sec=t_hop_sec,
        cooldown_sec=cooldown_sec,
        hard_blackhole_silence_sec=0.400,
        hard_blackhole_loss=0.45,
        seed=qos.cfg.seed,
    )

    if sig_url:
        total_ch = k_active + s_warm
        channels, prep = run_nat4_two_phase_punch(
            sig_url=sig_url,
            room=room,
            peer_id=peer_id,
            total_channels=total_ch,
            bind_ip=local_ip,
        )
        punch_report_dict = prep.__dict__
        if not channels:
            report = {
                "role": "hysteria-client",
                "ok": False,
                "error": "nat4_punch_failed",
                "punch_report": punch_report_dict,
            }
            _write_json(output_path, report)
            return report
        actual_k = min(k_active, max(1, len(channels) - min(s_warm, max(0, len(channels) - 1))))
        for idx, ch in enumerate(channels):
            ch.sock.setblocking(False)
            sf_socks[idx] = ch.sock
            sock_to_sfid[ch.sock] = idx
            all_socks.append(ch.sock)
            state = SubflowState.ACTIVE if idx < actual_k else SubflowState.STANDBY
            sf = SubflowInfo(
                subflow_id=idx,
                local_addr=ch.local_addr,
                remote_addr=ch.remote_addr,
                state=state,
                rtt_ms=max(1.0, ch.rtt_ms),
                base_rtt_ms=max(1.0, ch.rtt_ms),
                max_mbps=per_subflow_cap_mbps,
            )
            scheduler.add_subflow(sf, stagger_index=idx)
    else:
        total_ports = k_active + s_warm + extra_spare_ports
        socks = _bind_direct_sockets(local_ip, local_port_base, total_ports)
        all_socks = socks
        for idx, s in enumerate(socks):
            laddr = s.getsockname()
            raddr = (peer_ip, peer_port_base + idx)
            sf_socks[idx] = s
            sock_to_sfid[s] = idx
            state = SubflowState.ACTIVE if idx < k_active else SubflowState.STANDBY
            sf = SubflowInfo(
                subflow_id=idx,
                local_addr=laddr,
                remote_addr=raddr,
                state=state,
                rtt_ms=max(1.0, qos.cfg.extra_owd_ms * 2.0) if qos.cfg.extra_owd_ms > 0 else 10.0,
                base_rtt_ms=max(1.0, qos.cfg.extra_owd_ms * 2.0) if qos.cfg.extra_owd_ms > 0 else 10.0,
                max_mbps=per_subflow_cap_mbps,
            )
            scheduler.add_subflow(sf, stagger_index=idx)

    def _raw_send(item: Tuple[int, bytes]) -> None:
        sfid, data = item
        sf = scheduler.subflows.get(sfid)
        s = sf_socks.get(sfid)
        if sf is None or s is None:
            return
        try:
            s.sendto(data, sf.remote_addr)
        except OSError:
            pass

    delay_q = DelayedPacketQueue(qos.cfg.extra_owd_ms, _raw_send)
    delay_q.start()

    # Initial FEC controller & encoder
    init_lvl = fec_level_fixed if fec_level_fixed is not None else (
        2 if qos.cfg.base_loss_rate >= 0.05 else (1 if qos.cfg.base_loss_rate >= 0.02 else 0)
    )
    init_lvl = min(init_lvl, max_fec_level)
    fec_ctrl = AdaptiveFecController(initial_level=init_lvl)
    cur_fec = fec_ctrl.current
    fec_enc = FecEncoder(k=cur_fec.k, m=cur_fec.m)
    rate_ctrl = HybridRateController(target_mbps=target_mbps)

    stop_rx = threading.Event()
    in_calib = True
    calib_rtts: List[float] = []
    rtt_samples: List[float] = []
    server_stats: Dict[str, Any] = {}
    rx_lock = threading.Lock()
    sf_probe_acked: Dict[int, int] = {}
    sf_probe_sent: Dict[int, int] = {}
    latest_twcc: Dict[str, Any] = {}

    def _rx_loop() -> None:
        while not stop_rx.is_set():
            try:
                rd, _, _ = select.select(all_socks, [], [], 0.02)
            except OSError:
                break
            for s in rd:
                sfid = sock_to_sfid[s]
                while True:
                    try:
                        data, _ = s.recvfrom(8192)
                    except (BlockingIOError, OSError):
                        break

                    if data.startswith(_CTRL_STATS_TAG):
                        try:
                            with rx_lock:
                                server_stats.update(json.loads(data[len(_CTRL_STATS_TAG):].decode("utf-8")))
                        except Exception:
                            pass
                        continue

                    dec = decode_packet(data, verify_tag=False)
                    if dec is None:
                        continue
                    hdr, body = dec
                    if hdr.msg_type == MsgType.PROBE_PONG and len(body) >= 12:
                        orig_sfid, send_ns = struct.unpack_from("!IQ", body, 0)
                        rtt = max(0.05, (time.perf_counter_ns() - send_ns) / 1_000_000.0)
                        now = time.monotonic()
                        with rx_lock:
                            if in_calib:
                                calib_rtts.append(rtt)
                            else:
                                rtt_samples.append(rtt)
                            sf_probe_acked[orig_sfid] = sf_probe_acked.get(orig_sfid, 0) + 1
                            scheduler.record_probe_ack(orig_sfid, rtt, now=now)
                    elif hdr.msg_type == MsgType.TWCC_FB:
                        try:
                            info = json.loads(body.decode("utf-8"))
                            with rx_lock:
                                latest_twcc.clear()
                                latest_twcc.update(info)
                        except Exception:
                            pass

    rx_thread = threading.Thread(target=_rx_loop, name="hn-rx", daemon=True)
    rx_thread.start()

    sent_src_pkts = 0
    sent_src_bytes = 0
    sent_par_pkts = 0
    offered_bytes = 0
    wire_sent_bytes = 0

    payload_buf = os.urandom(payload_bytes)
    frame_gen = _gen_frame_burst_schedule(target_mbps, payload_bytes)
    # Initial pacer rate accounts for FEC redundancy + framing header (~28B)
    init_overhead = (1.0 + cur_fec.redundancy) * ((payload_bytes + 32) / payload_bytes)
    pacer = GCRAPacer(target_mbps * init_overhead, burst_packets=2, ref_packet_bytes=payload_bytes + 32)

    def _emit_wire(sf: SubflowInfo, pkt: bytes, now: float) -> None:
        nonlocal offered_bytes, wire_sent_bytes
        offered_bytes += len(pkt)
        ok, _ = qos.filter_packet(sf.five_tuple, len(pkt), now=now)
        if ok:
            wire_sent_bytes += len(pkt)
            delay_q.enqueue((sf.subflow_id, pkt), now=now)

    with enable_high_res_timer():
        # Calibrate physical RTT using probes on active subflows
        actives = scheduler.active_subflows()
        if actives:
            probe_sf = actives[0]
            for i in range(8):
                body = struct.pack("!IQ", probe_sf.subflow_id, time.perf_counter_ns())
                pkt = encode_packet(MsgType.PROBE_PING, body, seq=i, anti_corrupt_tag=False, pad_len=0)
                delay_q.enqueue((probe_sf.subflow_id, pkt))
                time.sleep(0.05)
            time.sleep(0.15)
        in_calib = False

        if physical_rtt_ms is None:
            if calib_rtts:
                physical_rtt_ms = min(calib_rtts)
            elif qos.cfg.extra_owd_ms > 0:
                physical_rtt_ms = qos.cfg.extra_owd_ms * 2.0
            else:
                physical_rtt_ms = 1.0

        # Initialize all subflows' base_rtt_ms & last_rx_at right before load begins
        qos.reset()
        t_start = time.monotonic()
        t_end = t_start + duration_sec
        with rx_lock:
            for sf in scheduler.subflows.values():
                sf.base_rtt_ms = physical_rtt_ms
                sf.rtt_ms = physical_rtt_ms
                sf.last_rx_at = t_start
                sf.next_hop_at = scheduler._schedule_next_hop(t_start, sf.subflow_id) if sf.state == SubflowState.ACTIVE else float("inf")

        last_probe_ts = t_start
        last_maint_ts = t_start
        last_adapt_ts = t_start
        probe_seq = 0
        seq_num = 0
        prev_sf_sent: Dict[int, int] = {}
        prev_sf_acked: Dict[int, int] = {}
        prev_src_sent_win = 0
        prev_src_ok_win = 0
        prev_fec_rec_win = 0

        sent_history: deque[Tuple[float, int]] = deque(maxlen=64)
        last_hist_ts = 0.0
        while True:
            now = time.monotonic()
            if now >= t_end:
                break
            if (now - last_hist_ts) >= 0.010:
                last_hist_ts = now
                sent_history.append((now, sent_src_pkts))

            # Periodic subflow health probes (every 40ms across active + warm standbys, NEVER on COOLDOWN!)
            if (now - last_probe_ts) >= 0.040:
                last_probe_ts = now
                with rx_lock:
                    probe_targets = [
                        sf for sf in scheduler.subflows.values()
                        if sf.allow_keepalive()
                    ]
                for sf in probe_targets:
                    body = struct.pack("!IQ", sf.subflow_id, time.perf_counter_ns())
                    pkt = encode_packet(MsgType.PROBE_PING, body, seq=probe_seq, anti_corrupt_tag=False, pad_len=0)
                    probe_seq += 1
                    sf_probe_sent[sf.subflow_id] = sf_probe_sent.get(sf.subflow_id, 0) + 1
                    _emit_wire(sf, pkt, now)

            # Maintenance: MBB proactive hopping + hard blackhole silence detection (every 25ms)
            if (now - last_maint_ts) >= 0.025:
                last_maint_ts = now
                with rx_lock:
                    # Evaluate per-subflow probe loss in statistically robust >=12-probe windows (~480ms)
                    # subtracting up to 1 in-flight probe (at 40ms spacing, RTT ~30-50ms) to avoid false cuts.
                    for sf in list(scheduler.active_subflows()):
                        s_now = sf_probe_sent.get(sf.subflow_id, 0)
                        a_now = sf_probe_acked.get(sf.subflow_id, 0)
                        ds = s_now - prev_sf_sent.get(sf.subflow_id, 0)
                        da = a_now - prev_sf_acked.get(sf.subflow_id, 0)
                        if ds >= 12:
                            prev_sf_sent[sf.subflow_id] = s_now
                            prev_sf_acked[sf.subflow_id] = a_now
                            in_flight_est = min(1, max(0, int(round((sf.rtt_ms / 1000.0) / 0.040))))
                            eff_ds = max(1, ds - in_flight_est)
                            loss_est = max(0.0, 1.0 - (da / eff_ds))
                            scheduler.record_feedback(sf.subflow_id, loss_est, now=now)
                    scheduler.maintenance_tick(now=now)

            # Adaptive FEC & Hybrid CC update (every 200ms)
            if (now - last_adapt_ts) >= 0.200:
                last_adapt_ts = now
                if fec_level_fixed is None:
                    with rx_lock:
                        src_ok_tot = int(latest_twcc.get("src_ok", 0))
                        fec_rec_tot = int(latest_twcc.get("fec_rec", 0))
                    # Compare against lagged sent_src_pkts (subtract RTT + 60ms in-flight window!)
                    lag_sec = max(0.080, (physical_rtt_ms / 1000.0) + 0.060)
                    settled_sent = 0
                    for hts, hcnt in sent_history:
                        if hts <= (now - lag_sec):
                            settled_sent = hcnt
                        else:
                            break
                    d_sent = settled_sent - prev_src_sent_win
                    d_ok = src_ok_tot - prev_src_ok_win
                    if d_sent >= 40 and src_ok_tot > 0 and d_ok >= 0:
                        prev_src_sent_win = settled_sent
                        prev_src_ok_win = src_ok_tot
                        prev_fec_rec_win = fec_rec_tot
                        est_loss = max(0.0, min(0.95, 1.0 - (d_ok / d_sent)))
                        new_lvl = fec_ctrl.update(est_loss, burst_len=qos.cfg.burst_len, now=now)
                        if new_lvl.level > max_fec_level:
                            new_lvl = FEC_LEVELS[max_fec_level]
                        if new_lvl.k != fec_enc.k or new_lvl.m != fec_enc.m:
                            # Flush partial block before switching FEC params
                            for pshard in fec_enc.flush():
                                ppkt = encode_packet(
                                    MsgType.FEC_PARITY,
                                    pshard.payload,
                                    seq=seq_num,
                                    fec_w=pshard.block_id & 0x0F,
                                    fec_idx=pshard.index & 0x0F,
                                    anti_corrupt_tag=anti_corrupt_tag,
                                    pad_len=pad_len_override if pad_len_override is not None else 0,
                                )
                                seq_num += 1
                                with rx_lock:
                                    psf = scheduler.pick_subflow(len(ppkt), now=now)
                                if psf is not None:
                                    sent_par_pkts += 1
                                    _emit_wire(psf, ppkt, now)
                            fec_enc.set_params(new_lvl.k, new_lvl.m)
                            cur_fec = new_lvl
                # Update Hybrid Brutal + OWD rate controller (pure loss d_q < 2ms NEVER cuts rate!)
                with rx_lock:
                    cur_owd = min((sf.rtt_ms * 0.5 for sf in scheduler.active_subflows()), default=physical_rtt_ms * 0.5)
                target_net = rate_ctrl.update(cur_owd, loss_rate=fec_ctrl.ewma_loss, now=now)
                overhead_factor = (1.0 + fec_enc.m / fec_enc.k) * ((payload_bytes + 32) / payload_bytes)
                # Keep aggregate pacing capped below (K_active * per_subflow_cap_mbps)
                n_act = max(1, len(scheduler.active_subflows()))
                max_agg_wire = n_act * per_subflow_cap_mbps
                pacer.set_rate_mbps(min(target_net * overhead_factor, max_agg_wire))

            # Generate & pace next source packet (plus immediate parity burst when block completes)
            plen, _ = next(frame_gen)
            src_shard, par_shards = fec_enc.push_source(payload_buf[:plen])
            spkt = encode_packet(
                MsgType.DATA,
                src_shard.payload,
                seq=seq_num,
                fec_w=src_shard.block_id & 0x0F,
                fec_idx=src_shard.index & 0x0F,
                anti_corrupt_tag=anti_corrupt_tag,
                pad_len=pad_len_override if pad_len_override is not None else 0,
            )
            seq_num += 1

            pacer.pace(len(spkt))
            now = time.monotonic()
            with rx_lock:
                sf = scheduler.pick_subflow(len(spkt), now=now)
            if sf is not None:
                sent_src_pkts += 1
                sent_src_bytes += plen
                _emit_wire(sf, spkt, now)

            for pshard in par_shards:
                ppkt = encode_packet(
                    MsgType.FEC_PARITY,
                    pshard.payload,
                    seq=seq_num,
                    fec_w=pshard.block_id & 0x0F,
                    fec_idx=pshard.index & 0x0F,
                    anti_corrupt_tag=anti_corrupt_tag,
                    pad_len=pad_len_override if pad_len_override is not None else 0,
                )
                seq_num += 1
                pacer.pace(len(ppkt))
                now = time.monotonic()
                with rx_lock:
                    psf = scheduler.pick_subflow(len(ppkt), now=now)
                if psf is not None:
                    sent_par_pkts += 1
                    _emit_wire(psf, ppkt, now)

        # Flush remaining FEC block
        for pshard in fec_enc.flush():
            ppkt = encode_packet(
                MsgType.FEC_PARITY,
                pshard.payload,
                seq=seq_num,
                fec_w=pshard.block_id & 0x0F,
                fec_idx=pshard.index & 0x0F,
                anti_corrupt_tag=anti_corrupt_tag,
                pad_len=pad_len_override if pad_len_override is not None else 0,
            )
            seq_num += 1
            with rx_lock:
                psf = scheduler.pick_subflow(len(ppkt), now=time.monotonic())
            if psf is not None:
                sent_par_pkts += 1
                _emit_wire(psf, ppkt, time.monotonic())

        elapsed = max(0.001, time.monotonic() - t_start)

        # Allow in-flight packets & pongs to arrive, then request final stats from server
        time.sleep(max(0.20, qos.cfg.extra_owd_ms * 0.004))
        ctrl_sfid = 0
        for _ in range(15):
            if server_stats:
                break
            _raw_send((ctrl_sfid, _CTRL_STOP_TAG))
            time.sleep(0.10)
        _raw_send((ctrl_sfid, _CTRL_STOP_TAG + b"FINAL"))

    stop_rx.set()
    rx_thread.join(timeout=1.0)
    delay_q.stop()
    for s in all_socks:
        try:
            s.close()
        except OSError:
            pass

    qos_report = qos.export_report()
    sched_sum = scheduler.summary()

    direct_rx_pkts = int(server_stats.get("direct_src_pkts", 0))
    fec_rec_pkts = int(server_stats.get("fec_recovered_pkts", 0))
    delivered_pkts = int(server_stats.get("total_delivered_pkts", direct_rx_pkts + fec_rec_pkts))
    delivered_bytes = int(server_stats.get("delivered_user_bytes", delivered_pkts * payload_bytes))

    pre_fec_loss = max(0.0, 1.0 - (direct_rx_pkts / sent_src_pkts)) if sent_src_pkts > 0 else 0.0
    post_fec_loss = max(0.0, 1.0 - (delivered_pkts / sent_src_pkts)) if sent_src_pkts > 0 else 0.0
    net_goodput_mbps = (delivered_bytes * 8.0) / (elapsed * 1_000_000.0)
    offered_mbps = (offered_bytes * 8.0) / (elapsed * 1_000_000.0)
    wire_sent_mbps = (wire_sent_bytes * 8.0) / (elapsed * 1_000_000.0)

    p50 = _percentile(rtt_samples, 50)
    p95 = _percentile(rtt_samples, 95)
    p99 = _percentile(rtt_samples, 99)
    rtt_ratio_pct = (p50 / physical_rtt_ms * 100.0) if physical_rtt_ms and physical_rtt_ms > 0 else 0.0

    bh_switch_ms = [
        e["switch_latency_ms"] for e in sched_sum["switch_events"]
        if e["reason"] in ("HARD_BLACKHOLE", "PROACTIVE_EVICT")
    ]

    report: Dict[str, Any] = {
        "role": "hysteria-client",
        "ok": True,
        "mode": "hysterianet_multi_5tuple",
        "target_mbps": target_mbps,
        "k_active": k_active,
        "s_warm": s_warm,
        "per_subflow_cap_mbps": per_subflow_cap_mbps,
        "t_hop_sec": t_hop_sec,
        "duration_sec": round(elapsed, 4),
        "sent_src_pkts": sent_src_pkts,
        "sent_src_bytes": sent_src_bytes,
        "sent_par_pkts": sent_par_pkts,
        "direct_rx_src_pkts": direct_rx_pkts,
        "fec_recovered_pkts": fec_rec_pkts,
        "total_delivered_pkts": delivered_pkts,
        "delivered_user_bytes": delivered_bytes,
        "offered_mbps": round(offered_mbps, 4),
        "wire_sent_mbps": round(wire_sent_mbps, 4),
        "net_goodput_mbps": round(net_goodput_mbps, 4),
        "pre_fec_loss_rate": round(pre_fec_loss, 6),
        "post_fec_loss_rate": round(post_fec_loss, 6),
        "fec_level_final": fec_enc.k and f"({fec_enc.k},{fec_enc.m})",
        "fec_switches": fec_ctrl.switches,
        "max_single_tuple_mbps": qos_report["summary"]["max_single_tuple_mbps"],
        "proactive_hops": sched_sum["proactive_hops"],
        "failover_switches": sched_sum["failover_switches"],
        "blackhole_switch_ms": bh_switch_ms,
        "switch_events": sched_sum["switch_events"],
        "physical_rtt_ms": round(physical_rtt_ms, 3),
        "rtt_samples_count": len(rtt_samples),
        "rtt_p50_ms": p50,
        "rtt_p95_ms": p95,
        "rtt_p99_ms": p99,
        "rtt_ratio_pct": round(rtt_ratio_pct, 2),
        "within_125pct_rtt": rtt_ratio_pct <= 125.0 if rtt_samples else False,
        "cc_mode_final": rate_ctrl.mode.value,
        "cc_drain_events": rate_ctrl.drain_events,
        "cc_backoff_events": rate_ctrl.backoff_events,
        "server_stats": server_stats,
        "qos_report": qos_report,
    }
    if punch_report_dict is not None:
        report["punch_report"] = punch_report_dict
    _write_json(output_path, report)
    return report


# ---------------------------------------------------------------------------
# Dual-Process Loopback 50+ Mbps Stress Runner
# ---------------------------------------------------------------------------

def run_stress_50m(args: argparse.Namespace) -> Dict[str, Any]:
    """Launch separate server & client subprocesses on loopback (zero GIL contention!)."""
    port_base = int(args.port_base)
    local_port_base = port_base + 100
    k_active = int(args.k_active)
    s_warm = int(args.s_warm)
    extra_spare = int(args.extra_spare_ports)
    total_ports = k_active + s_warm + extra_spare
    extra_owd_ms = float(args.extra_owd_ms)

    srv_out = args.server_output or str(Path(args.output or "stress_50m.json").with_suffix(".server.json"))
    cli_out = args.output or "stress_50m.json"

    srv_cmd = [
        sys.executable, "-m", "hysterianet.engine", "hysteria-server",
        "--bind-ip", "127.0.0.1",
        "--port-base", str(port_base),
        "--total-ports", str(total_ports),
        "--extra-owd-ms", str(extra_owd_ms),
        "--idle-timeout", str(max(8.0, float(args.duration) + 5.0)),
        "--output", srv_out,
    ]
    env = os.environ.copy()
    src_dir = str(Path(__file__).resolve().parent.parent)
    env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

    srv_proc = subprocess.Popen(srv_cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.35)

    try:
        cli_cmd = [
            sys.executable, "-m", "hysterianet.engine", "hysteria-client",
            "--direct-peer", f"127.0.0.1:{port_base}",
            "--local-ip", "127.0.0.1",
            "--local-port-base", str(local_port_base),
            "--k-active", str(k_active),
            "--s-warm", str(s_warm),
            "--extra-spare-ports", str(extra_spare),
            "--target-mbps", str(args.target_mbps),
            "--per-subflow-cap-mbps", str(args.per_subflow_cap_mbps),
            "--duration", str(args.duration),
            "--payload-bytes", str(args.payload_bytes),
            "--t-hop-sec", str(args.t_hop_sec),
            "--block-threshold-mbps", str(args.block_threshold_mbps),
            "--blocked-drop-rate", str(args.blocked_drop_rate),
            "--cooldown-sec", str(args.cooldown_sec),
            "--base-loss-rate", str(args.base_loss_rate),
            "--burst-prob", str(args.burst_prob),
            "--burst-len", str(args.burst_len),
            "--extra-owd-ms", str(extra_owd_ms),
            "--output", cli_out,
        ]
        if args.blackhole_at_sec is not None:
            cli_cmd += ["--blackhole-at-sec", str(args.blackhole_at_sec), "--blackhole-dur-sec", str(args.blackhole_dur_sec)]
        if args.fec_level is not None:
            cli_cmd += ["--fec-level", str(args.fec_level)]
        if args.max_fec_level is not None:
            cli_cmd += ["--max-fec-level", str(args.max_fec_level)]
        if args.seed is not None:
            cli_cmd += ["--seed", str(args.seed)]

        cli_res = subprocess.run(cli_cmd, env=env, capture_output=True, text=True, timeout=max(30, int(args.duration) + 30))
        if cli_res.returncode != 0:
            raise RuntimeError(f"hysteria-client failed: {cli_res.stderr or cli_res.stdout}")
    finally:
        try:
            srv_proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            srv_proc.kill()
            srv_proc.wait(timeout=2.0)

    report = json.loads(Path(cli_out).read_text(encoding="utf-8"))
    report["mode"] = "stress_50m_dual_process_loopback"
    report["target_achieved_50m"] = report.get("net_goodput_mbps", 0.0) >= 50.0
    report["all_tuples_below_5m"] = report.get("max_single_tuple_mbps", 99.0) < float(args.block_threshold_mbps)
    _write_json(cli_out, report)
    return report


# ---------------------------------------------------------------------------
# CLI Argument Parser
# ---------------------------------------------------------------------------

def _add_qos_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--no-qos", action="store_true")
    p.add_argument("--block-threshold-mbps", type=float, default=5.0)
    p.add_argument("--blocked-drop-rate", type=float, default=0.80)
    p.add_argument("--cooldown-sec", type=float, default=60.0)
    p.add_argument("--no-renew-on-traffic", action="store_true")
    p.add_argument("--base-loss-rate", type=float, default=0.0)
    p.add_argument("--burst-prob", type=float, default=0.0)
    p.add_argument("--burst-len", type=float, default=1.0)
    p.add_argument("--extra-owd-ms", type=float, default=0.0)
    p.add_argument("--blackhole-at-sec", type=float, default=None)
    p.add_argument("--blackhole-dur-sec", type=float, default=0.0)
    p.add_argument("--blackhole-drop-rate", type=float, default=0.80)
    p.add_argument("--blackhole-tuple-index", type=int, default=0)
    p.add_argument("--seed", type=int, default=None)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hysterianet", description="HysteriaNet P2P anti-QoS engine CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    # baseline-server
    bs = sub.add_parser("baseline-server")
    bs.add_argument("--bind-ip", default="0.0.0.0")
    bs.add_argument("--port", type=int, default=38000)
    bs.add_argument("--extra-owd-ms", type=float, default=0.0)
    bs.add_argument("--idle-timeout", type=float, default=10.0)
    bs.add_argument("--max-duration", type=float, default=None)
    bs.add_argument("--output", default=None)

    # baseline-client
    bc = sub.add_parser("baseline-client")
    bc.add_argument("--peer", required=True, help="target host:port")
    bc.add_argument("--local-ip", default="0.0.0.0")
    bc.add_argument("--local-port", type=int, default=38100)
    bc.add_argument("--target-mbps", type=float, default=15.0)
    bc.add_argument("--duration", type=float, default=30.0)
    bc.add_argument("--payload-bytes", type=int, default=1200)
    bc.add_argument("--physical-rtt-ms", type=float, default=None)
    bc.add_argument("--output", default=None)
    _add_qos_args(bc)

    # hysteria-server
    hs = sub.add_parser("hysteria-server")
    hs.add_argument("--bind-ip", default="0.0.0.0")
    hs.add_argument("--port-base", type=int, default=39000)
    hs.add_argument("--total-ports", type=int, default=16)
    hs.add_argument("--sig-url", default=None)
    hs.add_argument("--room", default="hn-room")
    hs.add_argument("--peer-id", default="server")
    hs.add_argument("--extra-owd-ms", type=float, default=0.0)
    hs.add_argument("--idle-timeout", type=float, default=12.0)
    hs.add_argument("--max-duration", type=float, default=None)
    hs.add_argument("--no-verify-tag", action="store_true")
    hs.add_argument("--output", default=None)

    # hysteria-client
    hc = sub.add_parser("hysteria-client")
    hc.add_argument("--direct-peer", default=None, help="override ip:port_base (ZeroTier/loopback)")
    hc.add_argument("--sig-url", default=None)
    hc.add_argument("--room", default="hn-room")
    hc.add_argument("--peer-id", default="client")
    hc.add_argument("--local-ip", default="0.0.0.0")
    hc.add_argument("--local-port-base", type=int, default=39100)
    hc.add_argument("--k-active", type=int, default=8)
    hc.add_argument("--s-warm", type=int, default=2)
    hc.add_argument("--extra-spare-ports", type=int, default=6)
    hc.add_argument("--target-mbps", type=float, default=15.0)
    hc.add_argument("--per-subflow-cap-mbps", type=float, default=3.8)
    hc.add_argument("--duration", type=float, default=45.0)
    hc.add_argument("--payload-bytes", type=int, default=1200)
    hc.add_argument("--t-hop-sec", type=float, default=15.0)
    hc.add_argument("--fec-level", type=int, default=None)
    hc.add_argument("--max-fec-level", type=int, default=3)
    hc.add_argument("--no-tag", action="store_true")
    hc.add_argument("--physical-rtt-ms", type=float, default=None)
    hc.add_argument("--output", default=None)
    _add_qos_args(hc)

    # stress-50m
    st = sub.add_parser("stress-50m")
    st.add_argument("--port-base", type=int, default=40000)
    st.add_argument("--k-active", type=int, default=20)
    st.add_argument("--s-warm", type=int, default=3)
    st.add_argument("--extra-spare-ports", type=int, default=8)
    st.add_argument("--target-mbps", type=float, default=52.0)
    st.add_argument("--per-subflow-cap-mbps", type=float, default=3.95)
    st.add_argument("--duration", type=float, default=15.0)
    st.add_argument("--payload-bytes", type=int, default=1200)
    st.add_argument("--t-hop-sec", type=float, default=90.0)
    st.add_argument("--fec-level", type=int, default=None)
    st.add_argument("--max-fec-level", type=int, default=2)
    st.add_argument("--output", default="results/stress_50m.json")
    st.add_argument("--server-output", default=None)
    _add_qos_args(st)
    # Sensible defaults for 50 Mbps simulated 30ms RTT stress test
    st.set_defaults(extra_owd_ms=15.0, base_loss_rate=0.10, blackhole_at_sec=5.0, blackhole_dur_sec=5.0)

    # punch-only
    po = sub.add_parser("punch-only")
    po.add_argument("--sig-url", default=DEFAULT_SIG_URL)
    po.add_argument("--room", default="hn-punch-diag")
    po.add_argument("--peer-id", required=True)
    po.add_argument("--k-active", type=int, default=8)
    po.add_argument("--s-warm", type=int, default=2)
    po.add_argument("--pool-size", type=int, default=64)
    po.add_argument("--max-pps", type=int, default=500)
    po.add_argument("--phase1-timeout", type=float, default=12.0)
    po.add_argument("--phase2-timeout", type=float, default=8.0)
    po.add_argument("--wait-peer-timeout", type=float, default=30.0)
    po.add_argument("--bind-ip", default="0.0.0.0")
    po.add_argument("--output", default=None)

    return ap


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.cmd == "baseline-server":
        rep = run_baseline_server(
            bind_ip=args.bind_ip,
            port=args.port,
            idle_timeout_sec=args.idle_timeout,
            extra_owd_ms=args.extra_owd_ms,
            output_path=args.output,
            max_duration_sec=args.max_duration,
        )
        print(json.dumps(rep, ensure_ascii=False))
        return 0

    if args.cmd == "baseline-client":
        pip, pport = _parse_host_port(args.peer)
        rep = run_baseline_client(
            peer_ip=pip,
            peer_port=pport,
            local_ip=args.local_ip,
            local_port=args.local_port,
            target_mbps=args.target_mbps,
            duration_sec=args.duration,
            payload_bytes=args.payload_bytes,
            qos_cfg=_make_qos_config(args),
            output_path=args.output,
            physical_rtt_ms=args.physical_rtt_ms,
        )
        print(json.dumps(rep, ensure_ascii=False))
        return 0

    if args.cmd == "hysteria-server":
        rep = run_hysteria_server(
            bind_ip=args.bind_ip,
            port_base=args.port_base,
            total_ports=args.total_ports,
            sig_url=args.sig_url,
            room=args.room,
            peer_id=args.peer_id,
            extra_owd_ms=args.extra_owd_ms,
            idle_timeout_sec=args.idle_timeout,
            output_path=args.output,
            max_duration_sec=args.max_duration,
            verify_tag=not args.no_verify_tag,
        )
        print(json.dumps(rep, ensure_ascii=False))
        return 0 if rep.get("ok", True) else 1

    if args.cmd == "hysteria-client":
        pip, pbase = ("127.0.0.1", 39000)
        if args.direct_peer:
            pip, pbase = _parse_host_port(args.direct_peer)
        elif not args.sig_url:
            ap.error("hysteria-client requires either --direct-peer or --sig-url")
        rep = run_hysteria_client(
            peer_ip=pip,
            peer_port_base=pbase,
            local_ip=args.local_ip,
            local_port_base=args.local_port_base,
            k_active=args.k_active,
            s_warm=args.s_warm,
            extra_spare_ports=args.extra_spare_ports,
            sig_url=None if args.direct_peer else args.sig_url,
            room=args.room,
            peer_id=args.peer_id,
            target_mbps=args.target_mbps,
            per_subflow_cap_mbps=args.per_subflow_cap_mbps,
            duration_sec=args.duration,
            payload_bytes=args.payload_bytes,
            t_hop_sec=args.t_hop_sec,
            cooldown_sec=240.0,
            fec_level_fixed=args.fec_level,
            max_fec_level=args.max_fec_level,
            anti_corrupt_tag=not args.no_tag,
            qos_cfg=_make_qos_config(args),
            output_path=args.output,
            physical_rtt_ms=args.physical_rtt_ms,
        )
        print(json.dumps(rep, ensure_ascii=False))
        return 0 if rep.get("ok", True) else 1

    if args.cmd == "stress-50m":
        rep = run_stress_50m(args)
        print(json.dumps(rep, ensure_ascii=False))
        return 0

    if args.cmd == "punch-only":
        channels, prep = run_nat4_two_phase_punch(
            sig_url=args.sig_url,
            room=args.room,
            peer_id=args.peer_id,
            total_channels=args.k_active + args.s_warm,
            pool_size=args.pool_size,
            max_pps=args.max_pps,
            phase1_timeout_sec=args.phase1_timeout,
            phase2_timeout_sec=args.phase2_timeout,
            wait_peer_timeout_sec=args.wait_peer_timeout,
            bind_ip=args.bind_ip,
        )
        per_ch = [
            {
                "channel_id": ch.channel_id,
                "local": f"{ch.local_addr[0]}:{ch.local_addr[1]}",
                "remote": f"{ch.remote_addr[0]}:{ch.remote_addr[1]}",
                "rtt_ms": round(ch.rtt_ms, 3),
                "is_primary": ch.is_primary,
            }
            for ch in channels
        ]
        for ch in channels:
            try:
                ch.sock.close()
            except OSError:
                pass
        out = {
            "role": "punch-only",
            "ok": prep.ok,
            "mode": prep.mode,
            "phase1_ok": prep.phase1_ok,
            "phase1_ms": prep.phase1_ms,
            "phase2_ok": prep.phase2_ok,
            "phase2_ms": prep.phase2_ms,
            "phase2_vps_bytes": prep.phase2_vps_bytes,
            "channels_established": prep.channels_established,
            "primary_rtt_ms": prep.primary_rtt_ms,
            "channels": per_ch,
            "nat_profile": prep.nat_profile,
            "peer_info": prep.peer_info,
            "vps_stats_before": prep.vps_stats_before,
            "vps_stats_after": prep.vps_stats_after,
            "diagnostics": prep.diagnostics,
        }
        _write_json(args.output, out)
        print(json.dumps(out, ensure_ascii=False))
        return 0 if prep.ok else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
