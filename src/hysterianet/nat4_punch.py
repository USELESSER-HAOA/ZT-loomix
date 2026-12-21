"""STUN NAT4 stride probing, zero-relay HTTP signaling client,
and two-phase NAT4-to-NAT4 UDP hole punching (with zero-VPS P2P fission).

Aligned with:
  - Signaling endpoint: http://<VPS_PUBLIC_IP>/hysteria-sig
    * GET  /sync
    * POST /register {room, peer_id, nat_type, pub_ip, mapped_ports, stride, candidates, ts_ms}
    * POST /punch    {room, peer_id, rtt_ms, window, mode}
    * GET  /stats
    * POST /reset_stats
  - Public IPv4 STUN servers (12+ diverse origins, deduplicated by IPv4):
    * stun.chat.bilibili.com:3478, stun.miwifi.com:3478,
      stun.hot-chilli.net:3478, stun.cloudflare.com:3478,
      stun.l.google.com:19302, stun1.l.google.com:19302,
      stun2.l.google.com:19302, stun.nextcloud.com:443,
      stun.sipgate.net:3478, stun.voip.blackberry.com:3478,
      stun.freeswitch.org:3478, stun.stunprotocol.org:3478
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import random
import select
import socket
import statistics
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .pacer import enable_high_res_timer
from .protocol import MsgType, decode_packet, encode_packet

DEFAULT_STUN_SERVERS: Tuple[Tuple[str, int], ...] = (
    ("stun.chat.bilibili.com", 3478),
    ("stun.miwifi.com", 3478),
    ("stun.hot-chilli.net", 3478),
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
    ("stun1.l.google.com", 19302),
    ("stun2.l.google.com", 19302),
    ("stun.nextcloud.com", 443),
    ("stun.sipgate.net", 3478),
    ("stun.voip.blackberry.com", 3478),
    ("stun.freeswitch.org", 3478),
    ("stun.stunprotocol.org", 3478),
)

DEFAULT_SIG_URL = os.environ.get("LOOMIX_SIG_URL", "http://<VPS_PUBLIC_IP>/loomix-sig")

_STUN_MAGIC_COOKIE = 0x2112A442
_STUN_BINDING_REQUEST = 0x0001
_STUN_BINDING_RESPONSE = 0x0101
_STUN_ATTR_MAPPED_ADDR = 0x0001
_STUN_ATTR_XOR_MAPPED_ADDR = 0x0020


# ---------------------------------------------------------------------------
# Minimal RFC 5389 STUN client (pure stdlib)
# ---------------------------------------------------------------------------

def _build_stun_request(tx_id: bytes) -> bytes:
    return struct.pack("!HHI12s", _STUN_BINDING_REQUEST, 0, _STUN_MAGIC_COOKIE, tx_id)


def _parse_stun_response(data: bytes, tx_id: bytes) -> Optional[Tuple[str, int]]:
    if len(data) < 20:
        return None
    msg_type, msg_len, cookie, resp_tx = struct.unpack_from("!HHI12s", data, 0)
    if msg_type != _STUN_BINDING_RESPONSE or cookie != _STUN_MAGIC_COOKIE or resp_tx != tx_id:
        return None

    offset = 20
    end = min(len(data), 20 + msg_len)
    mapped: Optional[Tuple[str, int]] = None
    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack_from("!HH", data, offset)
        offset += 4
        if offset + attr_len > end:
            break
        val = data[offset:offset + attr_len]
        if attr_type == _STUN_ATTR_XOR_MAPPED_ADDR and attr_len >= 8:
            family = val[1]
            if family == 0x01:  # IPv4
                xport = struct.unpack_from("!H", val, 2)[0]
                port = xport ^ (_STUN_MAGIC_COOKIE >> 16)
                xip = struct.unpack_from("!I", val, 4)[0]
                ip_int = xip ^ _STUN_MAGIC_COOKIE
                ip_str = socket.inet_ntoa(struct.pack("!I", ip_int))
                return (ip_str, port)
        elif attr_type == _STUN_ATTR_MAPPED_ADDR and attr_len >= 8:
            family = val[1]
            if family == 0x01:
                port = struct.unpack_from("!H", val, 2)[0]
                ip_str = socket.inet_ntoa(val[4:8])
                mapped = (ip_str, port)
        offset += attr_len
        if attr_len % 4:
            offset += 4 - (attr_len % 4)
    return mapped


def stun_query_once(
    sock: socket.socket,
    server: Tuple[str, int],
    timeout_sec: float = 1.5,
) -> Optional[Tuple[str, int]]:
    """Send one RFC 5389 Binding Request over `sock` and return (pub_ip, pub_port) or None."""
    try:
        host, port = server
        addr_info = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
        if not addr_info:
            return None
        dst = addr_info[0][4]
    except OSError:
        return None

    tx_id = os.urandom(12)
    req = _build_stun_request(tx_id)
    prev_timeout = sock.gettimeout()
    try:
        sock.settimeout(timeout_sec)
        for _ in range(2):
            try:
                sock.sendto(req, dst)
                deadline = time.monotonic() + timeout_sec
                while time.monotonic() < deadline:
                    rem = max(0.05, deadline - time.monotonic())
                    sock.settimeout(rem)
                    data, _ = sock.recvfrom(2048)
                    res = _parse_stun_response(data, tx_id)
                    if res is not None:
                        return res
            except (socket.timeout, ConnectionResetError, OSError):
                continue
        return None
    finally:
        sock.settimeout(prev_timeout)


def _resolve_unique_stun_servers(
    stun_servers: Tuple[Tuple[str, int], ...] = DEFAULT_STUN_SERVERS,
    timeout_sec: float = 1.0,
) -> List[Tuple[str, str, int]]:
    """Concurrently resolve STUN hostnames to IPv4 and deduplicate by distinct IPv4 address.

    Returns list of (hostname, ipv4_str, port).
    """
    if not stun_servers:
        return []

    def _resolve_one(srv: Tuple[str, int]) -> Tuple[Tuple[str, int], List[str]]:
        host, port = srv
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
            ips: List[str] = []
            for info in infos:
                ip = info[4][0]
                if ip not in ips:
                    ips.append(ip)
            return (srv, ips)
        except OSError:
            return (srv, [])

    max_workers = min(16, max(1, len(stun_servers)))
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
    ordered_results: Dict[int, Tuple[Tuple[str, int], List[str]]] = {}
    try:
        fut_to_idx = {pool.submit(_resolve_one, srv): idx for idx, srv in enumerate(stun_servers)}
        done, _ = concurrent.futures.wait(
            fut_to_idx.keys(),
            timeout=max(1.0, float(timeout_sec) + 0.5),
        )
        for fut in done:
            try:
                ordered_results[fut_to_idx[fut]] = fut.result()
            except Exception:
                pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    dedup: List[Tuple[str, str, int]] = []
    seen_ips: set[str] = set()
    for idx in range(len(stun_servers)):
        item = ordered_results.get(idx)
        if not item:
            continue
        (host, port), ips = item
        for ip in ips:
            if ip not in seen_ips:
                seen_ips.add(ip)
                dedup.append((host, ip, port))
                break
    return dedup


def _stun_probe_concurrent_single_socket(
    sock: socket.socket,
    resolved: List[Tuple[str, str, int]],
    timeout_sec: float = 1.0,
) -> List[Dict[str, Any]]:
    """Probe all resolved distinct-IP STUN servers concurrently over ONE local UDP socket."""
    if not resolved:
        return []

    local_port = sock.getsockname()[1]
    prev_blocking = sock.getblocking()
    prev_timeout = sock.gettimeout()
    sock.setblocking(False)

    tx_to_srv: Dict[bytes, Tuple[str, str, int]] = {}
    sent_ts: Dict[bytes, float] = {}
    replies: Dict[bytes, Dict[str, Any]] = {}
    tx_order: List[bytes] = []

    try:
        t0 = time.monotonic()
        for host, ip, port in resolved:
            tx_id = os.urandom(12)
            req = _build_stun_request(tx_id)
            tx_to_srv[tx_id] = (host, ip, port)
            tx_order.append(tx_id)
            sent_ts[tx_id] = time.monotonic()
            try:
                sock.sendto(req, (ip, port))
            except OSError:
                pass

        retry_at = t0 + min(0.45, max(0.20, timeout_sec * 0.40))
        retried = False
        deadline = t0 + max(0.2, float(timeout_sec))

        while len(replies) < len(tx_order):
            now = time.monotonic()
            if now >= deadline:
                break
            if not retried and now >= retry_at:
                retried = True
                for tx_id in tx_order:
                    if tx_id in replies:
                        continue
                    host, ip, port = tx_to_srv[tx_id]
                    try:
                        sock.sendto(_build_stun_request(tx_id), (ip, port))
                    except OSError:
                        pass

            wait = min(0.05, max(0.005, deadline - now))
            try:
                rd, _, _ = select.select([sock], [], [], wait)
            except (OSError, ValueError):
                break
            if not rd:
                continue
            while True:
                try:
                    data, _ = sock.recvfrom(2048)
                except (BlockingIOError, ConnectionResetError, OSError):
                    break
                if len(data) < 20:
                    continue
                msg_type, _, cookie, resp_tx = struct.unpack_from("!HHI12s", data, 0)
                if msg_type != _STUN_BINDING_RESPONSE or cookie != _STUN_MAGIC_COOKIE:
                    continue
                if resp_tx not in tx_to_srv or resp_tx in replies:
                    continue
                parsed = _parse_stun_response(data, resp_tx)
                if parsed is not None:
                    pub_ip, pub_port = parsed
                    host, ip, port = tx_to_srv[resp_tx]
                    rtt_ms = max(0.0, (time.monotonic() - sent_ts[resp_tx]) * 1000.0)
                    replies[resp_tx] = {
                        "server": f"{host}:{port}",
                        "server_ip": ip,
                        "server_port": port,
                        "local_port": local_port,
                        "pub_ip": pub_ip,
                        "pub_port": pub_port,
                        "rtt_ms": round(rtt_ms, 2),
                        "ok": True,
                    }

        out: List[Dict[str, Any]] = []
        for tx_id in tx_order:
            if tx_id in replies:
                out.append(replies[tx_id])
            else:
                host, ip, port = tx_to_srv[tx_id]
                out.append({
                    "server": f"{host}:{port}",
                    "server_ip": ip,
                    "server_port": port,
                    "local_port": local_port,
                    "ok": False,
                })
        return out
    finally:
        sock.setblocking(prev_blocking)
        if prev_blocking:
            sock.settimeout(prev_timeout)


def _stun_query_ip_once(
    sock: socket.socket,
    ip: str,
    port: int,
    timeout_sec: float = 1.0,
) -> Optional[Tuple[str, int, float]]:
    """Send RFC 5389 Binding Request directly to an already-resolved IPv4 address."""
    tx_id = os.urandom(12)
    req = _build_stun_request(tx_id)
    prev_timeout = sock.gettimeout()
    try:
        t0 = time.monotonic()
        deadline = t0 + max(0.2, float(timeout_sec))
        for _ in range(2):
            if time.monotonic() >= deadline:
                break
            try:
                sock.sendto(req, (ip, port))
                attempt_deadline = min(deadline, time.monotonic() + max(0.25, timeout_sec * 0.55))
                while time.monotonic() < attempt_deadline:
                    rem = max(0.02, attempt_deadline - time.monotonic())
                    sock.settimeout(rem)
                    data, _ = sock.recvfrom(2048)
                    res = _parse_stun_response(data, tx_id)
                    if res is not None:
                        rtt_ms = max(0.0, (time.monotonic() - t0) * 1000.0)
                        return (res[0], res[1], rtt_ms)
            except (socket.timeout, ConnectionResetError, OSError):
                continue
        return None
    finally:
        sock.settimeout(prev_timeout)


def _calc_stride_stats(ports: List[int]) -> Tuple[int, int]:
    """Return (median_stride, iqr) from a sequence of mapped ports."""
    diffs = [ports[i] - ports[i - 1] for i in range(1, len(ports)) if ports[i] != ports[i - 1]]
    if not diffs:
        return (0, 0)
    med = int(round(statistics.median(diffs)))
    sd = sorted(diffs)
    iqr = sd[(3 * len(sd)) // 4] - sd[len(sd) // 4]
    return (med, iqr)


def classify_cgnat_allocation(
    stun_servers: Tuple[Tuple[str, int], ...] = DEFAULT_STUN_SERVERS,
    seq_sockets: int = 8,
    timeout_sec: float = 1.0,
    bind_ip: str = "0.0.0.0",
) -> Dict[str, Any]:
    """Run 12+ diverse-IP STUN CGNAT allocation forensics.

    (a) Probe all reachable distinct-IPv4 STUN servers concurrently from ONE local socket
        to detect EIM vs APDM and destination-IP hash bucket count/distribution.
    (b) Probe the fastest reachable STUN IP sequentially from `seq_sockets` newly created
        local sockets to measure intra-bucket stride Δp and round-robin vs fixed bucket.
    """
    t_start = time.monotonic()
    resolved = _resolve_unique_stun_servers(stun_servers=stun_servers, timeout_sec=timeout_sec)

    # (a) Single local socket -> all distinct STUN IPs concurrently
    same_socket_mappings: List[Dict[str, Any]] = []
    s0 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s0.bind((bind_ip, 0))
        same_socket_mappings = _stun_probe_concurrent_single_socket(
            s0,
            resolved,
            timeout_sec=timeout_sec,
        )
    finally:
        s0.close()

    same_ok = [m for m in same_socket_mappings if m.get("ok")]
    distinct_stun_ips = sorted({str(m["server_ip"]) for m in same_ok})

    # (b) Sequential newly created local sockets -> fastest reachable STUN IP
    seq_socket_mappings: List[Dict[str, Any]] = []
    fastest: Optional[Dict[str, Any]] = None
    if same_ok:
        fastest = min(same_ok, key=lambda m: float(m.get("rtt_ms", 9999.0)))
        f_ip = str(fastest["server_ip"])
        f_port = int(fastest["server_port"])
        f_srv = str(fastest["server"])
        for i in range(max(0, int(seq_sockets))):
            sx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sx.bind((bind_ip, 0))
                lport = sx.getsockname()[1]
                res = _stun_query_ip_once(sx, f_ip, f_port, timeout_sec=timeout_sec)
                if res is not None:
                    pub_ip, pub_port, rtt_ms = res
                    seq_socket_mappings.append({
                        "seq_index": i,
                        "local_port": lport,
                        "server": f_srv,
                        "server_ip": f_ip,
                        "server_port": f_port,
                        "pub_ip": pub_ip,
                        "pub_port": pub_port,
                        "rtt_ms": round(rtt_ms, 2),
                        "ok": True,
                    })
                else:
                    seq_socket_mappings.append({
                        "seq_index": i,
                        "local_port": lport,
                        "server": f_srv,
                        "server_ip": f_ip,
                        "server_port": f_port,
                        "ok": False,
                    })
            finally:
                sx.close()

    seq_ok = [m for m in seq_socket_mappings if m.get("ok")]
    all_ok = same_ok + seq_ok
    pub_ips = sorted({str(m["pub_ip"]) for m in all_ok if m.get("pub_ip")})
    same_ports = [int(m["pub_port"]) for m in same_ok]
    seq_ports = [int(m["pub_port"]) for m in seq_ok]
    all_ports = same_ports + seq_ports

    clusters = _cluster_ports(all_ports, gap=128)
    port_to_bucket: Dict[int, int] = {}
    for b_idx, cl in enumerate(clusters):
        for p in cl:
            port_to_bucket[p] = b_idx

    buckets: List[Dict[str, Any]] = []
    linear_bucket_strides: List[int] = []
    for b_idx, cl in enumerate(clusters):
        same_hits = [m for m in same_ok if port_to_bucket.get(int(m["pub_port"])) == b_idx]
        seq_hits = [m for m in seq_ok if port_to_bucket.get(int(m["pub_port"])) == b_idx]
        seq_cl_ports = [int(m["pub_port"]) for m in seq_hits]
        b_stride, b_iqr = _calc_stride_stats(seq_cl_ports if len(seq_cl_ports) >= 2 else cl)
        if len(cl) >= 2 and 1 <= abs(b_stride) <= 64 and b_iqr <= 8:
            linear_bucket_strides.append(b_stride)
        buckets.append({
            "bucket_id": b_idx,
            "port_min": min(cl),
            "port_max": max(cl),
            "ports": cl,
            "stride": b_stride,
            "stride_iqr": b_iqr,
            "same_socket_hits": len(same_hits),
            "seq_socket_hits": len(seq_hits),
            "servers": sorted({str(m["server"]) for m in same_hits + seq_hits}),
        })

    # Determine sequential allocation mode (fixed bucket vs round-robin across buckets)
    seq_bucket_trace = [port_to_bucket[p] for p in seq_ports if p in port_to_bucket]
    if len(seq_ports) < 2:
        seq_allocation_mode = "insufficient_data"
    elif len(set(seq_ports)) == 1:
        seq_allocation_mode = "fixed_port"
    elif len(set(seq_bucket_trace)) >= 2:
        seq_allocation_mode = "round_robin_buckets"
    else:
        s_stride, s_iqr = _calc_stride_stats(seq_ports)
        if 1 <= abs(s_stride) <= 64 and s_iqr <= 8:
            seq_allocation_mode = "fixed_bucket_linear"
        else:
            seq_allocation_mode = "fixed_bucket_non_linear"

    # Classify overall CGNAT allocation pattern
    overall_stride, overall_iqr = _calc_stride_stats(seq_ports if len(seq_ports) >= 2 else all_ports)
    if not all_ok:
        allocation_pattern = "UNKNOWN"
    elif len(pub_ips) > 1:
        allocation_pattern = "NAT4_IP"
    elif len(same_ok) >= 2 and len(set(same_ports)) == 1:
        allocation_pattern = "EIM"
    elif len(buckets) == 1 and 1 <= abs(overall_stride) <= 64 and overall_iqr <= 8:
        allocation_pattern = "NAT4_L"
    elif len(buckets) >= 2 and linear_bucket_strides:
        allocation_pattern = "NAT4_MULTI_L"
        overall_stride = int(round(statistics.median(linear_bucket_strides)))
        overall_iqr = 0
    elif all_ports and (max(all_ports) - min(all_ports)) <= 512:
        allocation_pattern = "NAT4_PBA"
    else:
        allocation_pattern = "NAT4_R"

    predicted_targets = _build_interleaved_cluster_targets(
        all_ports,
        stride_hint=overall_stride if 1 <= abs(overall_stride) <= 64 else 1,
        window_per_cluster=max(16, 64 // max(1, len(buckets))),
    )

    elapsed = round(time.monotonic() - t_start, 3)
    return {
        "reachable_stun_count": len(same_ok),
        "distinct_stun_ips": distinct_stun_ips,
        "resolved_stun_count": len(resolved),
        "pub_ips": pub_ips,
        "same_socket_mappings": same_socket_mappings,
        "seq_socket_mappings": seq_socket_mappings,
        "bucket_count": len(buckets),
        "allocation_pattern": allocation_pattern,
        "seq_allocation_mode": seq_allocation_mode,
        "stride": overall_stride,
        "stride_iqr": overall_iqr,
        "fastest_stun": (
            {
                "server": fastest["server"],
                "server_ip": fastest["server_ip"],
                "server_port": fastest["server_port"],
                "rtt_ms": fastest["rtt_ms"],
            }
            if fastest is not None
            else None
        ),
        "buckets": buckets,
        "predicted_targets": predicted_targets,
        "probe_elapsed_sec": elapsed,
    }


def _cluster_ports(ports: List[int], gap: int = 128) -> List[List[int]]:
    """Group mapped ports into contiguous clusters (detects dual/multi-bucket linear NAT4)."""
    if not ports:
        return []
    uniq = sorted(set(int(p) for p in ports if 1024 <= int(p) <= 65535))
    if not uniq:
        return []
    clusters: List[List[int]] = [[uniq[0]]]
    for p in uniq[1:]:
        if p - clusters[-1][-1] <= gap:
            clusters[-1].append(p)
        else:
            clusters.append([p])
    return clusters


def _infer_cluster_stride(cluster: List[int], fallback_stride: int = 1) -> int:
    if len(cluster) >= 2:
        diffs = [cluster[i] - cluster[i - 1] for i in range(1, len(cluster)) if cluster[i] != cluster[i - 1]]
        if diffs:
            med = int(round(statistics.median(diffs)))
            if 1 <= abs(med) <= 64:
                return med
    if 1 <= abs(fallback_stride) <= 64:
        return fallback_stride
    return 1


def _build_interleaved_cluster_targets(
    mapped_ports: List[int],
    stride_hint: int,
    window_per_cluster: int,
    extra_candidates: Optional[List[int]] = None,
    rng: Optional[random.Random] = None,
) -> List[int]:
    """Build interleaved port targets covering EVERY observed NAT4 port bucket."""
    clusters = _cluster_ports(mapped_ports, gap=128)
    per_cluster_lists: List[List[int]] = []
    for cl in clusters:
        step = _infer_cluster_stride(cl, fallback_stride=stride_hint)
        anchor = max(cl) if step >= 0 else min(cl)
        c_ports: List[int] = []
        # Include the observed anchor itself + forward stride window (+1..+N) + tight guard (-2..+0)
        for i in range(0, window_per_cluster + 1):
            p = anchor + i * step
            if 1024 <= p <= 65535:
                c_ports.append(p)
        for d in (-1, -2, -3):
            p = anchor + d
            if 1024 <= p <= 65535:
                c_ports.append(p)
        # Also include any gaps inside the cluster itself
        for p in cl:
            if p not in c_ports:
                c_ports.append(p)
        per_cluster_lists.append(c_ports)

    targets: List[int] = []
    seen: set[int] = set()
    # Interleave round-robin across all clusters so every bucket gets hit from packet 1!
    max_len = max((len(x) for x in per_cluster_lists), default=0)
    for i in range(max_len):
        for lst in per_cluster_lists:
            if i < len(lst):
                p = lst[i]
                if p not in seen:
                    seen.add(p)
                    targets.append(p)

    # Append explicit peer candidates only if they don't blow up target focus too much
    if extra_candidates:
        for p in extra_candidates:
            ip_p = int(p)
            if 1024 <= ip_p <= 65535 and ip_p not in seen:
                seen.add(ip_p)
                targets.append(ip_p)

    if not targets and rng is not None:
        while len(targets) < max(64, window_per_cluster):
            rp = rng.randint(10000, 65000)
            if rp not in seen:
                seen.add(rp)
                targets.append(rp)
    return targets


def build_wide_punch_targets(
    cgnat_report: Dict[str, Any] | "NatProfile",
    window_per_cluster: int = 400,
    max_targets: int = 1024,
    *,
    birthday_fill: bool = True,
    seed: Optional[int] = None,
    extra_candidates: Optional[List[int]] = None,
    cluster_gap: int = 128,
) -> List[int]:
    """Build wide interleaved multi-cluster punch targets from a CGNAT report.

    Expands ``[base .. base + window_per_cluster]`` around every discovered CGNAT
    linear bucket/cluster (plus tight ``-3..-1`` guard and observed ports),
    interleaved round-robin across all clusters from packet 1. Optionally fills
    remaining budget up to ``max_targets`` with unique random birthday ports.
    """
    eff_window = max(1, int(window_per_cluster))
    eff_max = max(1, int(max_targets))

    mapped_ports: List[int] = []
    stride_hint = 1
    cluster_specs: List[Tuple[List[int], int]] = []

    if isinstance(cgnat_report, dict):
        stride_raw = cgnat_report.get("stride", 1)
        try:
            s_val = int(stride_raw)
            if 1 <= abs(s_val) <= 64:
                stride_hint = s_val
        except (TypeError, ValueError):
            pass

        buckets = cgnat_report.get("buckets") or []
        for b in buckets:
            if not isinstance(b, dict):
                continue
            b_ports = [int(p) for p in (b.get("ports") or []) if 1024 <= int(p) <= 65535]
            if not b_ports:
                p_min = int(b.get("port_min") or 0)
                p_max = int(b.get("port_max") or 0)
                if 1024 <= p_min <= 65535:
                    b_ports.append(p_min)
                if 1024 <= p_max <= 65535 and p_max != p_min:
                    b_ports.append(p_max)
            if not b_ports:
                continue
            b_stride = stride_hint
            try:
                bs = int(b.get("stride") or 0)
                if 1 <= abs(bs) <= 64:
                    b_stride = bs
            except (TypeError, ValueError):
                pass
            cluster_specs.append((sorted(set(b_ports)), b_stride))
            mapped_ports.extend(b_ports)

        for key in ("same_socket_mappings", "seq_socket_mappings"):
            for m in (cgnat_report.get(key) or []):
                if isinstance(m, dict) and m.get("ok"):
                    try:
                        pp = int(m.get("pub_port", 0))
                        if 1024 <= pp <= 65535:
                            mapped_ports.append(pp)
                    except (TypeError, ValueError):
                        pass

        for p in (cgnat_report.get("mapped_ports") or []):
            try:
                pp = int(p)
                if 1024 <= pp <= 65535:
                    mapped_ports.append(pp)
            except (TypeError, ValueError):
                pass
    else:
        mapped_ports = [int(p) for p in getattr(cgnat_report, "mapped_ports", []) if 1024 <= int(p) <= 65535]
        s_val = int(getattr(cgnat_report, "stride", 1) or 1)
        if 1 <= abs(s_val) <= 64:
            stride_hint = s_val
        raw_clusters = getattr(cgnat_report, "clusters", None) or _cluster_ports(mapped_ports, gap=cluster_gap)
        for cl in raw_clusters:
            cl_ports = [int(p) for p in cl if 1024 <= int(p) <= 65535]
            if cl_ports:
                cluster_specs.append((sorted(set(cl_ports)), _infer_cluster_stride(cl_ports, fallback_stride=stride_hint)))

    if not cluster_specs and mapped_ports:
        for cl in _cluster_ports(mapped_ports, gap=cluster_gap):
            cluster_specs.append((cl, _infer_cluster_stride(cl, fallback_stride=stride_hint)))

    # Build per-cluster forward expansions [base .. base + eff_window] + tight guard
    per_cluster_lists: List[List[int]] = []
    for cl, step in cluster_specs:
        eff_step = step if 1 <= abs(step) <= 64 else 1
        # Use observed cluster edge as base anchor, always expand strictly forward (+1/stride)
        anchor = max(cl) if eff_step >= 0 else min(cl)
        c_ports: List[int] = []
        for i in range(0, eff_window + 1):
            p = anchor + i * eff_step
            if 1024 <= p <= 65535:
                c_ports.append(p)
        # Include tight backward guard & any observed in-cluster ports
        for d in (-1, -2, -3):
            p = anchor + d * (1 if eff_step >= 0 else -1)
            if 1024 <= p <= 65535:
                c_ports.append(p)
        for p in cl:
            if p not in c_ports:
                c_ports.append(p)
        per_cluster_lists.append(c_ports)

    # Interleave round-robin across ALL discovered clusters
    targets: List[int] = []
    seen: set[int] = set()
    max_len = max((len(lst) for lst in per_cluster_lists), default=0)
    for i in range(max_len):
        for lst in per_cluster_lists:
            if i < len(lst):
                p = lst[i]
                if p not in seen:
                    seen.add(p)
                    targets.append(p)
                    if len(targets) >= eff_max:
                        return targets

    # Append explicit peer candidates if budget remains
    if extra_candidates:
        for p in extra_candidates:
            ip_p = int(p)
            if 1024 <= ip_p <= 65535 and ip_p not in seen:
                seen.add(ip_p)
                targets.append(ip_p)
                if len(targets) >= eff_max:
                    return targets

    # Optional birthday padding up to max_targets
    if birthday_fill and len(targets) < eff_max:
        rng = random.Random(seed)
        while len(targets) < eff_max:
            rp = rng.randint(10000, 65000)
            if rp not in seen:
                seen.add(rp)
                targets.append(rp)

    return targets[:eff_max]


def write_targets_file(targets: List[int], path: Optional[str] = None) -> str:
    """Write target ports (one per line) for native ``hysteria_udp punch --targets-file``."""
    clean_ports = [int(p) for p in targets if 1024 <= int(p) <= 65535]
    if path is not None:
        out_path = str(path)
        parent = os.path.dirname(os.path.abspath(out_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
            for p in clean_ports:
                fh.write(f"{p}\n")
        return out_path

    fd, tmp_path = tempfile.mkstemp(prefix="hysteria_punch_", suffix=".targets", text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            for p in clean_ports:
                fh.write(f"{p}\n")
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return tmp_path


def collect_pre_stun_addrs(
    stun_results: Optional[List[Dict[str, Any]]] = None,
    stun_servers: Tuple[Tuple[str, int], ...] = DEFAULT_STUN_SERVERS,
    max_servers: int = 4,
    timeout_sec: float = 1.0,
) -> List[str]:
    """Return up to ``max_servers`` unique ``ip:port`` STUN endpoints for ``--pre-stun``."""
    limit = max(1, min(4, int(max_servers)))
    addrs: List[str] = []
    seen: set[str] = set()

    if stun_results:
        ok_items = [r for r in stun_results if isinstance(r, dict) and r.get("ok") and r.get("server_ip")]
        ok_items.sort(key=lambda r: float(r.get("rtt_ms", 9999.0)))
        for item in ok_items:
            ip = str(item["server_ip"])
            port = int(item.get("server_port", 3478))
            entry = f"{ip}:{port}"
            if entry not in seen:
                seen.add(entry)
                addrs.append(entry)
                if len(addrs) >= limit:
                    return addrs

    if len(addrs) < limit:
        resolved = _resolve_unique_stun_servers(stun_servers=stun_servers, timeout_sec=timeout_sec)
        for _, ip, port in resolved:
            entry = f"{ip}:{port}"
            if entry not in seen:
                seen.add(entry)
                addrs.append(entry)
                if len(addrs) >= limit:
                    break
    return addrs


@dataclass
class NatProfile:
    nat_type: str
    pub_ip: str
    mapped_ports: List[int]
    stride: int
    stride_iqr: int
    port_min: int
    port_max: int
    stun_results: List[Dict[str, Any]] = field(default_factory=list)
    clusters: List[List[int]] = field(default_factory=list)

    def predict_ports(self, count: int = 32, base_port: Optional[int] = None, extra_jitter: int = 4) -> List[int]:
        """Predict next likely external NAT4 mapped ports across ALL linear buckets."""
        if not self.mapped_ports:
            return []
        if base_port is not None:
            ports_seed = [base_port]
        else:
            ports_seed = self.mapped_ports

        if self.nat_type in ("NAT4_L", "NAT4_MULTI_L"):
            cl_cnt = max(1, len(_cluster_ports(ports_seed, gap=128)))
            per_cl = max(8, (count + cl_cnt - 1) // cl_cnt + extra_jitter)
            return _build_interleaved_cluster_targets(
                ports_seed,
                stride_hint=self.stride if self.stride else 1,
                window_per_cluster=per_cl,
            )[: max(count, 1)]
        if self.nat_type == "NAT_EIM":
            seen: set[int] = set()
            out: List[int] = []
            for p in ports_seed:
                if p not in seen:
                    seen.add(p)
                    out.append(p)
            return out[: max(count, 1)]

        # PBA / random: probe near observed ports + cluster windows
        targets = _build_interleaved_cluster_targets(
            ports_seed,
            stride_hint=1,
            window_per_cluster=max(16, count // 2),
        )
        seen = set(targets)
        lo = max(1024, self.port_min - 32)
        hi = min(65535, self.port_max + 256)
        rng = random.Random()
        while len(targets) < count:
            p = rng.randint(lo, hi) if hi > lo else rng.randint(20000, 65000)
            if p not in seen:
                seen.add(p)
                targets.append(p)
        return targets[: max(count, 1)]


def probe_nat_profile(
    stun_servers: Tuple[Tuple[str, int], ...] = DEFAULT_STUN_SERVERS,
    num_sequential_sockets: int = 4,
    timeout_sec: float = 1.2,
    bind_ip: str = "0.0.0.0",
) -> NatProfile:
    """Probe multiple STUN servers across sequential UDP sockets to classify NAT4 & stride Δp."""
    stun_results: List[Dict[str, Any]] = []
    pub_ips: List[str] = []
    seq_ports: List[int] = []
    same_sock_diff_server_ports: List[int] = []
    reachable_servers: List[Tuple[str, int]] = []

    # Step 1: Test one socket against all resolved distinct-IP STUN servers concurrently
    resolved = _resolve_unique_stun_servers(stun_servers=stun_servers, timeout_sec=timeout_sec)
    s0 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s0.bind((bind_ip, 0))
        same_res = _stun_probe_concurrent_single_socket(s0, resolved, timeout_sec=timeout_sec)
        for item in same_res:
            stun_results.append(item)
            if item.get("ok"):
                pub_ips.append(str(item["pub_ip"]))
                same_sock_diff_server_ports.append(int(item["pub_port"]))
                reachable_servers.append((str(item["server_ip"]), int(item["server_port"])))
    finally:
        s0.close()

    if not reachable_servers:
        return NatProfile(
            nat_type="NAT_UNKNOWN",
            pub_ip="",
            mapped_ports=[],
            stride=0,
            stride_iqr=0,
            port_min=0,
            port_max=0,
            stun_results=stun_results,
        )

    # Step 2: Open sequential sockets to measure NAT4 allocation stride Δp on fastest STUN IP
    ok_items = [r for r in stun_results if r.get("ok")]
    fastest_item = min(ok_items, key=lambda r: float(r.get("rtt_ms", 9999.0)))
    probe_ip = str(fastest_item["server_ip"])
    probe_port = int(fastest_item["server_port"])
    probe_srv_label = str(fastest_item["server"])
    for _ in range(num_sequential_sockets):
        sx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sx.bind((bind_ip, 0))
            res = _stun_query_ip_once(sx, probe_ip, probe_port, timeout_sec=timeout_sec)
            if res is not None:
                ip, port, rtt_ms = res
                pub_ips.append(ip)
                seq_ports.append(port)
                stun_results.append({
                    "server": probe_srv_label,
                    "server_ip": probe_ip,
                    "server_port": probe_port,
                    "local_port": sx.getsockname()[1],
                    "pub_ip": ip,
                    "pub_port": port,
                    "rtt_ms": round(rtt_ms, 2),
                    "ok": True,
                    "phase": "stride",
                })
        finally:
            sx.close()

    # Determine dominant public IP
    pub_ip = max(set(pub_ips), key=pub_ips.count) if pub_ips else ""
    all_ports = same_sock_diff_server_ports + seq_ports
    uniq_same_sock = len(set(same_sock_diff_server_ports))

    # Measure diffs from sequential sockets (and same-sock multi-server if only 1 diff)
    diffs: List[int] = []
    if len(same_sock_diff_server_ports) >= 2:
        for i in range(1, len(same_sock_diff_server_ports)):
            diffs.append(same_sock_diff_server_ports[i] - same_sock_diff_server_ports[i - 1])
    if len(seq_ports) >= 2:
        for i in range(1, len(seq_ports)):
            diffs.append(seq_ports[i] - seq_ports[i - 1])

    clusters = _cluster_ports(all_ports, gap=128)
    unique_ips = set(pub_ips)
    if len(unique_ips) > 1:
        nat_type = "NAT4_IP"
        stride = int(statistics.median(diffs)) if diffs else 0
        stride_iqr = 0
    elif len(same_sock_diff_server_ports) >= 2 and uniq_same_sock == 1:
        nat_type = "NAT_EIM"
        stride = 0
        stride_iqr = 0
    else:
        pos_diffs = [d for d in diffs if d != 0]
        if not pos_diffs:
            nat_type = "NAT4_UNKNOWN"
            stride = 0
            stride_iqr = 0
        else:
            stride = int(round(statistics.median(pos_diffs)))
            sorted_d = sorted(pos_diffs)
            q1 = sorted_d[len(sorted_d) // 4]
            q3 = sorted_d[(3 * len(sorted_d)) // 4]
            stride_iqr = q3 - q1
            if 1 <= abs(stride) <= 64 and stride_iqr <= 8:
                nat_type = "NAT4_L"
            elif 2 <= len(clusters) <= 6:
                # Check if multi-bucket round-robin linear NAT4 (e.g. two +1 linear pools!)
                cl_strides: List[int] = []
                cl_linear_ok = True
                multi_port_cl = 0
                for cl in clusters:
                    if len(cl) >= 2:
                        multi_port_cl += 1
                        cd = [cl[i] - cl[i - 1] for i in range(1, len(cl)) if cl[i] != cl[i - 1]]
                        if cd:
                            cm = int(round(statistics.median(cd)))
                            sc = sorted(cd)
                            ciqr = sc[(3 * len(sc)) // 4] - sc[len(sc) // 4]
                            if 1 <= abs(cm) <= 64 and ciqr <= 8:
                                cl_strides.append(cm)
                            else:
                                cl_linear_ok = False
                if multi_port_cl >= 1 and cl_linear_ok and cl_strides:
                    nat_type = "NAT4_MULTI_L"
                    stride = int(round(statistics.median(cl_strides)))
                    stride_iqr = 0
                elif max(all_ports) - min(all_ports) <= 512:
                    nat_type = "NAT4_PBA"
                else:
                    nat_type = "NAT4_R"
            elif max(all_ports) - min(all_ports) <= 512:
                nat_type = "NAT4_PBA"
            else:
                nat_type = "NAT4_R"

    return NatProfile(
        nat_type=nat_type,
        pub_ip=pub_ip,
        mapped_ports=all_ports,
        stride=stride,
        stride_iqr=stride_iqr,
        port_min=min(all_ports) if all_ports else 0,
        port_max=max(all_ports) if all_ports else 0,
        stun_results=stun_results,
        clusters=clusters,
    )


# ---------------------------------------------------------------------------
# Zero-Relay HTTP Signaling Client
# ---------------------------------------------------------------------------

class SignalingClient:
    """Thin HTTP JSON client for http://<VPS_PUBLIC_IP>/hysteria-sig."""

    def __init__(self, base_url: str = DEFAULT_SIG_URL, timeout_sec: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_sec = timeout_sec
        self.bytes_tx = 0
        self.bytes_rx = 0
        # Bypass Windows WPAD/system proxy auto-discovery (~4.6s stall per request!)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _get(self, path: str) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        req = urllib.request.Request(url, method="GET")
        with self._opener.open(req, timeout=self.timeout_sec) as resp:
            raw = resp.read()
            self.bytes_rx += len(raw)
            return json.loads(raw.decode("utf-8"))

    def _post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.bytes_tx += len(body)
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self._opener.open(req, timeout=self.timeout_sec) as resp:
            raw = resp.read()
            self.bytes_rx += len(raw)
            return json.loads(raw.decode("utf-8"))

    def sync(self, samples: int = 3) -> Tuple[float, float]:
        """Cristian min-RTT clock sync. Returns (offset_ms = server_ms - local_ms, min_rtt_ms)."""
        best_rtt = float("inf")
        best_offset = 0.0
        for _ in range(max(1, samples)):
            t1 = time.time() * 1000.0
            data = self._get("/sync")
            t4 = time.time() * 1000.0
            rtt = max(0.0, t4 - t1)
            srv_ms = float(data.get("server_ms", t4))
            if rtt < best_rtt:
                best_rtt = rtt
                best_offset = srv_ms - ((t1 + t4) * 0.5)
        return best_offset, best_rtt

    def register(
        self,
        *,
        room: str,
        peer_id: str,
        nat_type: str,
        pub_ip: str,
        mapped_ports: List[int],
        stride: int,
        candidates: List[int],
        ts_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        return self._post("/register", {
            "room": room,
            "peer_id": peer_id,
            "nat_type": nat_type,
            "pub_ip": pub_ip,
            "mapped_ports": mapped_ports,
            "stride": stride,
            "candidates": candidates,
            "ts_ms": int(time.time() * 1000) if ts_ms is None else int(ts_ms),
        })

    def punch(
        self,
        *,
        room: str,
        peer_id: str,
        rtt_ms: float,
        window: int = 64,
        mode: str = "nat4_birthday",
    ) -> Dict[str, Any]:
        return self._post("/punch", {
            "room": room,
            "peer_id": peer_id,
            "rtt_ms": round(rtt_ms, 2),
            "window": int(window),
            "mode": mode,
        })

    def stats(self) -> Dict[str, Any]:
        return self._get("/stats")

    def reset_stats(self, keep_rooms: bool = False) -> Dict[str, Any]:
        qs = "?keep_rooms=1" if keep_rooms else ""
        return self._post(f"/reset_stats{qs}", {})


# ---------------------------------------------------------------------------
# Direct-Peer & Two-Phase NAT4-to-NAT4 UDP Punching
# ---------------------------------------------------------------------------

@dataclass
class PunchedChannel:
    channel_id: int
    sock: socket.socket
    local_addr: Tuple[str, int]
    remote_addr: Tuple[str, int]
    rtt_ms: float
    is_primary: bool = False


@dataclass
class PunchReport:
    ok: bool
    mode: str
    phase1_ok: bool
    phase1_ms: float
    phase2_ok: bool
    phase2_ms: float
    phase2_vps_bytes: int
    channels_established: int
    primary_rtt_ms: float
    nat_profile: Dict[str, Any]
    peer_info: Dict[str, Any]
    vps_stats_before: Dict[str, Any]
    vps_stats_after: Dict[str, Any]
    diagnostics: List[str] = field(default_factory=list)


def _send_punch_req(sock: socket.socket, dst: Tuple[str, int], room: str, peer_id: str, chan_tag: int) -> None:
    payload = json.dumps({
        "r": room,
        "p": peer_id,
        "c": chan_tag,
        "t": round(time.time() * 1000.0, 3),
    }, separators=(",", ":")).encode("utf-8")
    pkt = encode_packet(MsgType.P2P_PUNCH_REQ, payload, seq=chan_tag)
    try:
        sock.sendto(pkt, dst)
    except OSError:
        pass


def _send_punch_ack(sock: socket.socket, dst: Tuple[str, int], room: str, peer_id: str, chan_tag: int, echo_t: float) -> None:
    payload = json.dumps({
        "r": room,
        "p": peer_id,
        "c": chan_tag,
        "e": echo_t,
    }, separators=(",", ":")).encode("utf-8")
    pkt = encode_packet(MsgType.P2P_PUNCH_ACK, payload, seq=chan_tag)
    try:
        sock.sendto(pkt, dst)
    except OSError:
        pass


def open_direct_channels(
    *,
    role: str,
    local_ip: str,
    local_port_base: int,
    remote_ip: str,
    remote_port_base: int,
    count: int,
    timeout_sec: float = 3.0,
) -> List[PunchedChannel]:
    """Direct-peer mode (--direct-peer <ip:port_base>) for ZeroTier or loopback benchmarks."""
    channels: List[PunchedChannel] = []
    socks: List[socket.socket] = []
    try:
        for i in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
            s.bind((local_ip, local_port_base + i))
            s.setblocking(False)
            socks.append(s)
            remote = (remote_ip, remote_port_base + i)
            rtt_ms = 0.0
            channels.append(PunchedChannel(
                channel_id=i,
                sock=s,
                local_addr=s.getsockname(),
                remote_addr=remote,
                rtt_ms=rtt_ms,
                is_primary=(i == 0),
            ))

        # Quick ping/pong RTT calibration on all channels
        deadline = time.monotonic() + timeout_sec
        acked: set[int] = set()
        if role == "client":
            sent_ts: Dict[int, float] = {}
            while len(acked) < count and time.monotonic() < deadline:
                now = time.monotonic()
                for ch in channels:
                    if ch.channel_id not in acked and (ch.channel_id not in sent_ts or now - sent_ts[ch.channel_id] > 0.25):
                        sent_ts[ch.channel_id] = now
                        _send_punch_req(ch.sock, ch.remote_addr, "direct", "client", ch.channel_id)
                rd, _, _ = select.select(socks, [], [], 0.05)
                for s in rd:
                    try:
                        data, addr = s.recvfrom(2048)
                    except OSError:
                        continue
                    dec = decode_packet(data)
                    if dec is None:
                        continue
                    hdr, body = dec
                    if hdr.msg_type == MsgType.P2P_PUNCH_ACK:
                        try:
                            info = json.loads(body.decode("utf-8"))
                            cid = int(info["c"])
                            echo_t = float(info["e"])
                            rtt = max(0.05, time.time() * 1000.0 - echo_t)
                            channels[cid].rtt_ms = rtt
                            channels[cid].remote_addr = addr
                            acked.add(cid)
                        except Exception:
                            pass
        else:
            # Server waits briefly or is started with its own handshake loop in engine.py
            pass
        return channels
    except Exception:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
        raise


def _bind_pool(count: int, bind_ip: str = "0.0.0.0") -> List[socket.socket]:
    socks: List[socket.socket] = []
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
        s.bind((bind_ip, 0))
        s.setblocking(False)
        socks.append(s)
    return socks


def _get_native_udp_binary() -> Optional[str]:
    """Locate compiled native `hysteria_udp` binary if `native_accel` is available."""
    try:
        from . import native_accel

        fn = getattr(native_accel, "find_native_udp_binary", None)
        if fn is None:
            return None
        path = fn()
        return str(path) if path else None
    except Exception:
        return None


def _run_native_punch_phase1(
    binary: str,
    *,
    peer_ip: str,
    targets: List[int],
    pool_size: int = 256,
    max_pps: int = 2000,
    duration_sec: float = 15.0,
    start_at_ms: int = 0,
    token: str = "",
    bind_ip: str = "0.0.0.0",
    targets_file: Optional[str] = None,
    pre_stun: Optional[List[str]] = None,
) -> Optional[Dict[str, Any]]:
    """Invoke native C `hysteria_udp punch` helper and parse JSON result.

    CLI contract (matches native/hysteria_udp_engine.c):
      hysteria_udp punch --peer-ip <ip> (--targets <p1,p2,...> | --targets-file <path>)
        [--pool-size 256] [--pps 2000] [--duration-sec 15.0]
        [--pre-stun <ip:port[,ip:port...]>]
        [--start-at-ms 0] [--token <hex8>] [--bind-ip 0.0.0.0]

    Returns parsed JSON dict on success, or None if invocation fails / unsupported.
    """
    temp_targets_path: Optional[str] = None
    eff_targets_file = targets_file
    if eff_targets_file is None and len(targets) > 128:
        temp_targets_path = write_targets_file(targets)
        eff_targets_file = temp_targets_path

    cmd = [
        binary,
        "punch",
        "--peer-ip",
        peer_ip,
    ]
    if eff_targets_file:
        cmd.extend(["--targets-file", eff_targets_file])
    else:
        cmd.extend(["--targets", ",".join(str(int(p)) for p in targets)])
    cmd.extend([
        "--pool-size",
        str(int(pool_size)),
        "--pps",
        str(int(max_pps)),
        "--duration-sec",
        f"{max(1.0, float(duration_sec)):.2f}",
        "--bind-ip",
        bind_ip,
    ])
    if pre_stun:
        cleaned_stun = [s.strip() for s in pre_stun if s and ":" in s][:4]
        if cleaned_stun:
            cmd.extend(["--pre-stun", ",".join(cleaned_stun)])
    if start_at_ms > 0:
        cmd.extend(["--start-at-ms", str(int(start_at_ms))])
    if token:
        cmd.extend(["--token", token[:8]])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(5.0, float(duration_sec) + 8.0),
            check=False,
        )
        if proc.returncode != 0:
            return None
        raw = (proc.stdout or "").strip()
        if not raw:
            return None
        # Parse last JSON line or whole stdout JSON document
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return obj
        except ValueError:
            pass
        for line in reversed(raw.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                return json.loads(line)
        return None
    except Exception:
        return None
    finally:
        if temp_targets_path:
            try:
                os.unlink(temp_targets_path)
            except OSError:
                pass


def run_nat4_two_phase_punch(
    *,
    sig_url: str,
    room: str,
    peer_id: str,
    total_channels: int = 10,   # K_active + S_warm (e.g. 8 + 2)
    pool_size: int = 256,       # Birthday-attack socket pool for Phase 1 (up to 512 native, 128 Python)
    max_pps: int = 2000,        # Up to 4000 pps when native C backend is active (500 pps Python fallback)
    window_per_cluster: int = 400,
    max_targets: int = 1024,
    phase1_timeout_sec: float = 12.0,
    phase2_timeout_sec: float = 8.0,
    wait_peer_timeout_sec: float = 30.0,
    stun_servers: Tuple[Tuple[str, int], ...] = DEFAULT_STUN_SERVERS,
    bind_ip: str = "0.0.0.0",
    use_native: bool = True,
) -> Tuple[List[PunchedChannel], PunchReport]:
    """Execute full two-phase NAT4-to-NAT4 UDP hole punching.

    Phase 1: Synchronize at T_punch via VPS signaling, punch primary control flow #0
             using predicted stride window + birthday-attack socket pool (<= 500 pps).
    Phase 2: ZERO-VPS P2P FISSION! Exclusively over channel #0, exchange newly opened
             (total_channels - 1) sockets and predicted external ports, then punch
             directly between peers. VPS traffic during Phase 2 is strictly 0 bytes!
    """
    diags: List[str] = []
    sig = SignalingClient(sig_url)
    vps_before: Dict[str, Any] = {}
    vps_after: Dict[str, Any] = {}

    try:
        vps_before = sig.stats()
    except Exception as exc:
        diags.append(f"stats_before_err:{exc}")

    # 1. Cristian clock sync
    clock_offset_ms, sig_rtt_ms = sig.sync(samples=3)
    diags.append(f"sig_sync: offset={clock_offset_ms:.1f}ms rtt={sig_rtt_ms:.1f}ms")

    # 2. STUN NAT4 profiling
    profile = probe_nat_profile(stun_servers=stun_servers, num_sequential_sockets=4, timeout_sec=1.2, bind_ip=bind_ip)
    diags.append(
        f"stun: nat={profile.nat_type} ip={profile.pub_ip} stride={profile.stride} "
        f"iqr={profile.stride_iqr} ports={profile.mapped_ports}"
    )

    # 3. Allocate Phase 1 birthday-attack socket pool (unless native C backend takes over)
    native_bin = _get_native_udp_binary() if use_native else None
    max_pool = 512 if native_bin else 128
    pool_size = max(16, min(max_pool, pool_size))
    pool = _bind_pool(pool_size, bind_ip=bind_ip) if not native_bin else _bind_pool(min(2, pool_size), bind_ip=bind_ip)
    predicted_candidates = profile.predict_ports(count=pool_size)

    # Anchor pool[0] and pool[1] via STUN right before registering to capture fresh port(s)
    # (critical for dual-bucket / multi-queue linear NAT4!).
    # Also keep ALL cluster anchors from the STUN profile, not just the last 6 ports.
    pool_pub_anchor: List[int] = []
    for cl in (profile.clusters or _cluster_ports(profile.mapped_ports)):
        pool_pub_anchor.extend(cl[-3:])
    if not pool_pub_anchor:
        pool_pub_anchor = list(profile.mapped_ports[-6:])
    try:
        anchor_indices = [0, 1] if pool_size >= 2 and profile.nat_type in ("NAT4_MULTI_L", "NAT4_R") else [0]
        for ai in anchor_indices:
            for srv in stun_servers[:2]:
                res = stun_query_once(pool[ai], srv, timeout_sec=0.8)
                if res is not None:
                    if res[1] not in pool_pub_anchor:
                        pool_pub_anchor.append(res[1])
                    if not profile.pub_ip:
                        profile.pub_ip = res[0]
                    break
            pool[ai].setblocking(False)
    except Exception:
        pass

    # Re-predict candidates including fresh anchor(s) across all clusters
    predicted_candidates = _build_interleaved_cluster_targets(
        pool_pub_anchor,
        stride_hint=profile.stride if profile.stride else 1,
        window_per_cluster=max(16, pool_size // max(1, len(_cluster_ports(pool_pub_anchor)))),
    )

    # 4. Register on VPS signaling server (keep <=16 mapped_ports & <=24 candidates so body << 2048B limit)
    reg = sig.register(
        room=room,
        peer_id=peer_id,
        nat_type=profile.nat_type,
        pub_ip=profile.pub_ip,
        mapped_ports=pool_pub_anchor[-16:],
        stride=profile.stride,
        candidates=predicted_candidates[:24],
    )
    diags.append(f"register: ok={reg.get('ok')} client_ip={reg.get('client_ip')}")

    # 5. Poll /punch until peer is ready
    poll_deadline = time.monotonic() + wait_peer_timeout_sec
    plan: Dict[str, Any] = {}
    while time.monotonic() < poll_deadline:
        plan = sig.punch(
            room=room,
            peer_id=peer_id,
            rtt_ms=sig_rtt_ms,
            window=pool_size,
            mode="nat4_birthday",
        )
        if plan.get("ready"):
            break
        time.sleep(0.35)

    if not plan.get("ready"):
        for s in pool:
            s.close()
        try:
            vps_after = sig.stats()
        except Exception:
            pass
        report = PunchReport(
            ok=False,
            mode="nat4_two_phase",
            phase1_ok=False,
            phase1_ms=0.0,
            phase2_ok=False,
            phase2_ms=0.0,
            phase2_vps_bytes=0,
            channels_established=0,
            primary_rtt_ms=0.0,
            nat_profile={
                "nat_type": profile.nat_type,
                "pub_ip": profile.pub_ip,
                "stride": profile.stride,
                "stride_iqr": profile.stride_iqr,
                "mapped_ports": profile.mapped_ports,
                "stun_results": profile.stun_results,
            },
            peer_info={},
            vps_stats_before=vps_before,
            vps_stats_after=vps_after,
            diagnostics=diags + ["peer_not_ready_timeout"],
        )
        return [], report

    peer = plan.get("peer", {}) or {}
    peer_ip = str(peer.get("pub_ip") or peer.get("client_ip") or "")
    peer_nat_type = str(peer.get("nat_type") or "")
    peer_ports: List[int] = [int(p) for p in (peer.get("mapped_ports") or []) if 1024 <= int(p) <= 65535]
    peer_stride = int(peer.get("stride") or 0)
    peer_candidates: List[int] = [int(p) for p in (peer.get("candidates") or []) if 1024 <= int(p) <= 65535]
    t_punch_ms = float(plan.get("t_punch_ms") or (time.time() * 1000.0 + 150.0))
    seed = int(plan.get("seed") or 12345)
    rng = random.Random(seed)

    # Build wide interleaved cluster-aware target list covering ALL peer port buckets!
    # E.g. if peer has dual-bucket linear NAT4 (5522+ and 31353+), BOTH buckets get
    # interleaved [base .. base+window_per_cluster] coverage from packet 1!
    peer_clusters = _cluster_ports(peer_ports, gap=128)
    n_cl = max(1, len(peer_clusters))
    if native_bin:
        targets = build_wide_punch_targets(
            {
                "mapped_ports": peer_ports,
                "stride": peer_stride if 1 <= abs(peer_stride) <= 64 else 1,
                "buckets": [
                    {
                        "bucket_id": idx,
                        "port_min": min(cl),
                        "port_max": max(cl),
                        "ports": cl,
                        "stride": _infer_cluster_stride(cl, fallback_stride=peer_stride if 1 <= abs(peer_stride) <= 64 else 1),
                    }
                    for idx, cl in enumerate(peer_clusters)
                ],
            },
            window_per_cluster=window_per_cluster,
            max_targets=max_targets,
            birthday_fill=True,
            seed=seed,
            extra_candidates=peer_candidates,
        )
    elif peer_nat_type in ("NAT4_L", "NAT4_MULTI_L") or n_cl >= 2:
        win_per_cl = max(32, pool_size // n_cl + 24)
        targets = _build_interleaved_cluster_targets(
            peer_ports,
            stride_hint=peer_stride if 1 <= abs(peer_stride) <= 64 else 1,
            window_per_cluster=win_per_cl,
            extra_candidates=peer_candidates,
            rng=rng,
        )
    elif peer_nat_type == "NAT_EIM" and peer_ports:
        targets = list(dict.fromkeys(peer_ports + peer_candidates))
    else:
        targets = _build_interleaved_cluster_targets(
            peer_ports,
            stride_hint=peer_stride if 1 <= abs(peer_stride) <= 64 else 1,
            window_per_cluster=max(48, pool_size),
            extra_candidates=peer_candidates,
            rng=rng,
        )
    if not targets:
        targets = [rng.randint(10000, 65000) for _ in range(max(64, pool_size))]
    # Avoid exact gcd phase lock edge case when sweeping (pool_idx, target_idx)
    if len(targets) > 1 and len(targets) == len(pool):
        # Prime-like offset already breaks lock via round_idx; keep list focused!
        pass

    # Wait until synchronized T_punch (using clock_offset_ms)
    now_srv_ms = time.time() * 1000.0 + clock_offset_ms
    wait_ms = t_punch_ms - now_srv_ms
    if 0 < wait_ms < 2000:
        time.sleep(wait_ms / 1000.0)

    # ------------------------------------------------------------------
    # PHASE 1: Punch primary control channel #0
    # Prefer native C11 `hysteria_udp punch` (256..512 sockets / 2,000..4,000 pps
    # with --targets-file and anchored --pre-stun via WSAPoll/poll) when available;
    # otherwise gracefully fall back to Python.
    # ------------------------------------------------------------------
    primary_sock: Optional[socket.socket] = None
    primary_remote: Optional[Tuple[str, int]] = None
    primary_rtt_ms = 0.0
    got_ack = False
    sent_req_to_peer = False
    send_idx = 0
    p1_ms = 0.0
    p1_pps = 0.0
    native_res: Optional[Dict[str, Any]] = None

    if native_bin and peer_ip:
        # Close Python anchor sockets before handing full pool to native binary
        for s in pool:
            try:
                s.close()
            except OSError:
                pass
        pool = []
        tok_hex = f"{zlib.crc32(room.encode('utf-8')) & 0xFFFFFFFF:08x}"
        native_pps = max(1, min(4000, max_pps))
        pre_stun_addrs = collect_pre_stun_addrs(
            stun_results=profile.stun_results,
            stun_servers=stun_servers,
            max_servers=4,
            timeout_sec=1.0,
        )
        targets_file_path = write_targets_file(targets)
        try:
            native_res = _run_native_punch_phase1(
                native_bin,
                peer_ip=peer_ip,
                targets=targets,
                pool_size=pool_size,
                max_pps=native_pps,
                duration_sec=phase1_timeout_sec,
                start_at_ms=0,
                token=tok_hex,
                bind_ip=bind_ip,
                targets_file=targets_file_path,
                pre_stun=pre_stun_addrs,
            )
        finally:
            try:
                os.unlink(targets_file_path)
            except OSError:
                pass
        if native_res is not None:
            p1_ms = float(native_res.get("elapsed_sec", 0.0)) * 1000.0
            p1_pps = float(native_res.get("actual_pps", 0.0))
            send_idx = int(native_res.get("packets_sent", 0))
            anchored_ports = native_res.get("anchored_ports") or []
            pre_stun_count = native_res.get("pre_stun_count", len(pre_stun_addrs))
            if native_res.get("punched"):
                r_ip = str(native_res.get("remote_ip") or peer_ip)
                r_port = int(native_res.get("remote_port") or 0)
                l_port = int(native_res.get("local_port") or 0)
                primary_rtt_ms = float(native_res.get("rtt_ms", 0.0))
                if r_port > 0:
                    primary_remote = (r_ip, r_port)
                    s_nat = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s_nat.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
                    s_nat.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
                    try:
                        s_nat.bind((bind_ip, l_port if l_port > 0 else 0))
                    except OSError:
                        s_nat.bind((bind_ip, 0))
                    s_nat.setblocking(False)
                    primary_sock = s_nat
                    got_ack = True
                    sent_req_to_peer = True
                    diags.append(
                        f"native_punch_ok: pool={native_res.get('pool_size')} "
                        f"targets={len(targets)} pre_stun={pre_stun_count} "
                        f"anchored={len(anchored_ports)} sent={send_idx} pps={p1_pps:.1f} "
                        f"hits={native_res.get('hits')} rtt={primary_rtt_ms:.3f}ms"
                    )
            else:
                diags.append(
                    f"native_punch_miss: pool={native_res.get('pool_size')} "
                    f"targets={len(targets)} pre_stun={pre_stun_count} "
                    f"anchored={len(anchored_ports)} sent={send_idx} pps={p1_pps:.1f} "
                    f"hits={native_res.get('hits')}"
                )
        else:
            # Native subprocess failed to execute -> gracefully fall back to Python
            diags.append("native_punch_fallback_to_python")
            pool = _bind_pool(min(128, pool_size), bind_ip=bind_ip)

    if native_res is None:
        p_len = len(pool)
        t_len = len(targets)
        with enable_high_res_timer():
            p1_start = time.perf_counter()
            p1_deadline = p1_start + phase1_timeout_sec
            min_interval = 1.0 / max(1, min(500, max_pps))
            next_send_at = p1_start

            while True:
                now = time.perf_counter()
                if now >= p1_deadline:
                    break

                if not got_ack and peer_ip and now >= next_send_at:
                    # Pace accurately using perf_counter (never drifts or caps at 64 pps on Win Py3.10!)
                    # Catch up at most 1 packet if slightly delayed, maintaining <= max_pps average
                    next_send_at = max(next_send_at + min_interval, now - min_interval * 0.5)
                    p_idx = send_idx % p_len
                    round_idx = send_idx // p_len
                    # Phase-lock-free matrix sweep: every socket visits every target port!
                    t_idx = (p_idx + round_idx) % t_len
                    s = pool[p_idx]
                    tp = targets[t_idx]
                    _send_punch_req(s, (peer_ip, tp), room, peer_id, 0)
                    send_idx += 1

                # Non-blocking poll when next TX is due soon; tiny 1ms sleep otherwise
                poll_wait = 0.0 if (not got_ack and next_send_at <= time.perf_counter() + 0.0005) else 0.001
                rd, _, _ = select.select(pool, [], [], poll_wait)
                for s in rd:
                    try:
                        data, addr = s.recvfrom(2048)
                    except OSError:
                        continue
                    dec = decode_packet(data)
                    if dec is None:
                        continue
                    hdr, body = dec
                    try:
                        msg = json.loads(body.decode("utf-8"))
                    except Exception:
                        continue
                    if msg.get("r") != room or msg.get("p") == peer_id:
                        continue
                    if hdr.msg_type == MsgType.P2P_PUNCH_REQ:
                        _send_punch_ack(s, addr, room, peer_id, 0, float(msg.get("t", 0.0)))
                        if primary_sock is None:
                            primary_sock = s
                            primary_remote = addr
                            sent_req_to_peer = True
                            _send_punch_req(s, addr, room, peer_id, 0)
                    elif hdr.msg_type == MsgType.P2P_PUNCH_ACK:
                        echo_t = float(msg.get("e", 0.0))
                        if echo_t > 0:
                            primary_rtt_ms = max(0.5, time.time() * 1000.0 - echo_t)
                        primary_sock = s
                        primary_remote = addr
                        got_ack = True
                        _send_punch_req(s, addr, room, peer_id, 0)
                if got_ack and sent_req_to_peer:
                    break
                if got_ack and (time.perf_counter() - p1_start) > 1.0:
                    break

            p1_ms = (time.perf_counter() - p1_start) * 1000.0
            p1_pps = (send_idx / max(0.001, p1_ms / 1000.0))

    # Close unused Phase 1 pool sockets
    for s in pool:
        if s is not primary_sock:
            try:
                s.close()
            except OSError:
                pass

    if primary_sock is None or primary_remote is None:
        diags.append(
            f"phase1_failed: peer={peer_ip} peer_clusters={len(peer_clusters)} "
            f"targets={len(targets)} sent={send_idx} pps={p1_pps:.1f}"
        )
        try:
            vps_after = sig.stats()
        except Exception:
            pass
        report = PunchReport(
            ok=False,
            mode="nat4_two_phase",
            phase1_ok=False,
            phase1_ms=round(p1_ms, 2),
            phase2_ok=False,
            phase2_ms=0.0,
            phase2_vps_bytes=0,
            channels_established=0,
            primary_rtt_ms=0.0,
            nat_profile={
                "nat_type": profile.nat_type,
                "pub_ip": profile.pub_ip,
                "stride": profile.stride,
                "stride_iqr": profile.stride_iqr,
                "mapped_ports": profile.mapped_ports,
                "clusters": profile.clusters,
                "stun_results": profile.stun_results,
            },
            peer_info=peer,
            vps_stats_before=vps_before,
            vps_stats_after=vps_after,
            diagnostics=diags,
        )
        return [], report

    diags.append(
        f"phase1_ok: remote={primary_remote[0]}:{primary_remote[1]} "
        f"rtt={primary_rtt_ms:.2f}ms sent={send_idx} pps={p1_pps:.1f}"
    )
    channels: List[PunchedChannel] = [
        PunchedChannel(
            channel_id=0,
            sock=primary_sock,
            local_addr=primary_sock.getsockname(),
            remote_addr=primary_remote,
            rtt_ms=primary_rtt_ms,
            is_primary=True,
        )
    ]

    # ------------------------------------------------------------------
    # PHASE 2: ZERO-VPS P2P FISSION via channel #0 ONLY (0 B VPS traffic!)
    # ------------------------------------------------------------------
    extra_needed = max(0, total_channels - 1)
    p2_ok = (extra_needed == 0)
    with enable_high_res_timer():
        p2_start = time.perf_counter()
        if extra_needed > 0:
            extra_socks = _bind_pool(extra_needed, bind_ip=bind_ip)
            my_extra_ports = profile.predict_ports(count=extra_needed * 3 + 12)
            fission_msg = json.dumps({
                "kind": "fission",
                "count": extra_needed,
                "ports": my_extra_ports,
                "stride": profile.stride,
                "pub_ip": profile.pub_ip or peer_ip,
            }, separators=(",", ":")).encode("utf-8")
            fission_pkt = encode_packet(MsgType.P2P_PUNCH_REQ, fission_msg, seq=9000)

            peer_fission_ports: List[int] = []
            p2_deadline = p2_start + phase2_timeout_sec
            confirmed: Dict[int, Tuple[Tuple[str, int], float]] = {}
            last_fission_tx = 0.0
            last_probe_tx = 0.0
            probe_round = 0

            while time.perf_counter() < p2_deadline and len(confirmed) < extra_needed:
                now = time.perf_counter()
                if (now - last_fission_tx) >= 0.35:
                    last_fission_tx = now
                    try:
                        primary_sock.sendto(fission_pkt, primary_remote)
                    except OSError:
                        pass

                if (now - last_probe_tx) >= 0.030:
                    last_probe_tx = now
                    base_ports = peer_fission_ports if peer_fission_ports else targets[:max(extra_needed * 3, 24)]
                    bp_len = len(base_ports)
                    for idx, sx in enumerate(extra_socks):
                        if idx in confirmed:
                            continue
                        tp = base_ports[(idx + probe_round) % bp_len]
                        _send_punch_req(sx, (primary_remote[0], int(tp)), room, peer_id, idx + 1)
                    probe_round += 1

                rd, _, _ = select.select([primary_sock] + extra_socks, [], [], 0.005)
                for s in rd:
                    try:
                        data, addr = s.recvfrom(2048)
                    except OSError:
                        continue
                    dec = decode_packet(data)
                    if dec is None:
                        continue
                    hdr, body = dec
                    try:
                        msg = json.loads(body.decode("utf-8"))
                    except Exception:
                        continue
                    if s is primary_sock and msg.get("kind") == "fission":
                        peer_fission_ports = [int(p) for p in (msg.get("ports") or []) if 1024 <= int(p) <= 65535]
                        continue
                    if msg.get("r") != room or msg.get("p") == peer_id:
                        continue
                    cid = int(msg.get("c", -1))
                    if 1 <= cid <= extra_needed:
                        idx = cid - 1
                        if hdr.msg_type == MsgType.P2P_PUNCH_REQ:
                            _send_punch_ack(extra_socks[idx], addr, room, peer_id, cid, float(msg.get("t", 0.0)))
                            if idx not in confirmed:
                                confirmed[idx] = (addr, primary_rtt_ms)
                        elif hdr.msg_type == MsgType.P2P_PUNCH_ACK:
                            echo_t = float(msg.get("e", 0.0))
                            rtt = max(0.5, time.time() * 1000.0 - echo_t) if echo_t > 0 else primary_rtt_ms
                            confirmed[idx] = (addr, rtt)

            for idx, sx in enumerate(extra_socks):
                if idx in confirmed:
                    raddr, rtt = confirmed[idx]
                    channels.append(PunchedChannel(
                        channel_id=idx + 1,
                        sock=sx,
                        local_addr=sx.getsockname(),
                        remote_addr=raddr,
                        rtt_ms=rtt,
                        is_primary=False,
                    ))
                else:
                    try:
                        sx.close()
                    except OSError:
                        pass
            p2_ok = len(confirmed) > 0
            diags.append(f"phase2_fission: {len(confirmed)}/{extra_needed} extra channels punched (0B VPS)")

        p2_ms = (time.perf_counter() - p2_start) * 1000.0

    # Measure final VPS stats (Phase 2 made ZERO HTTP calls to VPS!)
    try:
        vps_after = sig.stats()
    except Exception as exc:
        diags.append(f"stats_after_err:{exc}")

    report = PunchReport(
        ok=len(channels) > 0,
        mode="nat4_two_phase",
        phase1_ok=True,
        phase1_ms=round(p1_ms, 2),
        phase2_ok=p2_ok,
        phase2_ms=round(p2_ms, 2),
        phase2_vps_bytes=0,  # Structurally guaranteed zero HTTP calls in Phase 2
        channels_established=len(channels),
        primary_rtt_ms=round(primary_rtt_ms, 3),
        nat_profile={
            "nat_type": profile.nat_type,
            "pub_ip": profile.pub_ip,
            "stride": profile.stride,
            "stride_iqr": profile.stride_iqr,
            "mapped_ports": profile.mapped_ports,
            "stun_results": profile.stun_results,
        },
        peer_info=peer,
        vps_stats_before=vps_before,
        vps_stats_after=vps_after,
        diagnostics=diags,
    )
    return channels, report
