#!/usr/bin/env python3
"""HysteriaNet zero-relay control-plane signaling server.

Pure Python 3 standard library implementation designed to run behind nginx on
127.0.0.1:44300. Enforces strict structural anti-relay safeguards:
  - Hard request body limit: 2048 bytes (HTTP 413 on excess)
  - Token bucket rate limit: 8192 B/s sustained, 10240 B burst (HTTP 429)
  - Zero data-plane forwarding (data_relay_bytes is always 0)

Endpoints:
  GET  /hysteria-sig/sync
  POST /hysteria-sig/register
  POST /hysteria-sig/punch
  GET  /hysteria-sig/stats
  POST /hysteria-sig/reset_stats[?keep_rooms=1]
"""

from __future__ import annotations

import argparse
from collections import deque
import http.server
import ipaddress
import json
import math
import os
import secrets
import signal
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

DEFAULT_HOST = os.environ.get("SIG_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("SIG_PORT", "44300"))

MAX_BODY_BYTES = 2048
RATE_LIMIT_BPS = 8192.0
BURST_BYTES = 10240.0

MAX_ROOMS = 64
MAX_PEERS_PER_ROOM = 4
ROOM_TTL_SEC = 600.0
MAX_STR_LEN = 64
MAX_LIST_LEN = 16
DEFAULT_RTT_MS = 50.0
DEFAULT_WINDOW = 256
MAX_WINDOW = 1024
PUNCH_GUARD_MS = 120.0
PLAN_REUSE_MARGIN_MS = 30.0
SOCKET_TIMEOUT_SEC = 10.0

PREFIX = "/hysteria-sig"


def _now_ms() -> int:
    return int(time.time() * 1000)


def _now_mono_ms() -> float:
    return round(time.monotonic() * 1000.0, 3)


def _clean_str(value: Any, default: str = "", max_len: int = MAX_STR_LEN) -> str:
    if value is None:
        return default
    text = str(value).strip()
    if len(text) > max_len:
        text = text[:max_len]
    return text


def _clean_ip(value: Any, fallback: str = "") -> str:
    text = _clean_str(value, fallback, 64)
    if not text:
        return fallback
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return fallback


def _clean_int(value: Any, default: int, lo: int, hi: int) -> int:
    try:
        if isinstance(value, bool):
            return default
        iv = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, iv))


def _clean_float(value: Any, default: float, lo: float, hi: float) -> float:
    try:
        if isinstance(value, bool):
            return default
        fv = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(fv):
        return default
    return max(lo, min(hi, fv))


def _clean_ports(value: Any) -> list[int]:
    if not isinstance(value, list):
        return []
    out: list[int] = []
    for item in value[:MAX_LIST_LEN]:
        p = _clean_int(item, -1, 1, 65535)
        if p > 0:
            out.append(p)
    return out


def _clean_candidates(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value[:MAX_LIST_LEN]:
        s = _clean_str(item, "", 64)
        if s:
            out.append(s)
    return out


def _build_predicted_plan(peer: dict[str, Any], window: int) -> dict[str, Any]:
    ports = peer.get("mapped_ports") or []
    stride = _clean_int(peer.get("stride"), 1, -1024, 1024)
    base_port = int(ports[-1]) if ports else 0
    eff_stride = stride if stride != 0 else 1
    if base_port > 0:
        end_raw = base_port + eff_stride * window
        start_port = max(1, min(65535, base_port + eff_stride))
        end_port = max(1, min(65535, end_raw))
    else:
        start_port = 0
        end_port = 0
    return {
        "base_port": base_port,
        "stride": stride,
        "window": window,
        "start_port": start_port,
        "end_port": end_port,
    }


def _peer_public_view(peer: dict[str, Any], include_plan: bool = False, window: int = DEFAULT_WINDOW) -> dict[str, Any]:
    view: dict[str, Any] = {
        "peer_id": peer["peer_id"],
        "client_ip": peer["client_ip"],
        "nat_type": peer["nat_type"],
        "pub_ip": peer["pub_ip"],
        "mapped_ports": list(peer["mapped_ports"]),
        "stride": peer["stride"],
        "candidates": list(peer["candidates"]),
        "ts_ms": peer["ts_ms"],
        "registered_ms": peer["registered_ms"],
        "rtt_ms": peer.get("rtt_ms"),
    }
    if include_plan:
        view["predicted_plan"] = _build_predicted_plan(peer, window)
    return view


class SignalingState:
    """Thread-safe signaling rooms, stats counters, and byte token bucket."""

    def __init__(
        self,
        rate_bps: float = RATE_LIMIT_BPS,
        burst_bytes: float = BURST_BYTES,
        max_body_bytes: int = MAX_BODY_BYTES,
    ) -> None:
        self.lock = threading.RLock()
        self.rate_bps = float(rate_bps)
        self.burst_bytes = float(burst_bytes)
        self.max_body_bytes = int(max_body_bytes)
        self.start_mono = time.monotonic()

        self._tokens = float(burst_bytes)
        self._last_refill = time.monotonic()

        self.rx_bytes = 0
        self.tx_bytes = 0
        self.requests = 0
        self.rejected_413 = 0
        self.rejected_429 = 0
        self.peak_1s_bps = 0.0
        self._events: deque[tuple[float, int]] = deque()

        self.rooms: dict[str, dict[str, Any]] = {}

    def _refill_locked(self, now_mono: float) -> None:
        elapsed = now_mono - self._last_refill
        if elapsed > 0:
            self._tokens = min(self.burst_bytes, self._tokens + elapsed * self.rate_bps)
            self._last_refill = now_mono

    def _prune_events_locked(self, now_mono: float) -> None:
        cutoff = now_mono - 10.0
        while self._events and self._events[0][0] < cutoff:
            self._events.popleft()

    def _evict_expired_rooms_locked(self, now_mono: float) -> None:
        expired = [
            rid
            for rid, rdata in self.rooms.items()
            if now_mono - rdata.get("updated_mono", 0.0) > ROOM_TTL_SEC
        ]
        for rid in expired:
            del self.rooms[rid]

    def try_consume(self, cost_bytes: int) -> tuple[bool, int]:
        """Attempt to consume bytes from the token bucket.

        Returns (allowed, retry_after_ms).
        """
        with self.lock:
            now_mono = time.monotonic()
            self._refill_locked(now_mono)
            cost = float(max(0, cost_bytes))
            if self._tokens >= cost:
                self._tokens -= cost
                return True, 0
            deficit = cost - self._tokens
            wait_s = deficit / self.rate_bps if self.rate_bps > 0 else 1.0
            return False, max(1, int(math.ceil(wait_s * 1000.0)))

    def record_traffic(
        self,
        rx_bytes: int,
        tx_bytes: int,
        *,
        is_413: bool = False,
        is_429: bool = False,
        count_request: bool = True,
    ) -> None:
        with self.lock:
            now_mono = time.monotonic()
            rx = max(0, int(rx_bytes))
            tx = max(0, int(tx_bytes))
            self.rx_bytes += rx
            self.tx_bytes += tx
            if count_request:
                self.requests += 1
            if is_413:
                self.rejected_413 += 1
            if is_429:
                self.rejected_429 += 1

            delta = rx + tx
            if delta > 0:
                self._events.append((now_mono, delta))
            self._prune_events_locked(now_mono)

            cutoff_1s = now_mono - 1.0
            cur_1s = 0
            for ts, b in reversed(self._events):
                if ts < cutoff_1s:
                    break
                cur_1s += b
            if cur_1s > self.peak_1s_bps:
                self.peak_1s_bps = float(cur_1s)

    def stats_snapshot(self) -> dict[str, Any]:
        with self.lock:
            now_mono = time.monotonic()
            self._prune_events_locked(now_mono)
            self._evict_expired_rooms_locked(now_mono)
            total_10s = sum(b for _, b in self._events)
            avg_10s_bps = round(total_10s / 10.0, 2)
            total_bytes = self.rx_bytes + self.tx_bytes
            return {
                "rx_bytes": self.rx_bytes,
                "tx_bytes": self.tx_bytes,
                "total_bytes": total_bytes,
                "peak_1s_bps": round(self.peak_1s_bps, 2),
                "avg_10s_bps": avg_10s_bps,
                "requests": self.requests,
                "data_relay_bytes": 0,
                "rejected_413": self.rejected_413,
                "rejected_429": self.rejected_429,
                "rate_unit": "bytes_per_sec",
                "limit_bps": int(self.rate_bps),
                "burst_bytes": int(self.burst_bytes),
                "max_body_bytes": self.max_body_bytes,
                "rooms": len(self.rooms),
                "uptime_s": round(now_mono - self.start_mono, 2),
            }

    def reset_stats(self, keep_rooms: bool = False) -> dict[str, Any]:
        with self.lock:
            now_mono = time.monotonic()
            self.rx_bytes = 0
            self.tx_bytes = 0
            self.requests = 0
            self.rejected_413 = 0
            self.rejected_429 = 0
            self.peak_1s_bps = 0.0
            self._events.clear()
            self._tokens = self.burst_bytes
            self._last_refill = now_mono
            if keep_rooms:
                self._evict_expired_rooms_locked(now_mono)
            else:
                self.rooms.clear()
            return {
                "ok": True,
                "keep_rooms": bool(keep_rooms),
                "server_ms": _now_ms(),
                "rooms": len(self.rooms),
            }

    def register_peer(self, payload: dict[str, Any], client_ip: str) -> tuple[int, dict[str, Any]]:
        room_id = _clean_str(payload.get("room"), "", MAX_STR_LEN)
        peer_id = _clean_str(payload.get("peer_id"), "", MAX_STR_LEN)
        if not room_id or not peer_id:
            return 400, {"error": "room_and_peer_id_required"}

        with self.lock:
            now_mono = time.monotonic()
            now_ms = _now_ms()
            self._evict_expired_rooms_locked(now_mono)

            if room_id not in self.rooms:
                if len(self.rooms) >= MAX_ROOMS:
                    oldest_id = min(
                        self.rooms.keys(),
                        key=lambda k: self.rooms[k].get("updated_mono", 0.0),
                    )
                    del self.rooms[oldest_id]
                self.rooms[room_id] = {
                    "peers": {},
                    "plan": None,
                    "updated_mono": now_mono,
                }

            room = self.rooms[room_id]
            peers = room["peers"]
            if peer_id not in peers and len(peers) >= MAX_PEERS_PER_ROOM:
                oldest_pid = min(
                    peers.keys(),
                    key=lambda k: peers[k].get("registered_ms", 0),
                )
                del peers[oldest_pid]

            pub_ip = _clean_ip(payload.get("pub_ip"), client_ip)
            existing = peers.get(peer_id)
            rtt_ms = existing.get("rtt_ms") if existing else None
            if payload.get("rtt_ms") is not None:
                rtt_ms = _clean_float(payload.get("rtt_ms"), DEFAULT_RTT_MS, 0.0, 5000.0)

            record: dict[str, Any] = {
                "peer_id": peer_id,
                "client_ip": client_ip,
                "nat_type": _clean_str(payload.get("nat_type"), "unknown", 32),
                "pub_ip": pub_ip,
                "mapped_ports": _clean_ports(payload.get("mapped_ports")),
                "stride": _clean_int(payload.get("stride"), 0, -1024, 1024),
                "candidates": _clean_candidates(payload.get("candidates")),
                "ts_ms": _clean_int(payload.get("ts_ms"), now_ms, 0, 2**63 - 1),
                "registered_ms": now_ms,
                "rtt_ms": rtt_ms,
                "window": existing.get("window", DEFAULT_WINDOW) if existing else DEFAULT_WINDOW,
                "mode": existing.get("mode", "nat4-auto") if existing else "nat4-auto",
            }
            peers[peer_id] = record
            # Invalidate stale punch plan when a peer re-registers with new ports.
            room["plan"] = None
            room["updated_mono"] = now_mono

            peers_view = {pid: _peer_public_view(p) for pid, p in peers.items()}
            return 200, {
                "ok": True,
                "room": room_id,
                "peer_id": peer_id,
                "client_ip": client_ip,
                "peers": peers_view,
                "server_ms": now_ms,
            }

    def coordinate_punch(self, payload: dict[str, Any], client_ip: str) -> tuple[int, dict[str, Any]]:
        room_id = _clean_str(payload.get("room"), "", MAX_STR_LEN)
        peer_id = _clean_str(payload.get("peer_id"), "", MAX_STR_LEN)
        if not room_id or not peer_id:
            return 400, {"error": "room_and_peer_id_required"}

        with self.lock:
            now_mono = time.monotonic()
            now_ms = _now_ms()
            self._evict_expired_rooms_locked(now_mono)

            room = self.rooms.get(room_id)
            if room is None or peer_id not in room["peers"]:
                return 404, {"error": "peer_not_registered", "room": room_id, "peer_id": peer_id}

            room["updated_mono"] = now_mono
            peers = room["peers"]
            self_rec = peers[peer_id]

            if payload.get("rtt_ms") is not None:
                self_rec["rtt_ms"] = _clean_float(payload.get("rtt_ms"), DEFAULT_RTT_MS, 0.0, 5000.0)
            window = _clean_int(payload.get("window"), self_rec.get("window", DEFAULT_WINDOW), 1, MAX_WINDOW)
            self_rec["window"] = window
            if payload.get("mode") is not None:
                self_rec["mode"] = _clean_str(payload.get("mode"), "nat4-auto", 32)
            if not self_rec.get("client_ip"):
                self_rec["client_ip"] = client_ip

            other_ids = [pid for pid in peers.keys() if pid != peer_id]
            if not other_ids:
                return 200, {
                    "ready": False,
                    "t_punch_ms": None,
                    "server_ms": now_ms,
                    "seed": None,
                    "peer": None,
                    "self": _peer_public_view(self_rec, include_plan=True, window=window),
                    "window": window,
                }

            # Pick the most recently registered other peer.
            other_id = max(other_ids, key=lambda pid: peers[pid].get("registered_ms", 0))
            peer_rec = peers[other_id]
            new_round = bool(payload.get("new_round", False))

            plan = room.get("plan")
            reuse = (
                plan is not None
                and not new_round
                and plan.get("t_punch_ms", 0) > now_ms + PLAN_REUSE_MARGIN_MS
                and set(plan.get("pair", ())) == {peer_id, other_id}
            )
            if not reuse:
                rtt_a = self_rec["rtt_ms"] if self_rec.get("rtt_ms") is not None else DEFAULT_RTT_MS
                rtt_b = peer_rec["rtt_ms"] if peer_rec.get("rtt_ms") is not None else DEFAULT_RTT_MS
                t_punch_ms = int(round(now_ms + max(rtt_a, rtt_b) / 2.0 + PUNCH_GUARD_MS))
                seed = secrets.randbelow(2**31 - 1) + 1
                eff_window = max(
                    _clean_int(self_rec.get("window"), DEFAULT_WINDOW, 1, MAX_WINDOW),
                    _clean_int(peer_rec.get("window"), DEFAULT_WINDOW, 1, MAX_WINDOW),
                )
                plan = {
                    "t_punch_ms": t_punch_ms,
                    "seed": seed,
                    "window": eff_window,
                    "pair": (peer_id, other_id),
                    "acked": set(),
                }
                room["plan"] = plan

            plan["acked"].add(peer_id)
            eff_window = int(plan["window"])
            return 200, {
                "ready": True,
                "t_punch_ms": int(plan["t_punch_ms"]),
                "server_ms": now_ms,
                "seed": int(plan["seed"]),
                "peer": _peer_public_view(peer_rec, include_plan=True, window=eff_window),
                "self": _peer_public_view(self_rec, include_plan=True, window=eff_window),
                "window": eff_window,
            }


def _make_handler(state: SignalingState) -> type[http.server.BaseHTTPRequestHandler]:
    class SignalingHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "HysteriaSig/1.0"
        sys_version = ""
        timeout = SOCKET_TIMEOUT_SEC

        def log_message(self, format: str, *args: Any) -> None:
            # Keep logs concise and flush immediately for journald.
            sys.stdout.write(f"[sig] {self._client_ip()} {format % args}\n")
            sys.stdout.flush()

        def _client_ip(self) -> str:
            remote = self.client_address[0] if self.client_address else ""
            if remote in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
                real_ip = self.headers.get("X-Real-IP") if self.headers else None
                if real_ip:
                    cleaned = _clean_ip(real_ip, "")
                    if cleaned:
                        return cleaned
            return remote or "unknown"

        def _header_rx_bytes(self) -> int:
            raw_line = getattr(self, "raw_requestline", b"") or b""
            hdr_len = len(raw_line) + 2  # trailing CRLF
            if self.headers:
                for k, v in self.headers.items():
                    hdr_len += len(k.encode("latin-1", "replace")) + 2 + len(v.encode("latin-1", "replace")) + 2
            return hdr_len

        def _build_response_bytes(
            self,
            status: int,
            payload: dict[str, Any],
            extra_headers: dict[str, str] | None = None,
        ) -> tuple[bytes, bytes]:
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            reason = http.HTTPStatus(status).phrase
            lines = [
                f"HTTP/1.1 {status} {reason}",
                "Content-Type: application/json; charset=utf-8",
                f"Content-Length: {len(body)}",
                "Cache-Control: no-store",
                "X-Hysteria-Relay: 0",
                "Connection: close",
            ]
            if extra_headers:
                for k, v in extra_headers.items():
                    lines.append(f"{k}: {v}")
            head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
            return head, body

        def _write_raw(self, head: bytes, body: bytes) -> None:
            self.close_connection = True
            self.wfile.write(head)
            self.wfile.write(body)
            self.wfile.flush()

        def _send_json_with_accounting(
            self,
            status: int,
            payload: dict[str, Any],
            rx_bytes: int,
            *,
            record: bool = True,
            enforce_rate: bool = True,
            is_413: bool = False,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            head, body = self._build_response_bytes(status, payload, extra_headers=extra_headers)
            tx_bytes = len(head) + len(body)

            if enforce_rate:
                allowed, retry_ms = state.try_consume(rx_bytes + tx_bytes)
                if not allowed:
                    r_head, r_body = self._build_response_bytes(
                        429,
                        {"error": "rate_limited", "retry_after_ms": retry_ms},
                        extra_headers={"Retry-After": str(max(1, int(math.ceil(retry_ms / 1000.0))))},
                    )
                    r_tx = len(r_head) + len(r_body)
                    state.record_traffic(rx_bytes, r_tx, is_429=True, count_request=True)
                    self._write_raw(r_head, r_body)
                    self.log_message("%s %s -> 429 (rx=%d tx=%d)", self.command, self.path, rx_bytes, r_tx)
                    return

            if record:
                state.record_traffic(rx_bytes, tx_bytes, is_413=is_413, count_request=True)
            self._write_raw(head, body)
            self.log_message("%s %s -> %d (rx=%d tx=%d)", self.command, self.path, status, rx_bytes, tx_bytes)

        def _read_body_bounded(self, hdr_bytes: int) -> tuple[bytes | None, int, tuple[int, dict[str, Any]] | None]:
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in te:
                # Avoid unbounded streaming payloads.
                return None, hdr_bytes, (411, {"error": "content_length_required"})

            cl_raw = self.headers.get("Content-Length")
            if cl_raw is None:
                return b"", hdr_bytes, None
            try:
                content_length = int(cl_raw.strip())
            except ValueError:
                return None, hdr_bytes, (400, {"error": "invalid_content_length"})
            if content_length < 0:
                return None, hdr_bytes, (400, {"error": "invalid_content_length"})
            if content_length > state.max_body_bytes:
                return None, hdr_bytes, (
                    413,
                    {"error": "payload_too_large", "max_body_bytes": state.max_body_bytes},
                )
            body = self.rfile.read(content_length) if content_length > 0 else b""
            return body, hdr_bytes + len(body), None

        def _parse_json(self, body: bytes) -> tuple[dict[str, Any] | None, tuple[int, dict[str, Any]] | None]:
            if not body:
                return {}, None
            try:
                obj = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None, (400, {"error": "invalid_json"})
            if not isinstance(obj, dict):
                return None, (400, {"error": "json_object_required"})
            return obj, None

        def _dispatch(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/")
            query = parse_qs(parsed.query)
            hdr_bytes = self._header_rx_bytes()
            client_ip = self._client_ip()

            if path == f"{PREFIX}/sync":
                if self.command != "GET":
                    self._send_json_with_accounting(405, {"error": "method_not_allowed"}, hdr_bytes)
                    return
                self._send_json_with_accounting(
                    200,
                    {
                        "server_ms": _now_ms(),
                        "server_mono_ms": _now_mono_ms(),
                        "client_ip": client_ip,
                    },
                    hdr_bytes,
                )
                return

            if path == f"{PREFIX}/stats":
                if self.command != "GET":
                    self._send_json_with_accounting(405, {"error": "method_not_allowed"}, hdr_bytes)
                    return
                # Snapshot before accounting this stats request so a fresh
                # measurement after reset_stats is not polluted by the query.
                snap = state.stats_snapshot()
                self._send_json_with_accounting(200, snap, hdr_bytes)
                return

            if path == f"{PREFIX}/reset_stats":
                if self.command != "POST":
                    self._send_json_with_accounting(405, {"error": "method_not_allowed"}, hdr_bytes)
                    return
                body, rx_bytes, err = self._read_body_bounded(hdr_bytes)
                if err is not None:
                    self._send_json_with_accounting(err[0], err[1], rx_bytes, is_413=(err[0] == 413))
                    return
                # Gate reset_stats against the current token bucket before clearing.
                keep_raw = (query.get("keep_rooms", ["0"])[0] or "0").lower()
                keep_rooms = keep_raw in ("1", "true", "yes")
                est_head, est_body = self._build_response_bytes(
                    200,
                    {"ok": True, "keep_rooms": keep_rooms, "server_ms": _now_ms(), "rooms": 0},
                )
                allowed, retry_ms = state.try_consume(rx_bytes + len(est_head) + len(est_body))
                if not allowed:
                    self._send_json_with_accounting(
                        429,
                        {"error": "rate_limited", "retry_after_ms": retry_ms},
                        rx_bytes,
                        enforce_rate=False,
                        extra_headers={"Retry-After": str(max(1, int(math.ceil(retry_ms / 1000.0))))},
                    )
                    state.record_traffic(0, 0, is_429=True, count_request=False)
                    return
                result = state.reset_stats(keep_rooms=keep_rooms)
                self._send_json_with_accounting(200, result, rx_bytes, record=False, enforce_rate=False)
                return

            if path in (f"{PREFIX}/register", f"{PREFIX}/punch"):
                if self.command != "POST":
                    self._send_json_with_accounting(405, {"error": "method_not_allowed"}, hdr_bytes)
                    return
                body, rx_bytes, err = self._read_body_bounded(hdr_bytes)
                if err is not None:
                    self._send_json_with_accounting(err[0], err[1], rx_bytes, is_413=(err[0] == 413))
                    return
                payload, jerr = self._parse_json(body or b"")
                if jerr is not None:
                    self._send_json_with_accounting(jerr[0], jerr[1], rx_bytes)
                    return
                assert payload is not None
                # Enforce rate limit before mutating room state so 429 requests have no side effects.
                est_cost = rx_bytes + 128
                allowed, retry_ms = state.try_consume(est_cost)
                if not allowed:
                    r_head, r_body = self._build_response_bytes(
                        429,
                        {"error": "rate_limited", "retry_after_ms": retry_ms},
                        extra_headers={"Retry-After": str(max(1, int(math.ceil(retry_ms / 1000.0))))},
                    )
                    r_tx = len(r_head) + len(r_body)
                    state.record_traffic(rx_bytes, r_tx, is_429=True, count_request=True)
                    self._write_raw(r_head, r_body)
                    self.log_message("%s %s -> 429 (rx=%d tx=%d)", self.command, self.path, rx_bytes, r_tx)
                    return
                if path == f"{PREFIX}/register":
                    status, resp = state.register_peer(payload, client_ip)
                else:
                    status, resp = state.coordinate_punch(payload, client_ip)
                head, resp_body = self._build_response_bytes(status, resp)
                tx_bytes = len(head) + len(resp_body)
                extra_cost = max(0, (rx_bytes + tx_bytes) - est_cost)
                if extra_cost > 0:
                    # Deduct actual remaining response bytes (never block an already-committed room op).
                    with state.lock:
                        state._refill_locked(time.monotonic())
                        state._tokens = max(0.0, state._tokens - extra_cost)
                state.record_traffic(rx_bytes, tx_bytes, count_request=True)
                self._write_raw(head, resp_body)
                self.log_message("%s %s -> %d (rx=%d tx=%d)", self.command, self.path, status, rx_bytes, tx_bytes)
                return

            self._send_json_with_accounting(404, {"error": "not_found"}, hdr_bytes)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch()

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch()

        def do_PUT(self) -> None:  # noqa: N802
            self._dispatch()

        def do_DELETE(self) -> None:  # noqa: N802
            self._dispatch()

        def do_HEAD(self) -> None:  # noqa: N802
            self._dispatch()

    return SignalingHandler


class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    parser = argparse.ArgumentParser(description="HysteriaNet zero-relay control-plane signaling server")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Bind port (default: 44300)")
    args = parser.parse_args()

    state = SignalingState()
    handler = _make_handler(state)
    httpd = ReusableThreadingHTTPServer((args.host, args.port), handler)

    def _shutdown(_signum: int, _frame: Any) -> None:
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    sys.stdout.write(
        f"[sig] HysteriaNet signaling server listening on http://{args.host}:{args.port}{PREFIX} "
        f"(limit={int(state.rate_bps)} B/s, burst={int(state.burst_bytes)} B, max_body={state.max_body_bytes} B)\n"
    )
    sys.stdout.flush()
    try:
        httpd.serve_forever(poll_interval=0.25)
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
