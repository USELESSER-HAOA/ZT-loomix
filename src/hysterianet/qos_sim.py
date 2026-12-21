"""Auditable software ISP QoS & UDP blocking simulator.

Strictly meters every exact 5-tuple (src_ip, src_port, dst_ip, dst_port):
  - 1.0 s sliding window using 10 x 100 ms buckets measuring OFFERED byte rate
    (just like a real ISP ingress policer!).
  - When offered rate > block_threshold_mbps (default 5.0 Mbps):
      * Marks 5-tuple as BLOCKED with blocked_drop_rate (default 80%).
      * Cooldown lasts cooldown_sec (default 60.0 s).
      * If renew_on_traffic is True, continued traffic above threshold (or any
        packet when strict renew is enabled) extends cooldown_until by
        cooldown_sec, modeling real ISP punitive renewal!
  - Also supports:
      * Baseline random loss (base_loss_rate)
      * Gilbert-Elliott burst loss (burst_prob, burst_len)
      * Optional extra one-way delay (extra_owd_ms) for loopback RTT emulation
      * Scheduled forced 80% blackhole injection on a target active 5-tuple
        (blackhole_at_sec, blackhole_dur_sec, blackhole_drop_rate)
  - Exports full per-5-tuple audit dict to JSON. Both Baseline and HysteriaNet
    execute through this exact same code path and parameters.
"""

from __future__ import annotations

import heapq
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

FiveTuple = Tuple[str, int, str, int]


def fmt_five_tuple(ft: FiveTuple) -> str:
    return f"{ft[0]}:{ft[1]}->{ft[2]}:{ft[3]}"


@dataclass
class QoSConfig:
    enabled: bool = True
    block_threshold_mbps: float = 5.0
    blocked_drop_rate: float = 0.80
    cooldown_sec: float = 60.0
    renew_on_traffic: bool = True
    window_buckets: int = 10
    bucket_sec: float = 0.100  # 10 * 100ms = 1.0s sliding window

    # Baseline random + Gilbert-Elliott burst loss
    base_loss_rate: float = 0.0
    burst_prob: float = 0.0    # probability per packet of entering burst bad state
    burst_len: float = 1.0     # mean burst length in packets (GE recovery = 1/burst_len)
    burst_drop_rate: float = 1.0

    # Optional extra one-way delay (ms) for loopback RTT simulation (e.g. 15ms each way => 30ms RTT)
    extra_owd_ms: float = 0.0

    # Optional scheduled forced blackhole on one active 5-tuple
    blackhole_at_sec: Optional[float] = None
    blackhole_dur_sec: float = 0.0
    blackhole_drop_rate: float = 0.80
    blackhole_tuple: Optional[str] = None  # exact fmt_five_tuple string or None=first active
    blackhole_tuple_index: int = 0         # pick Nth seen active tuple when blackhole_tuple is None

    seed: Optional[int] = None


@dataclass
class FiveTupleStats:
    key: str
    tx_packets: int = 0
    tx_bytes: int = 0
    passed_packets: int = 0
    passed_bytes: int = 0
    dropped_blocked: int = 0
    dropped_base: int = 0
    dropped_forced: int = 0
    max_mbps: float = 0.0
    trip_count: int = 0
    blocked_seconds: float = 0.0

    # Internal sliding-window & state tracking
    _buckets: List[int] = field(default_factory=lambda: [0] * 10, repr=False)
    _last_bucket_idx: int = field(default=-1, repr=False)
    _blocked_until: float = field(default=0.0, repr=False)
    _is_blocked: bool = field(default=False, repr=False)
    _blocked_started_at: float = field(default=0.0, repr=False)
    _in_burst: bool = field(default=False, repr=False)

    def to_dict(self, now: float) -> Dict[str, Any]:
        blk_sec = self.blocked_seconds
        if self._is_blocked and now > self._blocked_started_at:
            blk_sec += (now - self._blocked_started_at)
        total_dropped = self.dropped_blocked + self.dropped_base + self.dropped_forced
        drop_rate = (total_dropped / self.tx_packets) if self.tx_packets > 0 else 0.0
        return {
            "five_tuple": self.key,
            "tx_packets": self.tx_packets,
            "tx_bytes": self.tx_bytes,
            "passed_packets": self.passed_packets,
            "passed_bytes": self.passed_bytes,
            "dropped_blocked": self.dropped_blocked,
            "dropped_base": self.dropped_base,
            "dropped_forced": self.dropped_forced,
            "drop_rate": round(drop_rate, 6),
            "max_mbps": round(self.max_mbps, 4),
            "trip_count": self.trip_count,
            "blocked_seconds": round(blk_sec, 4),
            "currently_blocked": self._is_blocked,
        }


class QoSSimulator:
    """Thread-safe exact-5-tuple software ISP QoS & UDP blocking simulator."""

    def __init__(self, config: Optional[QoSConfig] = None) -> None:
        self.cfg = config if config is not None else QoSConfig()
        self._lock = threading.Lock()
        self._rng = random.Random(self.cfg.seed)
        self._tuples: Dict[str, FiveTupleStats] = {}
        self._seen_order: List[str] = []
        self._start_ts: float = time.monotonic()
        self._forced_target_key: Optional[str] = self.cfg.blackhole_tuple
        self._forced_active_logged = False
        self._forced_events: List[Dict[str, Any]] = []

    def reset(self, now: Optional[float] = None) -> None:
        with self._lock:
            self._tuples.clear()
            self._seen_order.clear()
            self._start_ts = time.monotonic() if now is None else now
            self._forced_target_key = self.cfg.blackhole_tuple
            self._forced_active_logged = False
            self._forced_events.clear()

    def _advance_buckets(self, st: FiveTupleStats, now: float) -> float:
        """Advance 100ms buckets and return current 1.0s sliding-window rate in Mbps."""
        n = self.cfg.window_buckets
        bsec = self.cfg.bucket_sec
        idx = int(now / bsec)
        if st._last_bucket_idx < 0:
            st._buckets = [0] * n
            st._last_bucket_idx = idx
        elif idx > st._last_bucket_idx:
            delta = idx - st._last_bucket_idx
            if delta >= n:
                st._buckets = [0] * n
            else:
                for i in range(1, delta + 1):
                    st._buckets[(st._last_bucket_idx + i) % n] = 0
            st._last_bucket_idx = idx
        total_bytes = sum(st._buckets)
        win_sec = n * bsec
        return (total_bytes * 8.0) / (win_sec * 1_000_000.0)

    def _is_forced_blackhole(self, key: str, now: float) -> bool:
        if self.cfg.blackhole_at_sec is None or self.cfg.blackhole_dur_sec <= 0:
            return False
        elapsed = now - self._start_ts
        if not (self.cfg.blackhole_at_sec <= elapsed < self.cfg.blackhole_at_sec + self.cfg.blackhole_dur_sec):
            return False
        if self._forced_target_key is None:
            idx = self.cfg.blackhole_tuple_index
            if len(self._seen_order) > idx:
                self._forced_target_key = self._seen_order[idx]
            elif self._seen_order:
                self._forced_target_key = self._seen_order[0]
            else:
                return False
        if key == self._forced_target_key:
            if not self._forced_active_logged:
                self._forced_active_logged = True
                self._forced_events.append({
                    "five_tuple": key,
                    "injected_at_elapsed_sec": round(elapsed, 4),
                    "duration_sec": self.cfg.blackhole_dur_sec,
                    "drop_rate": self.cfg.blackhole_drop_rate,
                })
            return True
        return False

    def filter_packet(
        self,
        five_tuple: FiveTuple,
        byte_len: int,
        now: Optional[float] = None,
    ) -> Tuple[bool, str]:
        """Evaluate one offered packet on `five_tuple`.

        Returns (allowed: bool, reason: str), where reason is one of:
          "pass", "blocked", "base_loss", "burst_loss", "forced_blackhole"
        """
        ts = time.monotonic() if now is None else now
        key = fmt_five_tuple(five_tuple)

        with self._lock:
            st = self._tuples.get(key)
            if st is None:
                st = FiveTupleStats(key=key, _buckets=[0] * self.cfg.window_buckets)
                self._tuples[key] = st
                self._seen_order.append(key)

            st.tx_packets += 1
            st.tx_bytes += byte_len

            if not self.cfg.enabled:
                st.passed_packets += 1
                st.passed_bytes += byte_len
                return True, "pass"

            # Check cooldown expiry before evaluating this packet
            if st._is_blocked and ts >= st._blocked_until:
                st.blocked_seconds += max(0.0, st._blocked_until - st._blocked_started_at)
                st._is_blocked = False

            # Update 1.0s sliding window with OFFERED bytes (real ISP ingress metering)
            self._advance_buckets(st, ts)
            slot = st._last_bucket_idx % self.cfg.window_buckets
            st._buckets[slot] += byte_len
            win_sec = self.cfg.window_buckets * self.cfg.bucket_sec
            rate_mbps = (sum(st._buckets) * 8.0) / (win_sec * 1_000_000.0)
            if rate_mbps > st.max_mbps:
                st.max_mbps = rate_mbps

            # Trigger or renew 5-tuple QoS UDP block
            if rate_mbps > self.cfg.block_threshold_mbps:
                if not st._is_blocked:
                    st._is_blocked = True
                    st._blocked_started_at = ts
                    st._blocked_until = ts + self.cfg.cooldown_sec
                    st.trip_count += 1
                elif self.cfg.renew_on_traffic:
                    st._blocked_until = ts + self.cfg.cooldown_sec
            elif st._is_blocked and self.cfg.renew_on_traffic:
                # Punitive renewal: even lower-rate keepalives/data while blocked renew cooldown!
                st._blocked_until = ts + self.cfg.cooldown_sec

            # Apply drops (order: forced blackhole -> QoS block -> Gilbert-Elliott burst -> base random)
            if self._is_forced_blackhole(key, ts):
                if self._rng.random() < self.cfg.blackhole_drop_rate:
                    st.dropped_forced += 1
                    return False, "forced_blackhole"

            if st._is_blocked:
                if self._rng.random() < self.cfg.blocked_drop_rate:
                    st.dropped_blocked += 1
                    return False, "blocked"

            # Gilbert-Elliott burst loss state machine
            if self.cfg.burst_prob > 0.0:
                if st._in_burst:
                    recover_p = 1.0 / max(1.0, self.cfg.burst_len)
                    if self._rng.random() < recover_p:
                        st._in_burst = False
                else:
                    if self._rng.random() < self.cfg.burst_prob:
                        st._in_burst = True
                if st._in_burst and self._rng.random() < self.cfg.burst_drop_rate:
                    st.dropped_base += 1
                    return False, "burst_loss"

            if self.cfg.base_loss_rate > 0.0:
                if self._rng.random() < self.cfg.base_loss_rate:
                    st.dropped_base += 1
                    return False, "base_loss"

            st.passed_packets += 1
            st.passed_bytes += byte_len
            return True, "pass"

    def force_blackhole_tuple(self, five_tuple: FiveTuple, duration_sec: float, now: Optional[float] = None) -> None:
        """Manually inject a forced blackhole on a specific 5-tuple immediately (for tests)."""
        ts = time.monotonic() if now is None else now
        key = fmt_five_tuple(five_tuple)
        with self._lock:
            self._forced_target_key = key
            self.cfg.blackhole_at_sec = ts - self._start_ts
            self.cfg.blackhole_dur_sec = duration_sec
            self._forced_active_logged = False

    def is_blocked(self, five_tuple: FiveTuple, now: Optional[float] = None) -> bool:
        ts = time.monotonic() if now is None else now
        key = fmt_five_tuple(five_tuple)
        with self._lock:
            st = self._tuples.get(key)
            if st is None:
                return False
            if st._is_blocked and ts >= st._blocked_until:
                st.blocked_seconds += max(0.0, st._blocked_until - st._blocked_started_at)
                st._is_blocked = False
            return st._is_blocked

    def get_rate_mbps(self, five_tuple: FiveTuple, now: Optional[float] = None) -> float:
        ts = time.monotonic() if now is None else now
        key = fmt_five_tuple(five_tuple)
        with self._lock:
            st = self._tuples.get(key)
            if st is None:
                return 0.0
            return self._advance_buckets(st, ts)

    def get_forced_target(self) -> Optional[str]:
        with self._lock:
            return self._forced_target_key

    def export_report(self, now: Optional[float] = None) -> Dict[str, Any]:
        ts = time.monotonic() if now is None else now
        with self._lock:
            per_tuple = [st.to_dict(ts) for st in self._tuples.values()]
            total_tx = sum(d["tx_packets"] for d in per_tuple)
            total_bytes = sum(d["tx_bytes"] for d in per_tuple)
            total_drop_blk = sum(d["dropped_blocked"] for d in per_tuple)
            total_drop_base = sum(d["dropped_base"] for d in per_tuple)
            total_drop_forced = sum(d["dropped_forced"] for d in per_tuple)
            total_trips = sum(d["trip_count"] for d in per_tuple)
            global_max_mbps = max((d["max_mbps"] for d in per_tuple), default=0.0)
            return {
                "config": {
                    "enabled": self.cfg.enabled,
                    "block_threshold_mbps": self.cfg.block_threshold_mbps,
                    "blocked_drop_rate": self.cfg.blocked_drop_rate,
                    "cooldown_sec": self.cfg.cooldown_sec,
                    "renew_on_traffic": self.cfg.renew_on_traffic,
                    "base_loss_rate": self.cfg.base_loss_rate,
                    "burst_prob": self.cfg.burst_prob,
                    "burst_len": self.cfg.burst_len,
                    "extra_owd_ms": self.cfg.extra_owd_ms,
                    "blackhole_at_sec": self.cfg.blackhole_at_sec,
                    "blackhole_dur_sec": self.cfg.blackhole_dur_sec,
                    "blackhole_drop_rate": self.cfg.blackhole_drop_rate,
                },
                "summary": {
                    "tuple_count": len(per_tuple),
                    "total_tx_packets": total_tx,
                    "total_tx_bytes": total_bytes,
                    "total_dropped_blocked": total_drop_blk,
                    "total_dropped_base": total_drop_base,
                    "total_dropped_forced": total_drop_forced,
                    "total_trips": total_trips,
                    "max_single_tuple_mbps": round(global_max_mbps, 4),
                    "forced_blackhole_events": list(self._forced_events),
                },
                "five_tuples": per_tuple,
            }


class DelayedPacketQueue:
    """Thread-safe background queue injecting extra one-way delay (ms) without blocking sender."""

    def __init__(self, delay_ms: float, send_fn: Callable[[Any], None]) -> None:
        self.delay_sec = max(0.0, delay_ms / 1000.0)
        self._send_fn = send_fn
        self._heap: List[Tuple[float, int, Any]] = []
        self._seq = 0
        self._cv = threading.Condition()
        self._stop = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self.delay_sec <= 0.0:
            return
        self._stop = False
        self._thread = threading.Thread(target=self._run, name="qos-delay-q", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        with self._cv:
            self._stop = True
            self._cv.notify_all()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None

    def enqueue(self, item: Any, now: Optional[float] = None) -> None:
        if self.delay_sec <= 0.0:
            self._send_fn(item)
            return
        ts = time.perf_counter()
        due = ts + self.delay_sec
        with self._cv:
            self._seq += 1
            heapq.heappush(self._heap, (due, self._seq, item))
            if len(self._heap) == 1 or self._heap[0][1] == self._seq:
                self._cv.notify()

    def _run(self) -> None:
        send_fn = self._send_fn
        while True:
            batch: List[Any] = []
            sleep_for = 0.0
            with self._cv:
                while True:
                    if self._stop and not self._heap:
                        return
                    if not self._heap:
                        self._cv.wait(timeout=0.02)
                        continue
                    now = time.perf_counter()
                    wait = self._heap[0][0] - now
                    if wait <= 0.00025:
                        cutoff = now + 0.00025
                        while self._heap and self._heap[0][0] <= cutoff:
                            batch.append(heapq.heappop(self._heap)[2])
                        break
                    # Release lock and sleep with time.sleep (uses winmm 1ms timer!)
                    sleep_for = min(wait * 0.80, 0.002) if wait > 0.0012 else 0.0
                    break
            if batch:
                for item in batch:
                    send_fn(item)
            elif sleep_for > 0.0:
                time.sleep(sleep_for)
            else:
                time.sleep(0)
