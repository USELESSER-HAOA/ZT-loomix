"""Hybrid Brutal + TWCC/OWD rate control, GCRA microsecond pacer,
EDPF+WDRR subflow scheduler, Make-Before-Break port hopping, and 3-tier
degradation detection with 240s silent cooldown quarantine.
"""

from __future__ import annotations

import contextlib
import math
import random
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Iterator, List, Optional, Tuple

try:
    from . import native_accel as _native_accel
except Exception:
    _native_accel = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# High-resolution timer helper (Windows 1ms tick via winmm.timeBeginPeriod)
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def enable_high_res_timer() -> Iterator[None]:
    """Request 1 ms system timer resolution on Windows; no-op on Linux/macOS."""
    winmm = None
    if sys.platform == "win32":
        try:
            import ctypes
            winmm = ctypes.WinDLL("winmm")
            winmm.timeBeginPeriod(1)
        except Exception:
            winmm = None
    try:
        yield
    finally:
        if winmm is not None:
            try:
                winmm.timeEndPeriod(1)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Hybrid Brutal + TWCC/OWD Delay-Gradient Rate Controller
# ---------------------------------------------------------------------------

class CCMode(str, Enum):
    HOLD = "HOLD"
    DRAIN_RATE = "DRAIN_RATE"
    BACKOFF = "BACKOFF"


class HybridRateController:
    """Loss-decoupled rate controller (aligned with docs/00 §3.3 & docs/03).

    Hard rule:
      - Pure packet loss with queueing delay d_q < 2.0 ms NEVER reduces rate!
      - Real queueing delay d_q >= 2.0 ms (or slope >= +10 ms/s) triggers DRAIN_RATE.
      - Sustained severe queueing d_q >= 5.0 ms (>= 20 ms) triggers BACKOFF.
      - Recovery: d_q < 1.5 ms sustained 200 ms -> +5% per 50 ms up to target_mbps.
    """

    def __init__(
        self,
        target_mbps: float,
        min_mbps: Optional[float] = None,
        drain_dq_ms: float = 2.0,
        backoff_dq_ms: float = 5.0,
        slope_threshold_ms_per_s: float = 10.0,
        backoff_sustain_sec: float = 0.020,
        recover_dq_ms: float = 1.5,
        recover_sustain_sec: float = 0.200,
    ) -> None:
        self.target_mbps = float(target_mbps)
        self.current_mbps = float(target_mbps)
        self.min_mbps = float(min_mbps) if min_mbps is not None else max(1.0, target_mbps * 0.4)
        self.drain_dq_ms = drain_dq_ms
        self.backoff_dq_ms = backoff_dq_ms
        self.slope_threshold_ms_per_s = slope_threshold_ms_per_s
        self.backoff_sustain_sec = backoff_sustain_sec
        self.recover_dq_ms = recover_dq_ms
        self.recover_sustain_sec = recover_sustain_sec

        self.mode: CCMode = CCMode.HOLD
        self.min_owd_ms: Optional[float] = None
        self.last_dq_ms: float = 0.0
        self.last_slope_ms_s: float = 0.0
        self._owd_history: deque[Tuple[float, float]] = deque(maxlen=32)
        self._severe_since: Optional[float] = None
        self._low_since: Optional[float] = None
        self._last_step_ts: float = 0.0
        self.backoff_events = 0
        self.drain_events = 0

    def update(
        self,
        owd_ms: float,
        loss_rate: float = 0.0,
        now: Optional[float] = None,
        explicit_dq_ms: Optional[float] = None,
    ) -> float:
        """Update controller with latest OWD (ms) and loss rate. Returns pacing rate in Mbps."""
        ts = time.monotonic() if now is None else now
        if explicit_dq_ms is not None:
            dq_ms = max(0.0, explicit_dq_ms)
        else:
            if self.min_owd_ms is None or owd_ms < self.min_owd_ms:
                self.min_owd_ms = owd_ms
            dq_ms = max(0.0, owd_ms - self.min_owd_ms)

        self.last_dq_ms = dq_ms

        # Estimate queueing delay slope (ms / s)
        slope = 0.0
        if self._owd_history:
            t0, d0 = self._owd_history[0]
            dt = ts - t0
            if dt >= 0.020:
                slope = (dq_ms - d0) / dt
        self._owd_history.append((ts, dq_ms))
        self.last_slope_ms_s = slope

        # Pure loss with d_q < 2.0 ms: HOLD steady (do NOT reduce rate!)
        if dq_ms < self.drain_dq_ms and slope < self.slope_threshold_ms_per_s:
            self._severe_since = None
            if dq_ms < self.recover_dq_ms:
                if self._low_since is None:
                    self._low_since = ts
                elif (ts - self._low_since) >= self.recover_sustain_sec:
                    if self.current_mbps < self.target_mbps and (ts - self._last_step_ts) >= 0.050:
                        self.current_mbps = min(self.target_mbps, self.current_mbps * 1.05)
                        self._last_step_ts = ts
                    if self.current_mbps >= self.target_mbps * 0.999:
                        self.current_mbps = self.target_mbps
                        self.mode = CCMode.HOLD
            else:
                self._low_since = None
                if self.current_mbps == self.target_mbps:
                    self.mode = CCMode.HOLD
            return self.current_mbps

        # Real queueing detected!
        self._low_since = None
        if dq_ms >= self.backoff_dq_ms:
            if self._severe_since is None:
                self._severe_since = ts
            if (ts - self._severe_since) >= self.backoff_sustain_sec:
                if (ts - self._last_step_ts) >= 0.050 or self.mode != CCMode.BACKOFF:
                    self.current_mbps = max(self.min_mbps, self.current_mbps * 0.80)
                    self._last_step_ts = ts
                    if self.mode != CCMode.BACKOFF:
                        self.backoff_events += 1
                    self.mode = CCMode.BACKOFF
                return self.current_mbps
        else:
            self._severe_since = None

        # Moderate queueing [2, 5) ms or steep slope >= +10 ms/s -> DRAIN_RATE
        if (ts - self._last_step_ts) >= 0.050 or self.mode == CCMode.HOLD:
            self.current_mbps = max(self.min_mbps, self.current_mbps * 0.90)
            self._last_step_ts = ts
            if self.mode == CCMode.HOLD:
                self.drain_events += 1
            self.mode = CCMode.DRAIN_RATE

        return self.current_mbps


# ---------------------------------------------------------------------------
# GCRA Microsecond Pacer (burst <= 2-3 packets)
# ---------------------------------------------------------------------------

class GCRAPacer:
    """Generic Cell Rate Algorithm (leaky bucket / TAT) microsecond pacer.

    When `use_native=True` and the C11 native library is available, delegates
    microsecond pacing to `NativeGCRAPacer` to eliminate OS timer jitter.
    """

    def __init__(
        self,
        rate_mbps: float,
        burst_packets: int = 2,
        ref_packet_bytes: int = 1300,
        use_native: bool = True,
    ) -> None:
        self.rate_mbps = max(0.01, float(rate_mbps))
        self.burst_packets = max(1, int(burst_packets))
        self.ref_packet_bytes = max(64, int(ref_packet_bytes))
        self._use_native = bool(use_native)
        self._native = None
        if self._use_native and _native_accel is not None and _native_accel.is_available():
            try:
                # Mirror the 10 ms credit window of pure-Python GCRAPacer so OS/GIL pauses
                # in Python loops do not discard elapsed pacing credit and halve throughput.
                credit_pkts = max(
                    self.burst_packets,
                    min(24, int(math.ceil((self.rate_mbps * 1_000_000.0 * 0.010) / (8.0 * self.ref_packet_bytes)))),
                )
                cand = _native_accel.NativeGCRAPacer(
                    self.rate_mbps,
                    burst_packets=credit_pkts,
                    ref_packet_bytes=self.ref_packet_bytes,
                )
                if cand.is_native:
                    self._native = cand
            except Exception:
                self._native = None
        self._tat: float = time.perf_counter()
        self._min_sleep = 0.0025 if sys.platform == "win32" else 0.0008
        self._last_ts: float = self._tat
        self._tokens: float = float(self.burst_packets * self.ref_packet_bytes)

    @property
    def is_native(self) -> bool:
        return bool(self._native is not None and self._native.is_native)

    def set_rate_mbps(self, rate_mbps: float) -> None:
        self.rate_mbps = max(0.01, float(rate_mbps))
        if self._native is not None:
            self._native.set_rate_mbps(self.rate_mbps)

    def _emission_interval(self, packet_bytes: int) -> float:
        return (packet_bytes * 8.0) / (self.rate_mbps * 1_000_000.0)

    def _burst_tolerance(self) -> float:
        return self._emission_interval(self.ref_packet_bytes) * self.burst_packets

    def reserve(self, packet_bytes: int, now: Optional[float] = None) -> float:
        """Reserve send time using GCRA / token bucket; returns wait duration in seconds."""
        if self._native is not None and now is None:
            return self._native.reserve(packet_bytes)
        ts = time.perf_counter() if now is None else now
        rate_bps = (self.rate_mbps * 1_000_000.0) / 8.0
        dt = max(0.0, ts - self._last_ts)
        self._last_ts = ts
        # Allow enough credit to absorb OS timer overshoot (~10ms) without drifting below target rate
        # while still smoothing microbursts tightly across the stream.
        max_tokens = max(float(self.burst_packets * self.ref_packet_bytes), rate_bps * 0.010)
        self._tokens = min(max_tokens, self._tokens + dt * rate_bps)
        self._tokens -= packet_bytes
        if self._tokens >= 0.0:
            return 0.0
        return (-self._tokens) / rate_bps

    def pace(self, packet_bytes: int) -> float:
        """Pace packet emission via native microsecond GCRA or OS-timer-safe Python fallback."""
        if self._native is not None:
            return self._native.pace(packet_bytes)
        wait = self.reserve(packet_bytes)
        if wait < self._min_sleep:
            return 0.0
        time.sleep(min(wait, 0.020))
        return wait

    def close(self) -> None:
        if self._native is not None:
            self._native.close()
            self._native = None


# ---------------------------------------------------------------------------
# Subflow Pool, EDPF + WDRR Scheduler, MBB Port Hopping & 3-Tier Degradation
# ---------------------------------------------------------------------------

class SubflowState(str, Enum):
    PROBING = "PROBING"
    WARMUP = "WARMUP"
    STANDBY = "STANDBY"
    ACTIVE = "ACTIVE"
    DRAIN = "DRAIN"
    COOLDOWN = "COOLDOWN"


@dataclass
class SubflowInfo:
    subflow_id: int
    local_addr: Tuple[str, int]
    remote_addr: Tuple[str, int]
    state: SubflowState = SubflowState.STANDBY
    rtt_ms: float = 30.0
    owd_ms: float = 15.0
    base_rtt_ms: float = 30.0
    loss_ewma: float = 0.0
    max_mbps: float = 3.8
    weight: float = 1.0
    deficit: float = 0.0

    # Lifecycle & telemetry
    created_at: float = field(default_factory=time.monotonic)
    activated_at: float = 0.0
    next_hop_at: float = 0.0
    drain_until: float = 0.0
    cooldown_until: float = 0.0
    bytes_sent: int = 0
    packets_sent: int = 0
    bytes_since_hop: int = 0
    last_rx_at: float = field(default_factory=time.monotonic)
    consecutive_probe_timeouts: int = 0
    soft_degrade_windows: int = 0

    # Per-subflow sliding rate tracker (1s window, 10x100ms buckets)
    _buckets: List[int] = field(default_factory=lambda: [0] * 10, repr=False)
    _last_bucket_idx: int = field(default=-1, repr=False)
    _recent_probes_sent: int = 0
    _recent_probes_lost: int = 0
    _recent_probe_rtt_sum: float = 0.0
    _recent_probe_rtt_cnt: int = 0
    _prev_window_loss: float = 0.0

    @property
    def five_tuple(self) -> Tuple[str, int, str, int]:
        return (self.local_addr[0], self.local_addr[1], self.remote_addr[0], self.remote_addr[1])

    @property
    def five_tuple_str(self) -> str:
        return f"{self.local_addr[0]}:{self.local_addr[1]}->{self.remote_addr[0]}:{self.remote_addr[1]}"

    def current_rate_mbps(self, now: float) -> float:
        idx = int(now / 0.100)
        if self._last_bucket_idx < 0:
            return 0.0
        if idx > self._last_bucket_idx:
            delta = idx - self._last_bucket_idx
            if delta >= 10:
                self._buckets = [0] * 10
            else:
                for i in range(1, delta + 1):
                    self._buckets[(self._last_bucket_idx + i) % 10] = 0
            self._last_bucket_idx = idx
        return (sum(self._buckets) * 8.0) / 1_000_000.0

    def record_tx(self, nbytes: int, now: float) -> None:
        self.bytes_sent += nbytes
        self.bytes_since_hop += nbytes
        self.packets_sent += 1
        idx = int(now / 0.100)
        if self._last_bucket_idx < 0:
            self._buckets = [0] * 10
            self._last_bucket_idx = idx
        elif idx > self._last_bucket_idx:
            delta = idx - self._last_bucket_idx
            if delta >= 10:
                self._buckets = [0] * 10
            else:
                for i in range(1, delta + 1):
                    self._buckets[(self._last_bucket_idx + i) % 10] = 0
            self._last_bucket_idx = idx
        self._buckets[idx % 10] += nbytes

    def allow_keepalive(self) -> bool:
        """Strictly forbid keepalives while in COOLDOWN quarantine (prevent ISP renewal!)."""
        return self.state in (SubflowState.WARMUP, SubflowState.STANDBY, SubflowState.ACTIVE)


@dataclass
class SwitchEvent:
    timestamp: float
    old_id: int
    new_id: int
    old_tuple: str
    new_tuple: str
    reason: str  # "PROACTIVE_HOP" | "SOFT_DEGRADE" | "PROACTIVE_EVICT" | "HARD_BLACKHOLE"
    switch_latency_ms: float


class SubflowScheduler:
    """EDPF + WDRR cross-subflow scheduler with MBB hopping & 3-tier failover."""

    def __init__(
        self,
        per_subflow_cap_mbps: float = 3.8,
        delta_rtt_max_ms: float = 4.0,
        t_hop_sec: float = 90.0,
        t_hop_jitter_frac: float = 0.20,
        b_hop_bytes: int = 150 * 1024 * 1024,
        cooldown_sec: float = 240.0,
        hard_blackhole_silence_sec: float = 0.300,
        hard_blackhole_loss: float = 0.45,
        soft_degrade_loss: float = 0.30,
        evict_loss_jump: float = 0.15,
        quantum_bytes: int = 1400,
        seed: Optional[int] = None,
        correlated_window_sec: float = 0.35,
        correlated_ratio: float = 0.50,
        min_failover_interval_sec: float = 0.25,
    ) -> None:
        self.per_subflow_cap_mbps = per_subflow_cap_mbps
        self.delta_rtt_max_ms = delta_rtt_max_ms
        self.t_hop_sec = t_hop_sec
        self.t_hop_jitter_frac = t_hop_jitter_frac
        self.b_hop_bytes = b_hop_bytes
        self.cooldown_sec = cooldown_sec
        self.hard_blackhole_silence_sec = hard_blackhole_silence_sec
        self.hard_blackhole_loss = hard_blackhole_loss
        self.soft_degrade_loss = soft_degrade_loss
        self.evict_loss_jump = evict_loss_jump
        self.quantum_bytes = quantum_bytes
        self._rng = random.Random(seed)
        self.correlated_window_sec = float(correlated_window_sec)
        self.correlated_ratio = float(correlated_ratio)
        self.min_failover_interval_sec = float(min_failover_interval_sec)

        self.subflows: Dict[int, SubflowInfo] = {}
        self.switch_events: List[SwitchEvent] = []
        self._rr_idx = 0
        self._min_active_rtt_ms = 30.0
        self.proactive_hops = 0
        self.failover_switches = 0
        self._degrade_events: Dict[int, float] = {}
        self._last_failover_ts: float = -1e18
        self.correlated_congestion_active: bool = False
        self.correlated_congestion_events: int = 0
        self.suppressed_failovers: int = 0

    def add_subflow(
        self,
        sf: SubflowInfo,
        *,
        stagger_index: int = 0,
        stagger_step_sec: Optional[float] = None,
        now: Optional[float] = None,
    ) -> None:
        ts = time.monotonic() if now is None else now
        sf.max_mbps = self.per_subflow_cap_mbps
        sf.last_rx_at = ts
        if sf.state == SubflowState.ACTIVE:
            sf.activated_at = ts
            sf.next_hop_at = self._schedule_next_hop(ts, stagger_index, stagger_step_sec)
        self.subflows[sf.subflow_id] = sf

    def _schedule_next_hop(self, now: float, stagger_index: int = 0, stagger_step_sec: Optional[float] = None) -> float:
        if self.t_hop_sec <= 0:
            return float("inf")
        jitter = self._rng.uniform(-self.t_hop_jitter_frac, self.t_hop_jitter_frac) * self.t_hop_sec
        base = max(2.0, self.t_hop_sec + jitter)
        if stagger_index > 0:
            step = stagger_step_sec if stagger_step_sec is not None else min(15.0, self.t_hop_sec / 6.0)
            return now + max(3.0, base + (stagger_index % 4) * (step * 0.25))
        return now + base

    def active_subflows(self) -> List[SubflowInfo]:
        return [sf for sf in self.subflows.values() if sf.state == SubflowState.ACTIVE]

    def standby_subflows(self) -> List[SubflowInfo]:
        return [sf for sf in self.subflows.values() if sf.state == SubflowState.STANDBY]

    def cooldown_subflows(self) -> List[SubflowInfo]:
        return [sf for sf in self.subflows.values() if sf.state == SubflowState.COOLDOWN]

    def _recompute_weights(self) -> None:
        actives = self.active_subflows()
        if not actives:
            return
        best_rtt = min(sf.rtt_ms for sf in actives)
        self._min_active_rtt_ms = best_rtt
        for sf in actives:
            # Penalize higher loss and RTT skew beyond Δ_RTT <= 4 ms
            loss_factor = max(0.05, 1.0 - sf.loss_ewma)
            rtt_excess = max(0.0, (sf.rtt_ms - best_rtt) - self.delta_rtt_max_ms)
            rtt_factor = 1.0 / (1.0 + 0.25 * rtt_excess)
            soft_factor = 0.35 if sf.soft_degrade_windows >= 2 else 1.0
            sf.weight = max(0.05, loss_factor * rtt_factor * soft_factor)

    def pick_subflow(self, packet_bytes: int, now: Optional[float] = None) -> Optional[SubflowInfo]:
        """Select best ACTIVE subflow using EDPF + WDRR while respecting per-tuple rate cap."""
        ts = time.monotonic() if now is None else now
        actives = [sf for sf in self.subflows.values() if sf.state == SubflowState.ACTIVE]
        if not actives:
            return None

        best_rtt = min(sf.rtt_ms for sf in actives)
        self._min_active_rtt_ms = best_rtt
        rates: Dict[int, float] = {}
        under_cap: List[SubflowInfo] = []
        for sf in actives:
            loss_factor = max(0.05, 1.0 - sf.loss_ewma)
            rtt_excess = max(0.0, (sf.rtt_ms - best_rtt) - self.delta_rtt_max_ms)
            rtt_factor = 1.0 / (1.0 + 0.25 * rtt_excess)
            soft_factor = 0.35 if sf.soft_degrade_windows >= 2 else 1.0
            sf.weight = max(0.05, loss_factor * rtt_factor * soft_factor)
            r = sf.current_rate_mbps(ts)
            rates[sf.subflow_id] = r
            if r < sf.max_mbps:
                under_cap.append(sf)

        candidates = under_cap if under_cap else actives
        in_rtt_band = [sf for sf in candidates if (sf.rtt_ms - best_rtt) <= self.delta_rtt_max_ms]
        if in_rtt_band:
            candidates = in_rtt_band

        # WDRR + EDPF hybrid: credit deficits, pick highest (deficit + headroom - rtt_penalty)
        n = len(candidates)
        best_sf: Optional[SubflowInfo] = None
        best_score = -1e18
        qb = self.quantum_bytes
        qb4 = qb * 4.0
        rr = self._rr_idx

        for i in range(n):
            sf = candidates[(rr + i) % n]
            rate_mbps = rates[sf.subflow_id]
            cap = sf.max_mbps if sf.max_mbps > 0.1 else 0.1
            headroom_frac = 1.0 - (rate_mbps / cap)
            if headroom_frac < 0.0:
                headroom_frac = 0.0
            d = sf.deficit + qb * sf.weight
            if d > qb4:
                d = qb4
            sf.deficit = d
            score = d + headroom_frac * 900.0 - (sf.rtt_ms - best_rtt) * 180.0
            if score > best_score:
                best_score = score
                best_sf = sf

        if best_sf is None:
            best_sf = candidates[0]

        d_after = best_sf.deficit - packet_bytes
        best_sf.deficit = d_after if d_after > 0.0 else 0.0
        best_sf.record_tx(packet_bytes, ts)
        self._rr_idx = (rr + 1) % len(actives)
        return best_sf

    def record_probe_ack(self, subflow_id: int, rtt_ms: float, now: Optional[float] = None) -> None:
        ts = time.monotonic() if now is None else now
        sf = self.subflows.get(subflow_id)
        if sf is None:
            return
        sf.last_rx_at = ts
        sf.consecutive_probe_timeouts = 0
        if sf.base_rtt_ms <= 0 or rtt_ms < sf.base_rtt_ms:
            sf.base_rtt_ms = rtt_ms
        sf.rtt_ms = 0.7 * sf.rtt_ms + 0.3 * rtt_ms
        sf.owd_ms = sf.rtt_ms * 0.5
        sf._recent_probe_rtt_sum += rtt_ms
        sf._recent_probe_rtt_cnt += 1

    def _update_correlated_congestion(self, now: float) -> bool:
        """Detect shared-bottleneck correlated loss across active subflows."""
        cutoff = now - self.correlated_window_sec
        stale = [sid for sid, t in self._degrade_events.items() if t < cutoff]
        for sid in stale:
            del self._degrade_events[sid]

        actives = self.active_subflows()
        if len(actives) < 3:
            self.correlated_congestion_active = False
            return False

        degraded_active = 0
        for sf in actives:
            t_deg = self._degrade_events.get(sf.subflow_id)
            if (t_deg is not None and t_deg >= cutoff) or sf._prev_window_loss >= self.soft_degrade_loss:
                degraded_active += 1

        is_corr = (degraded_active / len(actives)) >= self.correlated_ratio
        if is_corr and not self.correlated_congestion_active:
            self.correlated_congestion_events += 1
        self.correlated_congestion_active = is_corr
        return is_corr

    def record_feedback(
        self,
        subflow_id: int,
        loss_rate: float,
        rtt_ms: Optional[float] = None,
        now: Optional[float] = None,
    ) -> Optional[SwitchEvent]:
        """Update subflow health and execute 3-tier degradation check."""
        ts = time.monotonic() if now is None else now
        sf = self.subflows.get(subflow_id)
        if sf is None:
            return None

        prev_loss = sf._prev_window_loss
        sf._prev_window_loss = loss_rate
        sf.loss_ewma = 0.45 * loss_rate + 0.55 * sf.loss_ewma
        if rtt_ms is not None:
            if sf.base_rtt_ms <= 0 or rtt_ms < sf.base_rtt_ms:
                sf.base_rtt_ms = rtt_ms
            sf.rtt_ms = 0.65 * sf.rtt_ms + 0.35 * rtt_ms
            sf.owd_ms = sf.rtt_ms * 0.5
            if loss_rate < 0.99:
                sf.last_rx_at = ts

        if sf.state != SubflowState.ACTIVE:
            return None

        rtt_degraded = sf.base_rtt_ms > 0 and sf.rtt_ms > 1.5 * sf.base_rtt_ms
        is_degraded = (
            loss_rate >= self.soft_degrade_loss
            or sf.loss_ewma >= self.hard_blackhole_loss
            or rtt_degraded
        )
        if is_degraded:
            self._degrade_events[subflow_id] = ts
        else:
            self._degrade_events.pop(subflow_id, None)
        self._update_correlated_congestion(ts)

        # Tier 3: Hard blackhole (>= 45% loss)
        if loss_rate >= self.hard_blackhole_loss or sf.loss_ewma >= self.hard_blackhole_loss:
            return self.promote_standby(subflow_id, reason="HARD_BLACKHOLE", now=ts)

        # Tier 2: Proactive eviction (+15pp sudden loss jump to >=30% or 3 probe timeouts)
        if (loss_rate - prev_loss) >= self.evict_loss_jump and loss_rate >= 0.30:
            return self.promote_standby(subflow_id, reason="PROACTIVE_EVICT", now=ts)
        if sf.consecutive_probe_timeouts >= 3:
            return self.promote_standby(subflow_id, reason="PROACTIVE_EVICT", now=ts)

        # Tier 1: Soft degrade (>30% loss or >1.5x base RTT for 2 consecutive windows)
        if loss_rate > self.soft_degrade_loss or rtt_degraded:
            sf.soft_degrade_windows += 1
        else:
            sf.soft_degrade_windows = 0

        return None

    def record_probe_timeout(self, subflow_id: int, now: Optional[float] = None) -> Optional[SwitchEvent]:
        ts = time.monotonic() if now is None else now
        sf = self.subflows.get(subflow_id)
        if sf is None or sf.state != SubflowState.ACTIVE:
            return None
        sf.consecutive_probe_timeouts += 1
        self._degrade_events[subflow_id] = ts
        self._update_correlated_congestion(ts)
        if (ts - sf.last_rx_at) >= self.hard_blackhole_silence_sec:
            return self.promote_standby(subflow_id, reason="HARD_BLACKHOLE", now=ts)
        if sf.consecutive_probe_timeouts >= 3:
            return self.promote_standby(subflow_id, reason="PROACTIVE_EVICT", now=ts)
        return None

    def promote_standby(
        self,
        old_subflow_id: int,
        reason: str = "HARD_BLACKHOLE",
        now: Optional[float] = None,
    ) -> Optional[SwitchEvent]:
        """Make-Before-Break (< 1 RTT) promote a STANDBY subflow and quarantine the old one."""
        t0 = time.perf_counter()
        ts = time.monotonic() if now is None else now
        old_sf = self.subflows.get(old_subflow_id)
        if old_sf is None or old_sf.state != SubflowState.ACTIVE:
            return None

        # Suppress failover thrashing during shared-bottleneck correlated congestion
        if reason != "PROACTIVE_HOP":
            is_corr = self._update_correlated_congestion(ts)
            if is_corr:
                self.suppressed_failovers += 1
                return None
            if len(self.active_subflows()) >= 3 and (ts - self._last_failover_ts) < self.min_failover_interval_sec:
                self.suppressed_failovers += 1
                return None

        standbys = self.standby_subflows()
        if not standbys:
            return None

        # Pick healthiest standby (lowest RTT, lowest loss)
        standbys.sort(key=lambda s: (s.loss_ewma, s.rtt_ms))
        new_sf = standbys[0]

        new_sf.state = SubflowState.ACTIVE
        new_sf.activated_at = ts
        new_sf.bytes_since_hop = 0
        new_sf.consecutive_probe_timeouts = 0
        new_sf.soft_degrade_windows = 0
        new_sf.last_rx_at = ts
        new_sf.next_hop_at = self._schedule_next_hop(ts)

        # Old subflow drains briefly (2*RTT_max capped at 100ms) then enters 240s silent COOLDOWN
        if reason == "PROACTIVE_HOP":
            drain_sec = min(0.100, max(0.020, 2.0 * max(old_sf.rtt_ms, 10.0) / 1000.0))
            old_sf.state = SubflowState.DRAIN
            old_sf.drain_until = ts + drain_sec
            old_sf.cooldown_until = old_sf.drain_until + self.cooldown_sec
            self.proactive_hops += 1
        else:
            # Immediate cutover on blackhole/eviction; zero keepalives during 240s quarantine
            old_sf.state = SubflowState.COOLDOWN
            old_sf.drain_until = ts
            old_sf.cooldown_until = ts + self.cooldown_sec
            self.failover_switches += 1
            self._last_failover_ts = ts

        switch_ms = (time.perf_counter() - t0) * 1000.0
        ev = SwitchEvent(
            timestamp=ts,
            old_id=old_sf.subflow_id,
            new_id=new_sf.subflow_id,
            old_tuple=old_sf.five_tuple_str,
            new_tuple=new_sf.five_tuple_str,
            reason=reason,
            switch_latency_ms=round(switch_ms, 4),
        )
        self.switch_events.append(ev)
        return ev

    def maintenance_tick(self, now: Optional[float] = None) -> List[SwitchEvent]:
        """Advance DRAIN->COOLDOWN, detect hard silence blackholes, trigger proactive hops."""
        ts = time.monotonic() if now is None else now
        events: List[SwitchEvent] = []

        for sf in list(self.subflows.values()):
            if sf.state == SubflowState.DRAIN and ts >= sf.drain_until:
                sf.state = SubflowState.COOLDOWN
                sf.cooldown_until = ts + self.cooldown_sec
            elif sf.state == SubflowState.COOLDOWN and ts >= sf.cooldown_until:
                # Re-eligible for re-warming only after full 240s silent quarantine
                sf.state = SubflowState.STANDBY
                sf.loss_ewma = 0.0
                sf._prev_window_loss = 0.0
                sf.consecutive_probe_timeouts = 0
                sf.soft_degrade_windows = 0
                sf.bytes_since_hop = 0
                sf.last_rx_at = ts

        actives = self.active_subflows()
        for sf in actives:
            # Hard blackhole silence check (>= 300ms zero feedback)
            if (ts - sf.last_rx_at) >= self.hard_blackhole_silence_sec and sf.packets_sent > 5:
                self._degrade_events[sf.subflow_id] = ts
        self._update_correlated_congestion(ts)

        for sf in list(actives):
            # Hard blackhole silence check (>= 300ms zero feedback)
            if (ts - sf.last_rx_at) >= self.hard_blackhole_silence_sec and sf.packets_sent > 5:
                ev = self.promote_standby(sf.subflow_id, reason="HARD_BLACKHOLE", now=ts)
                if ev is not None:
                    events.append(ev)
                continue

            # Proactive Make-Before-Break port hop (T_hop OR B_hop)
            if ts >= sf.next_hop_at or (self.b_hop_bytes > 0 and sf.bytes_since_hop >= self.b_hop_bytes):
                ev = self.promote_standby(sf.subflow_id, reason="PROACTIVE_HOP", now=ts)
                if ev is not None:
                    events.append(ev)

        return events

    def summary(self) -> Dict[str, object]:
        return {
            "active_count": len(self.active_subflows()),
            "standby_count": len(self.standby_subflows()),
            "cooldown_count": len(self.cooldown_subflows()),
            "proactive_hops": self.proactive_hops,
            "failover_switches": self.failover_switches,
            "correlated_congestion_events": self.correlated_congestion_events,
            "suppressed_failovers": self.suppressed_failovers,
            "correlated_congestion_active": self.correlated_congestion_active,
            "switch_events": [
                {
                    "old_id": e.old_id,
                    "new_id": e.new_id,
                    "old_tuple": e.old_tuple,
                    "new_tuple": e.new_tuple,
                    "reason": e.reason,
                    "switch_latency_ms": e.switch_latency_ms,
                }
                for e in self.switch_events
            ],
        }
