"""Bidirectional loss-decoupled adaptive bandwidth controller (pure Python 3 stdlib).

Supports arbitrary symmetric and asymmetric links from 2 Mbps up to 1500+ Mbps
without hardcoded 20M/50M ceilings.

Key mechanisms:
  - Sliding-window min OWD (default 15 s) with EWMA queueing delay d_q.
  - Loss-decoupled delivery estimation: random/ISP loss with d_q < 2.0 ms is
    inverted to estimate clean link capacity; queueing saturation (d_q >=
    drain_dq_ms or correlated_congestion) strictly disables loss inflation and
    clamps c_est using raw delivery rate.
  - 4-phase state machine: STARTUP (RTT-paced 1.28x/round, anchored to clean
    delivery) -> DRAIN (0.75x) -> CRUISE (0.88x) <-> PROBE_BW (1.25x for
    ~0.4 s, escalating 1.35x on clean growth).
  - Congestion-gated FEC cap (max_allowed_fec_level <= 2 when congested) and
    joint video bitrate budget guaranteeing:
        video_target_mbps * encap_overhead * (1 + current_fec_redundancy) <= wire_budget_mbps
"""

from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Deque, Dict, List, Optional, Tuple


class BWPhase(str, Enum):
    STARTUP = "STARTUP"
    DRAIN = "DRAIN"
    CRUISE = "CRUISE"
    PROBE_BW = "PROBE_BW"


@dataclass
class BandwidthDecision:
    phase: BWPhase
    c_est_mbps: float
    wire_budget_mbps: float
    video_target_mbps: float
    max_allowed_fec_level: int
    recommended_k_active: int
    is_congested: bool
    dq_ms: float
    probe_rate_mbps: float


class AdaptiveBandwidthController:
    """Loss-decoupled unidirectional adaptive bandwidth controller."""

    def __init__(
        self,
        initial_mbps: float = 10.0,
        min_mbps: float = 2.0,
        max_mbps: float = 1000.0,
        encap_overhead: float = 1.12,
        per_tuple_limit_mbps: float = 3.8,
        k_min: int = 4,
        k_max: int = 32,
        drain_dq_ms: float = 3.5,
        backoff_dq_ms: float = 6.0,
        probe_interval_sec: float = 5.0,
        *,
        min_owd_window_sec: float = 15.0,
        owd_bucket_sec: float = 0.25,
        drain_timeout_sec: float = 0.45,
        clamp_cooldown_sec: Optional[float] = None,
        fec_gate_hold_sec: float = 3.0,
        probe_duration_sec: float = 0.40,
        min_video_mbps: float = 1.0,
        dq_ewma_alpha: float = 0.50,
        startup_gain: float = 1.28,
    ) -> None:
        self.min_mbps = max(0.1, float(min_mbps))
        self.max_mbps = max(self.min_mbps, float(max_mbps))
        self.initial_mbps = self._clamp(float(initial_mbps), self.min_mbps, self.max_mbps)
        self.encap_overhead = max(1.0, float(encap_overhead))
        self.per_tuple_limit_mbps = max(0.1, float(per_tuple_limit_mbps))
        self.k_min = max(1, int(k_min))
        self.k_max = max(self.k_min, int(k_max))
        self.drain_dq_ms = max(0.5, float(drain_dq_ms))
        self.backoff_dq_ms = max(self.drain_dq_ms, float(backoff_dq_ms))
        self.probe_interval_sec = max(0.1, float(probe_interval_sec))
        self.min_owd_window_sec = max(1.0, float(min_owd_window_sec))
        self.owd_bucket_sec = max(0.05, float(owd_bucket_sec))
        self.drain_timeout_sec = max(0.05, float(drain_timeout_sec))
        self.clamp_cooldown_sec = (
            max(0.50, self.drain_timeout_sec)
            if clamp_cooldown_sec is None
            else max(0.05, float(clamp_cooldown_sec))
        )
        self.fec_gate_hold_sec = max(0.0, float(fec_gate_hold_sec))
        self.probe_duration_sec = max(0.05, float(probe_duration_sec))
        self.min_video_mbps = max(0.1, float(min_video_mbps))
        self.dq_ewma_alpha = self._clamp(float(dq_ewma_alpha), 0.05, 1.0)
        self.startup_gain = max(1.05, float(startup_gain))

        # Public state
        self.phase: BWPhase = BWPhase.STARTUP
        self.c_est_mbps: float = self.initial_mbps
        self.wire_budget_mbps: float = self.initial_mbps
        self.probe_rate_mbps: float = self.initial_mbps
        self.min_owd_ms: Optional[float] = None
        self.last_dq_ms: float = 0.0
        self.last_clean_delivery_mbps: float = 0.0
        self.is_congested: bool = False
        self.congestion_events: int = 0
        self.probe_success_events: int = 0
        self.updates: int = 0

        # Internal state
        self._owd_buckets: Deque[Tuple[int, float]] = deque()
        self._dq_initialized: bool = False
        self._phase_entered_at: Optional[float] = None
        self._last_probe_at: Optional[float] = None
        self._probe_started_at: float = 0.0
        self._probe_base_c_est: float = self.initial_mbps
        self._probe_base_delivery: float = 0.0
        self._probe_peak_delivery: float = 0.0
        self._probe_rate_mbps: float = self.initial_mbps
        self._startup_best_delivery: float = 0.0
        self._startup_max_clean_delivery: float = 0.0
        self._startup_last_offered: float = 0.0
        self._startup_last_step_ts: Optional[float] = None
        self._plateau_rounds: int = 0
        self._last_clamp_ts: Optional[float] = None
        self._policer_ignore_until: float = -1e18
        self._fec_gate_until: float = -1e18
        self._last_ts: Optional[float] = None
        self._last_decision: Optional[BandwidthDecision] = None

    @staticmethod
    def _clamp(value: float, lo: float, hi: float) -> float:
        if value < lo:
            return lo
        if value > hi:
            return hi
        return value

    def reset(self, initial_mbps: Optional[float] = None, now: Optional[float] = None) -> None:
        if initial_mbps is not None:
            self.initial_mbps = self._clamp(float(initial_mbps), self.min_mbps, self.max_mbps)
        ts = time.monotonic() if now is None else float(now)
        self.phase = BWPhase.STARTUP
        self.c_est_mbps = self.initial_mbps
        self.wire_budget_mbps = self.initial_mbps
        self.probe_rate_mbps = self.initial_mbps
        self.min_owd_ms = None
        self.last_dq_ms = 0.0
        self.last_clean_delivery_mbps = 0.0
        self.is_congested = False
        self.congestion_events = 0
        self.probe_success_events = 0
        self.updates = 0
        self._owd_buckets.clear()
        self._dq_initialized = False
        self._phase_entered_at = ts
        self._last_probe_at = ts
        self._probe_started_at = ts
        self._probe_base_c_est = self.initial_mbps
        self._probe_base_delivery = 0.0
        self._probe_peak_delivery = 0.0
        self._probe_rate_mbps = self.initial_mbps
        self._startup_best_delivery = 0.0
        self._startup_max_clean_delivery = 0.0
        self._startup_last_offered = 0.0
        self._startup_last_step_ts = None
        self._plateau_rounds = 0
        self._last_clamp_ts = None
        self._policer_ignore_until = -1e18
        self._fec_gate_until = -1e18
        self._last_ts = ts
        self._last_decision = None

    def _update_owd(self, owd_ms: float, ts: float) -> Tuple[float, float]:
        """Update sliding-window min_owd_ms and return (raw_dq_ms, ewma_dq_ms)."""
        owd = max(0.0, float(owd_ms))
        bucket = int(ts / self.owd_bucket_sec)
        max_age_buckets = max(1, int(math.ceil(self.min_owd_window_sec / self.owd_bucket_sec)))
        cutoff = bucket - max_age_buckets

        while self._owd_buckets and self._owd_buckets[0][0] < cutoff:
            self._owd_buckets.popleft()

        if self._owd_buckets and bucket == self._owd_buckets[-1][0]:
            b_idx, b_min = self._owd_buckets[-1]
            if owd < b_min:
                self._owd_buckets[-1] = (b_idx, owd)
        elif self._owd_buckets and bucket < self._owd_buckets[-1][0]:
            # Slightly out-of-order timestamp: update matching bucket or latest
            updated = False
            for i in range(len(self._owd_buckets) - 1, -1, -1):
                if self._owd_buckets[i][0] == bucket:
                    if owd < self._owd_buckets[i][1]:
                        self._owd_buckets[i] = (bucket, owd)
                    updated = True
                    break
            if not updated and owd < self._owd_buckets[-1][1]:
                self._owd_buckets[-1] = (self._owd_buckets[-1][0], owd)
        else:
            self._owd_buckets.append((bucket, owd))

        min_owd = min(v for _, v in self._owd_buckets)
        self.min_owd_ms = min_owd
        raw_dq = max(0.0, owd - min_owd)

        if not self._dq_initialized:
            self.last_dq_ms = raw_dq
            self._dq_initialized = True
        else:
            a = self.dq_ewma_alpha
            self.last_dq_ms = a * raw_dq + (1.0 - a) * self.last_dq_ms
        return raw_dq, self.last_dq_ms

    def _enter_drain(self, ts: float) -> None:
        self.phase = BWPhase.DRAIN
        self._phase_entered_at = ts

    def _enter_cruise(self, ts: float) -> None:
        self.phase = BWPhase.CRUISE
        self._phase_entered_at = ts
        self._last_probe_at = ts

    def _enter_probe_bw(self, ts: float, base_delivery: float) -> None:
        self.phase = BWPhase.PROBE_BW
        self._phase_entered_at = ts
        self._probe_started_at = ts
        self._probe_base_c_est = self.c_est_mbps
        self._probe_base_delivery = max(0.0, base_delivery)
        self._probe_peak_delivery = 0.0
        self._probe_rate_mbps = min(self.max_mbps, self.c_est_mbps * 1.25)

    def _clamp_on_congestion(
        self,
        delivery_mbps: float,
        ts: float,
        severe: bool = False,
        policer: bool = False,
    ) -> bool:
        """Apply congestion clamp at most once per clamp_cooldown_sec window."""
        if (
            self._last_clamp_ts is not None
            and (ts - self._last_clamp_ts) < (self.clamp_cooldown_sec - 1e-6)
        ):
            return False
        if policer:
            deliv_cap = delivery_mbps * 0.92
            decay_floor = self.c_est_mbps * 0.72
        else:
            deliv_cap = delivery_mbps * (0.94 if severe else 0.96)
            decay_floor = self.c_est_mbps * (0.75 if severe else 0.80)
        self.c_est_mbps = max(self.min_mbps, min(self.c_est_mbps, max(deliv_cap, decay_floor)))
        self._last_clamp_ts = ts
        return True

    def _compute_decision(
        self,
        wire_budget_mbps: float,
        probe_rate_mbps: float,
        is_congested: bool,
        dq_ms: float,
        current_fec_redundancy: float,
        current_fec_level: int,
        ts: float,
    ) -> BandwidthDecision:
        wire_budget = self._clamp(wire_budget_mbps, self.min_mbps, self.max_mbps)
        probe_rate = self._clamp(probe_rate_mbps, self.min_mbps, self.max_mbps)

        if is_congested:
            self._fec_gate_until = max(self._fec_gate_until, ts + self.fec_gate_hold_sec)
        fec_gated = is_congested or (ts < self._fec_gate_until)
        fec_lvl = max(0, int(current_fec_level))
        max_allowed_fec_level = min(2, fec_lvl) if fec_gated else 4

        fec_r = max(0.0, float(current_fec_redundancy))
        denom = self.encap_overhead * (1.0 + fec_r)
        raw_video_budget = wire_budget / denom
        # Guarantee R_video * encap * (1 + r_fec) <= wire_budget even at min_mbps
        eff_min_video = min(self.min_video_mbps, raw_video_budget)
        video_target = self._clamp(raw_video_budget, eff_min_video, self.max_mbps)
        # Guard against floating-point overshoot by 1 ULP
        if video_target * denom > wire_budget:
            video_target = max(0.0, math.nextafter(video_target, 0.0))

        rec_k = int(math.ceil(wire_budget / self.per_tuple_limit_mbps))
        recommended_k = max(self.k_min, min(self.k_max, rec_k))

        self.wire_budget_mbps = wire_budget
        self.probe_rate_mbps = probe_rate
        self.is_congested = is_congested

        decision = BandwidthDecision(
            phase=self.phase,
            c_est_mbps=self.c_est_mbps,
            wire_budget_mbps=wire_budget,
            video_target_mbps=video_target,
            max_allowed_fec_level=max_allowed_fec_level,
            recommended_k_active=recommended_k,
            is_congested=is_congested,
            dq_ms=dq_ms,
            probe_rate_mbps=probe_rate,
        )
        self._last_decision = decision
        return decision

    def on_feedback(
        self,
        delivery_mbps: float,
        offered_mbps: float,
        owd_ms: float,
        loss_rate: float,
        burst_len: float = 1.0,
        correlated_congestion: bool = False,
        current_fec_redundancy: float = 0.25,
        current_fec_level: int = 1,
        now: Optional[float] = None,
    ) -> BandwidthDecision:
        del burst_len  # reserved for future burst-aware weighting
        ts = time.monotonic() if now is None else float(now)
        if self._phase_entered_at is None:
            self._phase_entered_at = ts
        if self._last_probe_at is None:
            self._last_probe_at = ts
        self._last_ts = ts
        self.updates += 1

        delivery = max(0.0, float(delivery_mbps))
        offered = max(0.0, float(offered_mbps))
        loss = self._clamp(float(loss_rate), 0.0, 1.0)
        corr = bool(correlated_congestion)

        raw_dq, dq_ms = self._update_owd(owd_ms, ts)

        # Real bottleneck congestion check (includes shallow-buffer hard policers
        # that drop >= 40% packets immediately without building queueing delay).
        # Guard against stale windowed loss_rate after STARTUP overshoot by requiring
        # active load (offered >= 0.85 * c_est) + shortfall (delivery < 0.75 * offered),
        # and ignoring stale loss for 2 * drain_timeout_sec after each policer clamp.
        stale_loss_ignored = ts < self._policer_ignore_until
        policer_by_loss = (
            (not stale_loss_ignored)
            and loss >= 0.40
            and offered >= 0.85 * self.c_est_mbps
            and delivery < 0.75 * offered
        )
        early_policer_by_loss = (
            (not stale_loss_ignored)
            and loss >= 0.25
            and offered >= 0.85 * self.c_est_mbps
            and delivery < 0.80 * offered
        )
        policer_congested = corr or policer_by_loss
        queue_congested = (dq_ms >= self.drain_dq_ms) or policer_congested
        severe_congested = (dq_ms >= self.backoff_dq_ms) or (corr and dq_ms >= self.drain_dq_ms)

        # Saturation evidence guard: distinguish real bottleneck saturation from
        # CPU/OS/GIL scheduling jitter where delivery tracks offered rate well below c_est.
        sat_denom = max(0.65, 1.0 - min(loss, 0.35))
        est_wire_delivery = delivery / sat_denom
        throughput_saturated = offered > 0.0 and (
            est_wire_delivery < 0.92 * offered
            or (offered >= self.c_est_mbps * 0.80 and est_wire_delivery < 0.96 * offered)
        )
        deep_queue_saturated = (
            offered >= self.c_est_mbps * 0.80
            and dq_ms >= max(self.backoff_dq_ms * 2.0, 12.0)
        )
        saturated = throughput_saturated or deep_queue_saturated

        # Loss-decoupled clean delivery estimate:
        # ONLY invert random/ISP loss when d_q < 2.0 ms, loss < 40%, and no correlated congestion.
        if dq_ms < 2.0 and raw_dq < 2.0 and not corr and loss < 0.40:
            loss_denom = max(0.50, 1.0 - min(loss, 0.35))
            clean_delivery = min(offered * 1.15, delivery / loss_denom) if offered > 0.0 else delivery
        else:
            clean_delivery = delivery
        self.last_clean_delivery_mbps = clean_delivery

        # Phase state machine
        early_policer_triggered = False
        if self.phase == BWPhase.STARTUP:
            if queue_congested:
                self.congestion_events += 1
                if policer_by_loss or (corr and (saturated or loss >= 0.20)):
                    if self._clamp_on_congestion(delivery, ts, policer=True) and policer_by_loss:
                        self._policer_ignore_until = ts + 2.0 * self.drain_timeout_sec
                elif saturated:
                    self._clamp_on_congestion(delivery, ts, severe=severe_congested)
                self._enter_drain(ts)
            elif early_policer_by_loss:
                # Early soft-policer exit: leave STARTUP immediately before overshooting
                self.congestion_events += 1
                self.c_est_mbps = max(self.min_mbps, delivery * 0.95)
                self._last_clamp_ts = ts
                self._policer_ignore_until = ts + 2.0 * self.drain_timeout_sec
                early_policer_triggered = True
                self._enter_drain(ts)
            else:
                # Track clean delivery anchor (only non-overshoot, real delivery samples).
                # When loss is low (< 15%), random-loss-inverted clean_delivery tracks real
                # capacity cleanly; between 15%-25% only raw delivery is trusted so shallow
                # policer drops cannot inflate the STARTUP overshoot cap.
                if not corr and dq_ms < 2.0 and raw_dq < 2.0 and loss < 0.25:
                    anchor_sample = clean_delivery if loss < 0.15 else delivery
                    if anchor_sample > self._startup_max_clean_delivery:
                        self._startup_max_clean_delivery = anchor_sample

                # Track delivery plateau (3 consecutive rounds with <12% gain despite offered rising)
                offered_rose = (
                    self._startup_last_offered > 0.0
                    and offered >= self._startup_last_offered * 1.05
                )
                if self._startup_best_delivery <= 0.0:
                    self._startup_best_delivery = clean_delivery
                    self._plateau_rounds = 0
                elif clean_delivery >= self._startup_best_delivery * 1.12:
                    self._startup_best_delivery = clean_delivery
                    self._plateau_rounds = 0
                elif offered_rose or offered > self._startup_best_delivery * 1.25:
                    self._plateau_rounds += 1
                self._startup_last_offered = max(self._startup_last_offered, offered)

                if self._plateau_rounds >= 3:
                    est = max(self._startup_best_delivery, delivery)
                    self.c_est_mbps = self._clamp(min(self.c_est_mbps, est) if est > 0 else self.c_est_mbps, self.min_mbps, self.max_mbps)
                    self._enter_drain(ts)
                elif self.c_est_mbps >= self.max_mbps * 0.999:
                    self.c_est_mbps = self.max_mbps
                    self._enter_drain(ts)
                else:
                    # RTT-paced STARTUP step interval avoids jumping multiple times per RTT
                    rtt_est_sec = 2.0 * (self.min_owd_ms or 0.0) / 1000.0
                    step_interval = max(0.12, 1.5 * rtt_est_sec)
                    can_step = (
                        self._startup_last_step_ts is None
                        or (ts - self._startup_last_step_ts) >= (step_interval - 1e-6)
                    )
                    # Only ramp multiplicatively when sender actually drives near current estimate
                    if can_step and (offered >= self.c_est_mbps * 0.80 or clean_delivery >= self.c_est_mbps * 0.80):
                        base_est = max(self.c_est_mbps, clean_delivery)
                        self.c_est_mbps = min(self.max_mbps, base_est * self.startup_gain)
                        self._startup_last_step_ts = ts
                    if self.c_est_mbps >= self.max_mbps * 0.999:
                        self.c_est_mbps = self.max_mbps
                        self._enter_drain(ts)

        elif self.phase == BWPhase.DRAIN:
            # Clamp at most once per DRAIN entry (already clamped on transition into DRAIN);
            # pacing at 0.75 * c_est actively drains the queue without cascading down to min_mbps.
            if (dq_ms < 1.5 and not corr) or (ts - self._phase_entered_at) >= self.drain_timeout_sec:
                self._enter_cruise(ts)

        elif self.phase == BWPhase.CRUISE:
            if queue_congested:
                self.congestion_events += 1
                if policer_by_loss or (corr and (saturated or loss >= 0.20)):
                    if self._clamp_on_congestion(delivery, ts, policer=True) and policer_by_loss:
                        self._policer_ignore_until = ts + 2.0 * self.drain_timeout_sec
                elif saturated:
                    self._clamp_on_congestion(delivery, ts, severe=severe_congested)
                self._enter_drain(ts)
            elif (
                (ts - self._last_probe_at) >= self.probe_interval_sec
                and self.c_est_mbps < self.max_mbps * 0.99
            ):
                self._enter_probe_bw(ts, base_delivery=clean_delivery)

        elif self.phase == BWPhase.PROBE_BW:
            if queue_congested:
                self.congestion_events += 1
                if policer_by_loss or (corr and (saturated or loss >= 0.20)):
                    if self._clamp_on_congestion(delivery, ts, policer=True) and policer_by_loss:
                        self._policer_ignore_until = ts + 2.0 * self.drain_timeout_sec
                elif saturated:
                    self._clamp_on_congestion(delivery, ts, severe=severe_congested)
                self._enter_drain(ts)
            else:
                if dq_ms < 3.0 and clean_delivery > self._probe_peak_delivery:
                    self._probe_peak_delivery = clean_delivery

                if (ts - self._probe_started_at) >= self.probe_duration_sec:
                    probe_ref = max(self._probe_base_c_est, self._probe_base_delivery)
                    sender_pushed = offered >= self._probe_rate_mbps * 0.80
                    if (
                        dq_ms < 3.0
                        and sender_pushed
                        and probe_ref > 0.0
                        and self._probe_peak_delivery >= probe_ref * 1.08
                    ):
                        # Headroom discovered! Promote c_est and continue 1.35x escalation.
                        self.c_est_mbps = min(self.max_mbps, max(self.c_est_mbps, self._probe_peak_delivery))
                        self.probe_success_events += 1
                        if self.c_est_mbps >= self.max_mbps * 0.999:
                            self.c_est_mbps = self.max_mbps
                            self._enter_cruise(ts)
                        else:
                            self._probe_base_c_est = self.c_est_mbps
                            self._probe_base_delivery = self._probe_peak_delivery
                            self._probe_peak_delivery = 0.0
                            self._probe_rate_mbps = min(self.max_mbps, self.c_est_mbps * 1.35)
                            self._probe_started_at = ts
                    else:
                        # No extra capacity observed; return calmly to CRUISE.
                        self._enter_cruise(ts)

        # Compute phase-appropriate pacing budget
        if self.phase == BWPhase.STARTUP:
            probe_rate = min(self.max_mbps, self.c_est_mbps * self.startup_gain)
            startup_cap = max(self.initial_mbps * 1.35, self._startup_max_clean_delivery * 1.35)
            wire_budget = min(self.c_est_mbps, probe_rate, startup_cap)
        elif self.phase == BWPhase.DRAIN:
            wire_budget = max(self.min_mbps, 0.75 * self.c_est_mbps)
            probe_rate = wire_budget
        elif self.phase == BWPhase.PROBE_BW:
            wire_budget = self._probe_rate_mbps
            probe_rate = self._probe_rate_mbps
        else:  # CRUISE
            wire_budget = max(self.min_mbps, 0.88 * self.c_est_mbps)
            probe_rate = min(self.max_mbps, 1.25 * self.c_est_mbps)

        is_congested = bool(
            queue_congested
            or early_policer_triggered
            or (self.phase == BWPhase.DRAIN and dq_ms >= 1.5)
        )
        return self._compute_decision(
            wire_budget_mbps=wire_budget,
            probe_rate_mbps=probe_rate,
            is_congested=is_congested,
            dq_ms=dq_ms,
            current_fec_redundancy=current_fec_redundancy,
            current_fec_level=current_fec_level,
            ts=ts,
        )

    def snapshot(self) -> Dict[str, object]:
        last = self._last_decision
        return {
            "phase": self.phase.value,
            "c_est_mbps": round(self.c_est_mbps, 3),
            "wire_budget_mbps": round(self.wire_budget_mbps, 3),
            "video_target_mbps": round(last.video_target_mbps, 3) if last is not None else 0.0,
            "max_allowed_fec_level": last.max_allowed_fec_level if last is not None else 4,
            "recommended_k_active": last.recommended_k_active if last is not None else self.k_min,
            "is_congested": self.is_congested,
            "dq_ms": round(self.last_dq_ms, 3),
            "min_owd_ms": round(self.min_owd_ms, 3) if self.min_owd_ms is not None else None,
            "probe_rate_mbps": round(self.probe_rate_mbps, 3),
            "congestion_events": self.congestion_events,
            "probe_success_events": self.probe_success_events,
            "updates": self.updates,
        }


class BidirectionalBandwidthManager:
    """Manages independent downlink (Host->Client) and uplink (Client->Host) controllers."""

    def __init__(
        self,
        *,
        initial_mbps: float = 10.0,
        min_mbps: float = 2.0,
        max_mbps: float = 1000.0,
        encap_overhead: float = 1.12,
        per_tuple_limit_mbps: float = 3.8,
        k_min: int = 4,
        k_max: int = 32,
        drain_dq_ms: float = 3.5,
        backoff_dq_ms: float = 6.0,
        probe_interval_sec: float = 5.0,
        startup_gain: float = 1.28,
        history_maxlen: int = 512,
        downlink_controller: Optional[AdaptiveBandwidthController] = None,
        uplink_controller: Optional[AdaptiveBandwidthController] = None,
    ) -> None:
        common = dict(
            initial_mbps=initial_mbps,
            min_mbps=min_mbps,
            max_mbps=max_mbps,
            encap_overhead=encap_overhead,
            per_tuple_limit_mbps=per_tuple_limit_mbps,
            k_min=k_min,
            k_max=k_max,
            drain_dq_ms=drain_dq_ms,
            backoff_dq_ms=backoff_dq_ms,
            probe_interval_sec=probe_interval_sec,
            startup_gain=startup_gain,
        )
        self.downlink: AdaptiveBandwidthController = (
            downlink_controller if downlink_controller is not None else AdaptiveBandwidthController(**common)
        )
        self.uplink: AdaptiveBandwidthController = (
            uplink_controller if uplink_controller is not None else AdaptiveBandwidthController(**common)
        )
        self.history_maxlen = max(1, int(history_maxlen))
        self.downlink_history: List[BandwidthDecision] = []
        self.uplink_history: List[BandwidthDecision] = []

    def _append_history(self, history: List[BandwidthDecision], decision: BandwidthDecision) -> None:
        history.append(decision)
        if len(history) > self.history_maxlen:
            del history[:-self.history_maxlen]

    def on_downlink_feedback(
        self,
        delivery_mbps: float,
        offered_mbps: float,
        owd_ms: float,
        loss_rate: float,
        burst_len: float = 1.0,
        correlated_congestion: bool = False,
        current_fec_redundancy: float = 0.25,
        current_fec_level: int = 1,
        now: Optional[float] = None,
    ) -> BandwidthDecision:
        dec = self.downlink.on_feedback(
            delivery_mbps=delivery_mbps,
            offered_mbps=offered_mbps,
            owd_ms=owd_ms,
            loss_rate=loss_rate,
            burst_len=burst_len,
            correlated_congestion=correlated_congestion,
            current_fec_redundancy=current_fec_redundancy,
            current_fec_level=current_fec_level,
            now=now,
        )
        self._append_history(self.downlink_history, dec)
        return dec

    def on_uplink_feedback(
        self,
        delivery_mbps: float,
        offered_mbps: float,
        owd_ms: float,
        loss_rate: float,
        burst_len: float = 1.0,
        correlated_congestion: bool = False,
        current_fec_redundancy: float = 0.25,
        current_fec_level: int = 1,
        now: Optional[float] = None,
    ) -> BandwidthDecision:
        dec = self.uplink.on_feedback(
            delivery_mbps=delivery_mbps,
            offered_mbps=offered_mbps,
            owd_ms=owd_ms,
            loss_rate=loss_rate,
            burst_len=burst_len,
            correlated_congestion=correlated_congestion,
            current_fec_redundancy=current_fec_redundancy,
            current_fec_level=current_fec_level,
            now=now,
        )
        self._append_history(self.uplink_history, dec)
        return dec

    def summary(self) -> Dict[str, object]:
        return {
            "downlink": self.downlink.snapshot(),
            "uplink": self.uplink.snapshot(),
            "downlink_history_count": len(self.downlink_history),
            "uplink_history_count": len(self.uplink_history),
        }
