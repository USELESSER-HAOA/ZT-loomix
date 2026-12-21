"""Unit tests for bidirectional adaptive bandwidth control and correlated-loss guard."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from hysterianet.bandwidth_adapt import (
    AdaptiveBandwidthController,
    BWPhase,
    BandwidthDecision,
    BidirectionalBandwidthManager,
)
from hysterianet.pacer import SubflowInfo, SubflowScheduler, SubflowState


class _TokenBucketLink:
    """Deterministic bottleneck link model with queueing delay, tail-drop & random ISP loss."""

    def __init__(
        self,
        capacity_mbps: float,
        base_owd_ms: float = 15.0,
        random_loss: float = 0.0,
        buffer_ms: float = 40.0,
    ) -> None:
        self.capacity_mbps = float(capacity_mbps)
        self.base_owd_ms = float(base_owd_ms)
        self.random_loss = float(random_loss)
        self.buffer_ms = float(buffer_ms)
        self.queue_mbit = 0.0

    def set_capacity(self, capacity_mbps: float) -> None:
        self.capacity_mbps = max(0.5, float(capacity_mbps))
        max_q = self.capacity_mbps * (self.buffer_ms / 1000.0)
        if self.queue_mbit > max_q:
            self.queue_mbit = max_q

    def step(self, offered_mbps: float, dt_sec: float) -> tuple[float, float, float]:
        """Advance fluid-queue bottleneck link by dt_sec.

        Returns (delivery_mbps, owd_ms, total_loss_rate).
        """
        sent_mbit = max(0.0, offered_mbps) * dt_sec
        max_q_mbit = self.capacity_mbps * (self.buffer_ms / 1000.0)
        cap_drain_mbit = self.capacity_mbps * dt_sec

        # Continuous fluid queue: service at capacity_mbps with tail-drop at max_q_mbit
        end_q = self.queue_mbit + sent_mbit - cap_drain_mbit
        if end_q > max_q_mbit:
            dropped_mbit = end_q - max_q_mbit
            self.queue_mbit = max_q_mbit
            served_mbit = cap_drain_mbit
        elif end_q < 0.0:
            dropped_mbit = 0.0
            served_mbit = self.queue_mbit + sent_mbit
            self.queue_mbit = 0.0
        else:
            dropped_mbit = 0.0
            served_mbit = cap_drain_mbit
            self.queue_mbit = end_q

        # Apply pure random/ISP loss downstream of bottleneck
        delivered_mbit = served_mbit * (1.0 - self.random_loss)
        delivery_mbps = delivered_mbit / dt_sec if dt_sec > 0 else 0.0
        owd_ms = self.base_owd_ms + (self.queue_mbit / self.capacity_mbps) * 1000.0

        if sent_mbit > 0.0:
            cong_loss = dropped_mbit / sent_mbit
            total_loss = 1.0 - (1.0 - cong_loss) * (1.0 - self.random_loss)
        else:
            total_loss = self.random_loss
        return delivery_mbps, owd_ms, total_loss


def _check_budget_invariant(
    tc: unittest.TestCase,
    dec: BandwidthDecision,
    encap_overhead: float,
    fec_redundancy: float,
) -> None:
    lhs = dec.video_target_mbps * encap_overhead * (1.0 + fec_redundancy)
    tc.assertLessEqual(
        lhs,
        dec.wire_budget_mbps + 1e-9,
        f"Budget invariant violated: {lhs:.6f} > {dec.wire_budget_mbps:.6f}",
    )


class TestAdaptiveBandwidthController(unittest.TestCase):
    def test_scenario_1_20mbps_with_10pct_random_loss_encoder_requests_50(self) -> None:
        """20 Mbps link + 10% random UDP loss, encoder requesting 50 Mbps."""
        encap = 1.12
        fec_r = 1.0  # L4 (+100%) requested aggressively
        fec_lvl = 4
        ctrl = AdaptiveBandwidthController(
            initial_mbps=10.0,
            min_mbps=2.0,
            max_mbps=1000.0,
            encap_overhead=encap,
            per_tuple_limit_mbps=3.8,
            k_min=4,
            k_max=32,
            probe_interval_sec=5.0,
        )
        link = _TokenBucketLink(capacity_mbps=20.0, base_owd_ms=15.0, random_loss=0.10, buffer_ms=40.0)

        t = 0.0
        dt = 0.05
        offered = 10.0
        congested_fec_caps: list[int] = []
        last_dec: BandwidthDecision | None = None

        for _ in range(160):  # 8.0 seconds
            deliv, owd, loss = link.step(offered, dt)
            dec = ctrl.on_feedback(
                delivery_mbps=deliv,
                offered_mbps=offered,
                owd_ms=owd,
                loss_rate=loss,
                burst_len=1.0,
                correlated_congestion=False,
                current_fec_redundancy=fec_r,
                current_fec_level=fec_lvl,
                now=t,
            )
            _check_budget_invariant(self, dec, encap, fec_r)
            if dec.is_congested:
                congested_fec_caps.append(dec.max_allowed_fec_level)
                self.assertLessEqual(dec.max_allowed_fec_level, 2)
            # Encoder wants 50 Mbps, paced by controller wire_budget
            offered = min(50.0, dec.wire_budget_mbps)
            last_dec = dec
            t += dt

        assert last_dec is not None
        self.assertGreater(len(congested_fec_caps), 0, "Expected at least one congested event during probing")
        self.assertGreaterEqual(last_dec.c_est_mbps, 16.0)
        self.assertLessEqual(last_dec.c_est_mbps, 22.0)
        self.assertLessEqual(last_dec.wire_budget_mbps, 20.0)
        self.assertGreaterEqual(last_dec.recommended_k_active, 4)

    def test_scenario_2_asymmetric_200m_down_20m_up_10pct_loss(self) -> None:
        """200 Mbps downlink / 20 Mbps uplink asymmetric + 10% random loss."""
        mgr = BidirectionalBandwidthManager(
            initial_mbps=10.0,
            min_mbps=2.0,
            max_mbps=1000.0,
            encap_overhead=1.12,
            per_tuple_limit_mbps=3.8,
            k_min=4,
            k_max=64,
            probe_interval_sec=4.0,
        )
        dl_link = _TokenBucketLink(capacity_mbps=200.0, base_owd_ms=15.0, random_loss=0.10, buffer_ms=40.0)
        ul_link = _TokenBucketLink(capacity_mbps=20.0, base_owd_ms=18.0, random_loss=0.10, buffer_ms=40.0)

        t = 0.0
        dt = 0.05
        dl_offered = 10.0
        ul_offered = 10.0
        dl_dec = ul_dec = None

        for _ in range(160):  # 8.0 s
            d_deliv, d_owd, d_loss = dl_link.step(dl_offered, dt)
            dl_dec = mgr.on_downlink_feedback(
                delivery_mbps=d_deliv,
                offered_mbps=dl_offered,
                owd_ms=d_owd,
                loss_rate=d_loss,
                current_fec_redundancy=0.33,
                current_fec_level=2,
                now=t,
            )
            dl_offered = dl_dec.wire_budget_mbps

            u_deliv, u_owd, u_loss = ul_link.step(ul_offered, dt)
            ul_dec = mgr.on_uplink_feedback(
                delivery_mbps=u_deliv,
                offered_mbps=ul_offered,
                owd_ms=u_owd,
                loss_rate=u_loss,
                current_fec_redundancy=0.33,
                current_fec_level=2,
                now=t,
            )
            ul_offered = ul_dec.wire_budget_mbps
            t += dt

        assert dl_dec is not None and ul_dec is not None
        self.assertGreater(dl_dec.c_est_mbps, 150.0)
        self.assertGreaterEqual(ul_dec.c_est_mbps, 15.0)
        self.assertLessEqual(ul_dec.c_est_mbps, 22.0)

        summary = mgr.summary()
        self.assertIn("downlink", summary)
        self.assertIn("uplink", summary)
        self.assertEqual(summary["downlink_history_count"], 160)
        self.assertEqual(summary["uplink_history_count"], 160)

    def test_scenario_3_1000mbps_with_5pct_loss_no_20m_ceiling(self) -> None:
        """1000 Mbps symmetric + 5% loss starting from 10 Mbps -> converges >= 800 Mbps."""
        ctrl = AdaptiveBandwidthController(
            initial_mbps=10.0,
            min_mbps=2.0,
            max_mbps=1000.0,
            encap_overhead=1.12,
            per_tuple_limit_mbps=3.8,
            k_min=4,
            k_max=300,
        )
        link = _TokenBucketLink(capacity_mbps=1000.0, base_owd_ms=10.0, random_loss=0.05, buffer_ms=25.0)

        t = 0.0
        dt = 0.05
        offered = 10.0
        last_dec: BandwidthDecision | None = None

        for _ in range(80):  # 4.0 s
            deliv, owd, loss = link.step(offered, dt)
            last_dec = ctrl.on_feedback(
                delivery_mbps=deliv,
                offered_mbps=offered,
                owd_ms=owd,
                loss_rate=loss,
                current_fec_redundancy=0.25,
                current_fec_level=1,
                now=t,
            )
            _check_budget_invariant(self, last_dec, 1.12, 0.25)
            offered = last_dec.wire_budget_mbps
            t += dt

        assert last_dec is not None
        self.assertGreaterEqual(last_dec.c_est_mbps, 800.0)
        self.assertGreaterEqual(last_dec.wire_budget_mbps, 700.0)
        self.assertGreater(last_dec.recommended_k_active, 180)

    def test_scenario_4_dynamic_step_20m_to_200m_to_30m(self) -> None:
        """Dynamic link step: 20 Mbps -> 200 Mbps -> 30 Mbps."""
        ctrl = AdaptiveBandwidthController(
            initial_mbps=10.0,
            min_mbps=2.0,
            max_mbps=1000.0,
            encap_overhead=1.12,
            per_tuple_limit_mbps=3.8,
            k_min=4,
            k_max=64,
            probe_interval_sec=2.0,
        )
        link = _TokenBucketLink(capacity_mbps=20.0, base_owd_ms=15.0, random_loss=0.05, buffer_ms=40.0)

        t = 0.0
        dt = 0.05
        offered = 10.0
        saw_probe_bw = False
        peak_after_step_up = 0.0

        def run_for(seconds: float) -> BandwidthDecision:
            nonlocal t, offered, saw_probe_bw, peak_after_step_up
            steps = int(round(seconds / dt))
            dec = None
            for _ in range(steps):
                deliv, owd, loss = link.step(offered, dt)
                dec = ctrl.on_feedback(
                    delivery_mbps=deliv,
                    offered_mbps=offered,
                    owd_ms=owd,
                    loss_rate=loss,
                    current_fec_redundancy=0.25,
                    current_fec_level=1,
                    now=t,
                )
                if dec.phase == BWPhase.PROBE_BW:
                    saw_probe_bw = True
                if link.capacity_mbps >= 150.0 and dec.c_est_mbps > peak_after_step_up:
                    peak_after_step_up = dec.c_est_mbps
                offered = dec.wire_budget_mbps
                t += dt
            assert dec is not None
            return dec

        # Phase A: settle at 20 Mbps
        dec_20 = run_for(4.0)
        self.assertGreaterEqual(dec_20.c_est_mbps, 16.0)
        self.assertLessEqual(dec_20.c_est_mbps, 22.0)

        # Phase B: step up to 200 Mbps -> PROBE_BW climbs > 140 Mbps
        link.set_capacity(200.0)
        dec_200 = run_for(8.0)
        self.assertTrue(saw_probe_bw, "Expected PROBE_BW phase to trigger upward discovery")
        self.assertGreater(peak_after_step_up, 140.0)
        self.assertGreater(dec_200.c_est_mbps, 140.0)

        # Phase C: step down to 30 Mbps -> drains cleanly into [20, 32] Mbps
        link.set_capacity(30.0)
        dec_30 = run_for(5.0)
        self.assertGreaterEqual(dec_30.c_est_mbps, 20.0)
        self.assertLessEqual(dec_30.c_est_mbps, 32.0)

    def test_startup_plateau_exit_and_min_owd_window_refresh(self) -> None:
        """Shallow-buffer policer triggers plateau exit; 15s min_owd window refreshes on route shift."""
        ctrl = AdaptiveBandwidthController(initial_mbps=10.0, min_mbps=2.0, max_mbps=500.0)
        t = 0.0
        # Flat delivery at 20 Mbps while offered keeps growing, zero queueing delay
        for offered in (20.0, 25.0, 32.0, 42.0, 55.0):
            dec = ctrl.on_feedback(
                delivery_mbps=19.5,
                offered_mbps=offered,
                owd_ms=15.0,
                loss_rate=0.0,
                now=t,
            )
            t += 0.1
        self.assertIn(dec.phase, (BWPhase.DRAIN, BWPhase.CRUISE))
        self.assertLessEqual(dec.c_est_mbps, 22.0)

        # Route shift: base OWD moves from 15 ms to 28 ms and stays there for >15 s
        for _ in range(40):
            t += 0.5
            dec = ctrl.on_feedback(
                delivery_mbps=16.0,
                offered_mbps=16.0,
                owd_ms=28.0,
                loss_rate=0.0,
                now=t,
            )
        self.assertAlmostEqual(ctrl.min_owd_ms or 0.0, 28.0, delta=0.5)
        self.assertLess(dec.dq_ms, 1.0)
        self.assertFalse(dec.is_congested)

    def test_budget_invariant_at_min_mbps_with_l4_fec(self) -> None:
        """Even at min_mbps=2.0 with L4 (+100%) FEC, video*encap*(1+r) <= wire_budget holds."""
        ctrl = AdaptiveBandwidthController(initial_mbps=2.0, min_mbps=2.0, max_mbps=100.0, encap_overhead=1.12)
        dec = ctrl.on_feedback(
            delivery_mbps=1.0,
            offered_mbps=2.0,
            owd_ms=25.0,
            loss_rate=0.30,
            correlated_congestion=True,
            current_fec_redundancy=1.0,
            current_fec_level=4,
            now=1.0,
        )
        _check_budget_invariant(self, dec, 1.12, 1.0)
        self.assertEqual(dec.max_allowed_fec_level, 2)

    def test_drain_does_not_cascade_collapse_on_transient_correlated_congestion(self) -> None:
        """Regression for Planet 50ms RTT: ~500ms queue drain/correlated_congestion must clamp at most once."""
        ctrl = AdaptiveBandwidthController(initial_mbps=60.75, min_mbps=2.0, max_mbps=1000.0)
        t = 0.0
        # Establish baseline OWD = 25 ms in CRUISE
        ctrl.on_feedback(delivery_mbps=50.0, offered_mbps=50.0, owd_ms=25.0, loss_rate=0.0, now=t)
        ctrl.c_est_mbps = 60.75
        ctrl.phase = BWPhase.CRUISE

        # Simulate ~480 ms (6 x 80 ms) of transient queueing + correlated_congestion
        # while encoder follows wire_budget down.
        offered = 53.0
        for _ in range(6):
            t += 0.08
            dec = ctrl.on_feedback(
                delivery_mbps=offered * 0.70,
                offered_mbps=offered,
                owd_ms=34.0,
                loss_rate=0.15,
                correlated_congestion=True,
                current_fec_redundancy=0.25,
                current_fec_level=2,
                now=t,
            )
            offered = dec.wire_budget_mbps
            self.assertLessEqual(dec.max_allowed_fec_level, 2)

        # Must clamp once (~45.5 Mbps), NEVER cascade to min_mbps (2.0 Mbps)!
        self.assertGreaterEqual(dec.c_est_mbps, 42.0)
        self.assertLess(dec.c_est_mbps, 60.75)

        # Once transient clears, controller exits DRAIN to CRUISE cleanly
        t += 0.08
        dec_clear = ctrl.on_feedback(
            delivery_mbps=offered,
            offered_mbps=offered,
            owd_ms=25.0,
            loss_rate=0.0,
            correlated_congestion=False,
            now=t,
        )
        self.assertEqual(dec_clear.phase, BWPhase.CRUISE)
        self.assertGreaterEqual(dec_clear.c_est_mbps, 42.0)

    def test_no_ratchet_down_on_non_saturated_jitter_dq(self) -> None:
        """CPU/GIL/timer jitter (dq=7ms, offered=6, delivery=5.7, loss=8.25%) must not ratchet c_est."""
        initial = 18.0
        ctrl = AdaptiveBandwidthController(initial_mbps=initial, min_mbps=2.0, max_mbps=1000.0)
        t = 0.0
        # Establish baseline OWD = 15 ms and move into CRUISE at 18 Mbps
        ctrl.on_feedback(delivery_mbps=16.0, offered_mbps=16.0, owd_ms=15.0, loss_rate=0.0, now=t)
        ctrl.c_est_mbps = initial
        ctrl.phase = BWPhase.CRUISE

        last_dec: BandwidthDecision | None = None
        for _ in range(40):
            t += 0.15
            last_dec = ctrl.on_feedback(
                delivery_mbps=5.7,
                offered_mbps=6.0,
                owd_ms=22.0,  # dq = 7.0 ms >= drain_dq_ms (3.5 ms)
                loss_rate=0.0825,
                correlated_congestion=False,
                current_fec_redundancy=0.25,
                current_fec_level=2,
                now=t,
            )

        assert last_dec is not None
        self.assertGreaterEqual(
            last_dec.c_est_mbps,
            0.85 * initial,
            f"Non-saturated jitter ratcheted c_est down to {last_dec.c_est_mbps:.2f} Mbps",
        )

    def test_shallow_policer_drop_and_fec_gate_hold_hysteresis(self) -> None:
        """Zero-queue hard policer (>=40% loss, dq=0.2ms) must clamp without inflation & hold FEC<=2 for 3s."""
        ctrl = AdaptiveBandwidthController(
            initial_mbps=40.0,
            min_mbps=2.0,
            max_mbps=1000.0,
            fec_gate_hold_sec=3.0,
        )
        t = 0.0
        # Establish CRUISE at 40 Mbps with flat base OWD=25ms
        ctrl.on_feedback(delivery_mbps=38.0, offered_mbps=38.0, owd_ms=25.0, loss_rate=0.0, now=t)
        ctrl.c_est_mbps = 40.0
        ctrl.phase = BWPhase.CRUISE

        # Hard 20M policer drops 54% with negligible queueing (dq = 0.2ms)
        t = 1.0
        dec = ctrl.on_feedback(
            delivery_mbps=18.4,
            offered_mbps=40.0,
            owd_ms=25.2,
            loss_rate=0.54,
            correlated_congestion=False,
            current_fec_redundancy=1.0,
            current_fec_level=4,
            now=t,
        )
        self.assertEqual(dec.phase, BWPhase.DRAIN)
        self.assertTrue(dec.is_congested)
        self.assertEqual(dec.max_allowed_fec_level, 2)
        # Must clamp down to max(18.4*0.92, 40*0.72) = 28.8 (no 1/(1-loss) inflation!)
        self.assertAlmostEqual(dec.c_est_mbps, 28.8, delta=0.1)

        # Even after loss/dq clear 0.2s later, FEC gate MUST remain <= 2 for full 3.0s hold
        dec_hold = ctrl.on_feedback(
            delivery_mbps=20.0,
            offered_mbps=20.0,
            owd_ms=25.0,
            loss_rate=0.05,
            correlated_congestion=False,
            current_fec_redundancy=1.0,
            current_fec_level=4,
            now=t + 0.2,
        )
        self.assertFalse(dec_hold.is_congested)
        self.assertEqual(dec_hold.max_allowed_fec_level, 2)

        # At t + 2.5s still held at <= 2
        dec_still = ctrl.on_feedback(
            delivery_mbps=20.0,
            offered_mbps=20.0,
            owd_ms=25.0,
            loss_rate=0.05,
            correlated_congestion=False,
            current_fec_redundancy=1.0,
            current_fec_level=4,
            now=t + 2.5,
        )
        self.assertEqual(dec_still.max_allowed_fec_level, 2)

        # After 3.0s hold expires, FEC gate releases to 4
        dec_rel = ctrl.on_feedback(
            delivery_mbps=20.0,
            offered_mbps=20.0,
            owd_ms=25.0,
            loss_rate=0.05,
            correlated_congestion=False,
            current_fec_redundancy=1.0,
            current_fec_level=4,
            now=t + 3.1,
        )
        self.assertEqual(dec_rel.max_allowed_fec_level, 4)

        # Pure random loss 30% with dq=0.1ms must still decouple without clamping
        c_before = dec_rel.c_est_mbps
        dec_rand = ctrl.on_feedback(
            delivery_mbps=14.0,
            offered_mbps=20.0,
            owd_ms=25.1,
            loss_rate=0.30,
            correlated_congestion=False,
            current_fec_redundancy=1.0,
            current_fec_level=4,
            now=t + 3.3,
        )
        self.assertFalse(dec_rand.is_congested)
        self.assertEqual(dec_rand.c_est_mbps, c_before)
        self.assertEqual(dec_rand.max_allowed_fec_level, 4)

    def test_startup_no_overshoot_on_20m_policer(self) -> None:
        """Tightened STARTUP: 20M shallow policer peaks < 30 Mbps while 1000M still reaches >= 800 Mbps."""
        # 1) 20 Mbps shallow policer (1 ms buffer, zero-queue drops) + 10% random loss, no 20M hint
        ctrl_20 = AdaptiveBandwidthController(
            initial_mbps=10.0,
            min_mbps=2.0,
            max_mbps=1000.0,
            encap_overhead=1.12,
            per_tuple_limit_mbps=3.8,
            k_min=4,
            k_max=32,
        )
        self.assertAlmostEqual(ctrl_20.startup_gain, 1.28, places=4)
        link_20 = _TokenBucketLink(capacity_mbps=20.0, base_owd_ms=15.0, random_loss=0.10, buffer_ms=1.0)

        t = 0.0
        dt = 0.05
        offered = 10.0
        startup_peak_budget = 0.0
        startup_peak_offered = 0.0
        exited_startup = False
        last_dec: BandwidthDecision | None = None

        for _ in range(120):  # 6.0 s
            deliv, owd, loss = link_20.step(offered, dt)
            prev_phase = ctrl_20.phase
            dec = ctrl_20.on_feedback(
                delivery_mbps=deliv,
                offered_mbps=offered,
                owd_ms=owd,
                loss_rate=loss,
                correlated_congestion=False,
                current_fec_redundancy=0.25,
                current_fec_level=2,
                now=t,
            )
            if prev_phase == BWPhase.STARTUP or dec.phase == BWPhase.STARTUP:
                startup_peak_budget = max(startup_peak_budget, dec.wire_budget_mbps)
                startup_peak_offered = max(startup_peak_offered, offered)
            if dec.phase != BWPhase.STARTUP:
                exited_startup = True
            offered = min(50.0, dec.wire_budget_mbps)
            last_dec = dec
            t += dt

        assert last_dec is not None
        self.assertTrue(exited_startup)
        self.assertLess(
            startup_peak_budget,
            30.0,
            f"STARTUP wire_budget overshot 30 Mbps on 20M policer: {startup_peak_budget:.2f} Mbps",
        )
        self.assertLess(
            startup_peak_offered,
            30.0,
            f"STARTUP offered rate overshot 30 Mbps on 20M policer: {startup_peak_offered:.2f} Mbps",
        )
        self.assertGreaterEqual(last_dec.c_est_mbps, 14.0)
        self.assertLessEqual(last_dec.c_est_mbps, 23.0)

        # 2) Verify early soft-policer exit (loss >= 25%, dq ~ 0) triggers immediately
        ctrl_soft = AdaptiveBandwidthController(initial_mbps=20.0, min_mbps=2.0, max_mbps=1000.0)
        ctrl_soft.on_feedback(delivery_mbps=18.0, offered_mbps=18.0, owd_ms=15.0, loss_rate=0.0, now=0.0)
        dec_soft = ctrl_soft.on_feedback(
            delivery_mbps=18.0,
            offered_mbps=25.6,
            owd_ms=15.1,
            loss_rate=0.297,
            correlated_congestion=False,
            now=0.20,
        )
        self.assertEqual(dec_soft.phase, BWPhase.DRAIN)
        self.assertAlmostEqual(dec_soft.c_est_mbps, 18.0 * 0.95, delta=0.05)

        # 3) Verify RTT-paced throttling (100 ms OWD -> 200 ms RTT -> step_interval = 0.30 s)
        ctrl_rtt = AdaptiveBandwidthController(initial_mbps=10.0, min_mbps=2.0, max_mbps=1000.0)
        d0 = ctrl_rtt.on_feedback(delivery_mbps=10.0, offered_mbps=10.0, owd_ms=100.0, loss_rate=0.0, now=0.0)
        d1 = ctrl_rtt.on_feedback(delivery_mbps=d0.wire_budget_mbps, offered_mbps=d0.wire_budget_mbps, owd_ms=100.0, loss_rate=0.0, now=0.08)
        d2 = ctrl_rtt.on_feedback(delivery_mbps=d1.wire_budget_mbps, offered_mbps=d1.wire_budget_mbps, owd_ms=100.0, loss_rate=0.0, now=0.16)
        self.assertAlmostEqual(d0.c_est_mbps, 12.8, delta=0.05)
        self.assertAlmostEqual(d1.c_est_mbps, 12.8, delta=0.05)
        self.assertAlmostEqual(d2.c_est_mbps, 12.8, delta=0.05)
        d3 = ctrl_rtt.on_feedback(delivery_mbps=d2.wire_budget_mbps, offered_mbps=d2.wire_budget_mbps, owd_ms=100.0, loss_rate=0.0, now=0.31)
        self.assertAlmostEqual(d3.c_est_mbps, 12.8 * 1.28, delta=0.05)

        # 4) 1000 Mbps link + 5% random loss still converges >= 800 Mbps
        ctrl_1g = AdaptiveBandwidthController(
            initial_mbps=10.0,
            min_mbps=2.0,
            max_mbps=1000.0,
            encap_overhead=1.12,
            per_tuple_limit_mbps=3.8,
            k_min=4,
            k_max=300,
        )
        link_1g = _TokenBucketLink(capacity_mbps=1000.0, base_owd_ms=10.0, random_loss=0.05, buffer_ms=25.0)
        t = 0.0
        offered = 10.0
        last_1g: BandwidthDecision | None = None
        for _ in range(80):  # 4.0 s
            deliv, owd, loss = link_1g.step(offered, dt)
            last_1g = ctrl_1g.on_feedback(
                delivery_mbps=deliv,
                offered_mbps=offered,
                owd_ms=owd,
                loss_rate=loss,
                current_fec_redundancy=0.25,
                current_fec_level=1,
                now=t,
            )
            offered = last_1g.wire_budget_mbps
            t += dt
        assert last_1g is not None
        self.assertGreaterEqual(last_1g.c_est_mbps, 800.0)


class TestCorrelatedLossGuard(unittest.TestCase):
    def _build_scheduler(self, active: int = 8, standby: int = 6) -> SubflowScheduler:
        sched = SubflowScheduler(
            per_subflow_cap_mbps=3.8,
            t_hop_sec=0.0,
            cooldown_sec=240.0,
            correlated_window_sec=0.35,
            correlated_ratio=0.50,
            min_failover_interval_sec=0.25,
        )
        now = 100.0
        for i in range(active + standby):
            st = SubflowState.ACTIVE if i < active else SubflowState.STANDBY
            sched.add_subflow(
                SubflowInfo(
                    subflow_id=i,
                    local_addr=("10.0.0.1", 40000 + i),
                    remote_addr=("10.0.0.2", 40000 + i),
                    state=st,
                    rtt_ms=30.0,
                    base_rtt_ms=30.0,
                ),
                now=now,
            )
        return sched

    def test_scenario_5a_shared_congestion_suppresses_failover_storm(self) -> None:
        """All active subflows suffering simultaneous congestion -> suppresses thrashing."""
        sched = self._build_scheduler(active=8, standby=8)
        t = 101.0

        # Simulate 3.0 s of shared bottleneck congestion (55% loss across all active subflows)
        for _ in range(15):
            for sf in list(sched.active_subflows()):
                sched.record_feedback(sf.subflow_id, loss_rate=0.55, rtt_ms=42.0, now=t)
            t += 0.20

        summary = sched.summary()
        self.assertTrue(summary["correlated_congestion_active"])
        self.assertGreaterEqual(summary["correlated_congestion_events"], 1)
        self.assertGreater(summary["suppressed_failovers"], 0)
        self.assertLessEqual(summary["failover_switches"], 2)

        # Once congestion clears across active subflows, flag resets cleanly
        for sf in list(sched.active_subflows()):
            sched.record_feedback(sf.subflow_id, loss_rate=0.02, rtt_ms=30.0, now=t + 0.5)
        self.assertFalse(sched.summary()["correlated_congestion_active"])

    def test_scenario_5b_isolated_single_subflow_blackhole_switches_immediately(self) -> None:
        """Single subflow hitting 80% blackhole while peers are healthy switches immediately."""
        sched = self._build_scheduler(active=8, standby=4)
        t = 101.0

        # Healthy feedback on subflows 1..7
        for sid in range(1, 8):
            ev = sched.record_feedback(sid, loss_rate=0.02, rtt_ms=30.0, now=t)
            self.assertIsNone(ev)

        # Isolated 80% blackhole on subflow 0
        ev = sched.record_feedback(0, loss_rate=0.80, rtt_ms=30.0, now=t + 0.01)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev.reason, "HARD_BLACKHOLE")
        self.assertEqual(ev.old_id, 0)
        self.assertEqual(sched.subflows[0].state, SubflowState.COOLDOWN)
        self.assertEqual(sched.summary()["failover_switches"], 1)
        self.assertEqual(sched.summary()["suppressed_failovers"], 0)
        self.assertFalse(sched.summary()["correlated_congestion_active"])


if __name__ == "__main__":
    unittest.main()
