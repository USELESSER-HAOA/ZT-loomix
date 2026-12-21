"""Unit & loopback integration tests for HysteriaNet core engine (pure stdlib)."""

from __future__ import annotations

import os
import random
import socket
import sys
import threading
import time
import unittest
from pathlib import Path

# Ensure src/ is importable when running `python -m unittest discover -s tests`
_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from hysterianet import (
    FEC_LEVELS,
    FLAG_ANTI_CORRUPT_TAG,
    FLAG_PADDING_PRESENT,
    HEADER_SIZE,
    TRAILER_TAG_SIZE,
    AdaptiveFecController,
    FecDecoder,
    FecEncoder,
    GCRAPacer,
    HybridRateController,
    MsgType,
    QoSConfig,
    QoSSimulator,
    ReorderFecBuffer,
    SubflowInfo,
    SubflowScheduler,
    SubflowState,
    decode_packet,
    encode_packet,
)
from hysterianet.engine import (
    run_baseline_client,
    run_baseline_server,
    run_hysteria_client,
    run_hysteria_server,
)
from hysterianet.pacer import CCMode


def _find_free_port_block(count: int = 30) -> int:
    # Probe a high ephemeral range and return the first free contiguous start port
    for base in range(44000, 58000, 64):
        socks = []
        ok = True
        try:
            for i in range(count):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                socks.append(s)
                s.bind(("127.0.0.1", base + i))
        except OSError:
            ok = False
        finally:
            for s in socks:
                s.close()
        if ok:
            return base
    return 47000


class TestProtocol(unittest.TestCase):
    def test_all_msg_types_roundtrip(self) -> None:
        for mt in MsgType:
            payload = f"payload-for-{mt.name}".encode("utf-8") + os.urandom(32)
            raw = encode_packet(mt, payload, seq=123456, epoch=7, fec_w=9, fec_idx=5, anti_corrupt_tag=True)
            dec = decode_packet(raw, verify_tag=True)
            self.assertIsNotNone(dec, f"Failed decoding {mt}")
            hdr, out_payload = dec  # type: ignore[misc]
            self.assertEqual(hdr.msg_type, mt)
            self.assertEqual(hdr.seq, 123456)
            self.assertEqual(hdr.epoch, 7)
            self.assertEqual(hdr.fec_w, 9)
            self.assertEqual(hdr.fec_idx, 5)
            self.assertEqual(out_payload, payload)
            self.assertTrue(hdr.flags & FLAG_ANTI_CORRUPT_TAG)

    def test_header_masking_only_first_48_bytes(self) -> None:
        # Payload bytes after offset 48 MUST remain identical (no double encryption!)
        payload = bytes(range(256)) * 4  # 1024 B
        raw = encode_packet(MsgType.DATA, payload, seq=42, anti_corrupt_tag=False, pad_len=0)
        # Nonce (bytes 0..7) is cleartext; header bytes 8..15 are masked; byte 48..N unmasked
        self.assertEqual(len(raw), HEADER_SIZE + len(payload))
        self.assertEqual(raw[48:], payload[48 - HEADER_SIZE:])
        # Bytes 8..47 MUST differ from plaintext header+payload prefix
        self.assertNotEqual(raw[16:48], payload[:32])
        dec = decode_packet(raw)
        self.assertIsNotNone(dec)
        self.assertEqual(dec[1], payload)  # type: ignore[index]

    def test_trailer_tag_tamper_detection_and_pad_len(self) -> None:
        payload = b"critical-fec-shard" * 10
        raw = encode_packet(MsgType.DATA, payload, seq=99, anti_corrupt_tag=True, pad_len=127)
        self.assertEqual(len(raw), HEADER_SIZE + len(payload) + TRAILER_TAG_SIZE + 127)
        dec = decode_packet(raw, verify_tag=True)
        self.assertIsNotNone(dec)
        self.assertEqual(dec[0].pad_len, 127)  # type: ignore[index]
        self.assertTrue(dec[0].flags & FLAG_PADDING_PRESENT)  # type: ignore[index]

        # Flip 1 bit in payload body (outside mask range) -> must be rejected by Trailer Tag
        tampered = bytearray(raw)
        tampered[60] ^= 0x01
        self.assertIsNone(decode_packet(bytes(tampered), verify_tag=True))

        # Flip 1 bit in masked header -> must also be rejected
        tampered_hdr = bytearray(raw)
        tampered_hdr[12] ^= 0x80
        self.assertIsNone(decode_packet(bytes(tampered_hdr), verify_tag=True))

    def test_zero_latency_random_padding_ranges(self) -> None:
        for _ in range(30):
            r_vid = encode_packet(MsgType.DATA, b"X" * 100)
            hdr_v, _ = decode_packet(r_vid)  # type: ignore[misc]
            self.assertGreaterEqual(hdr_v.pad_len, 0)
            self.assertLessEqual(hdr_v.pad_len, 24)

            r_ctrl = encode_packet(MsgType.TWCC_FB, b"Y" * 20)
            hdr_c, _ = decode_packet(r_ctrl)  # type: ignore[misc]
            self.assertGreaterEqual(hdr_c.pad_len, 8)
            self.assertLessEqual(hdr_c.pad_len, 64)


class TestFEC(unittest.TestCase):
    def _run_loss_trial(self, k: int, m: int, loss_rate: float, burst_len: int = 1, blocks: int = 80) -> float:
        rng = random.Random(2026)
        enc = FecEncoder(k=k, m=m)
        dec = FecDecoder(max_blocks=blocks + 10)
        total_src = 0
        delivered_keys: set[tuple[int, int]] = set()
        for b in range(blocks):
            pkts = [os.urandom(1200) for _ in range(k)]
            shards = enc.encode_block(pkts, block_id=b)
            total_src += k
            # Simulate random or burst erasure across the block
            drop_mask = [False] * len(shards)
            if burst_len <= 1:
                for i in range(len(shards)):
                    if rng.random() < loss_rate:
                        drop_mask[i] = True
            else:
                i = 0
                prob_start = loss_rate / burst_len
                while i < len(shards):
                    if rng.random() < prob_start:
                        for j in range(i, min(len(shards), i + burst_len)):
                            drop_mask[j] = True
                        i += burst_len
                    else:
                        i += 1
            for sh, dropped in zip(shards, drop_mask):
                if dropped:
                    continue
                if not sh.is_parity:
                    items = dec.push_source_shard(sh.payload)
                else:
                    items = dec.push_parity_shard(sh.payload)
                for bid, si, data in items:
                    self.assertEqual(data, pkts[si])
                    delivered_keys.add((bid, si))
        return len(delivered_keys) / total_src

    def test_recovery_10_20_30_pct_random_and_burst(self) -> None:
        # 10% random loss with L2 (12, 4) -> near-100% recovery
        rec10 = self._run_loss_trial(12, 4, loss_rate=0.10, burst_len=1, blocks=100)
        self.assertGreater(rec10, 0.985, f"10% random recovery too low: {rec10}")

        # 20% random loss with L3 (8, 4) -> high recovery (>95%)
        rec20 = self._run_loss_trial(8, 4, loss_rate=0.20, burst_len=1, blocks=100)
        self.assertGreater(rec20, 0.95, f"20% random recovery too low: {rec20}")

        # 30% random loss with L4 (8, 8) -> near-100% recovery!
        rec30 = self._run_loss_trial(8, 8, loss_rate=0.30, burst_len=1, blocks=100)
        self.assertGreater(rec30, 0.98, f"30% random recovery too low: {rec30}")

        # Burst loss (burst length 3) with L4 (8, 8)
        rec_burst = self._run_loss_trial(8, 8, loss_rate=0.25, burst_len=3, blocks=100)
        self.assertGreater(rec_burst, 0.94, f"Burst recovery too low: {rec_burst}")

    def test_pure_python_fec_throughput_over_50mbps(self) -> None:
        k, m = 12, 4
        pkt_size = 1200
        blocks = 400  # 4800 source packets = 5.76 MB user data
        enc = FecEncoder(k=k, m=m)
        dec = FecDecoder(max_blocks=blocks + 10)
        src_data = [os.urandom(pkt_size) for _ in range(k)]

        t0 = time.perf_counter()
        encoded_blocks = [enc.encode_block(src_data, block_id=b) for b in range(blocks)]
        enc_sec = time.perf_counter() - t0
        enc_mbps = (blocks * k * pkt_size * 8.0) / (enc_sec * 1_000_000.0)

        # Decode with 2 erasures per block (testing real Cauchy GF(256) matrix inversion!)
        t1 = time.perf_counter()
        for shards in encoded_blocks:
            # Drop source 1 and source 5; feed remaining sources + parity 0 & 1
            for sh in shards:
                if not sh.is_parity and sh.index in (1, 5):
                    continue
                if sh.is_parity and sh.index >= 2:
                    continue
                if not sh.is_parity:
                    dec.push_source_shard(sh.payload)
                else:
                    dec.push_parity_shard(sh.payload)
        dec_sec = time.perf_counter() - t1
        dec_mbps = (blocks * k * pkt_size * 8.0) / (dec_sec * 1_000_000.0)

        print(f"\n[FEC BENCH] Pure Python GF(256) RS(12,4) encode={enc_mbps:.1f} Mbps, decode(2-erasure)={dec_mbps:.1f} Mbps")
        self.assertGreater(enc_mbps, 50.0, f"FEC encode too slow: {enc_mbps:.1f} Mbps")
        self.assertGreater(dec_mbps, 50.0, f"FEC decode too slow: {dec_mbps:.1f} Mbps")
        self.assertEqual(dec.recovered_packets, blocks * 2)

    def test_adaptive_hysteresis_and_reorder_buffer(self) -> None:
        ctrl = AdaptiveFecController(initial_level=0, upgrade_hold_sec=0.0, downgrade_hold_sec=1.0)
        t = 100.0
        # Sudden jump to 25% loss -> fast upgrade
        for _ in range(5):
            lvl = ctrl.update(0.25, burst_len=1.0, now=t)
            t += 0.05
        self.assertGreaterEqual(lvl.level, 3)

        # Brief 0% loss (< downgrade_hold_sec) -> must NOT downgrade immediately
        lvl_hold = ctrl.update(0.0, now=t + 0.1)
        self.assertEqual(lvl_hold.level, lvl.level)

        # Sustained 0% loss (> downgrade_hold_sec) -> slow step down
        for _ in range(25):
            t += 0.1
            lvl_down = ctrl.update(0.0, now=t)
        self.assertLess(lvl_down.level, lvl.level)

        # Reorder buffer T_reorder = min(3ms, 0.10*RTT)
        rb = ReorderFecBuffer(rtt_ms=15.0)
        self.assertAlmostEqual(rb.t_reorder_ms, 1.5, places=3)
        rb30 = ReorderFecBuffer(rtt_ms=50.0)
        self.assertAlmostEqual(rb30.t_reorder_ms, 3.0, places=3)


class TestQoSSimulator(unittest.TestCase):
    def test_under_5mbps_zero_trips(self) -> None:
        qos = QoSSimulator(QoSConfig(
            block_threshold_mbps=5.0,
            blocked_drop_rate=0.80,
            cooldown_sec=60.0,
            renew_on_traffic=True,
            seed=1,
        ))
        ft = ("10.0.0.1", 40000, "10.0.0.2", 40000)
        # Send 4.0 Mbps (500 bytes every 1 ms => 4,000,000 bps) for 3.0 seconds
        t = 10.0
        for _ in range(3000):
            ok, reason = qos.filter_packet(ft, 500, now=t)
            self.assertTrue(ok)
            self.assertEqual(reason, "pass")
            t += 0.001
        rep = qos.export_report(now=t)
        self.assertEqual(rep["summary"]["total_trips"], 0)
        self.assertEqual(rep["summary"]["total_dropped_blocked"], 0)
        self.assertLess(rep["summary"]["max_single_tuple_mbps"], 4.5)

    def test_over_5mbps_triggers_80pct_drop_and_renew(self) -> None:
        qos = QoSSimulator(QoSConfig(
            block_threshold_mbps=5.0,
            blocked_drop_rate=0.80,
            cooldown_sec=60.0,
            renew_on_traffic=True,
            seed=42,
        ))
        ft = ("10.0.0.1", 40001, "10.0.0.2", 40001)
        # Send 8.0 Mbps (1000 bytes every 1 ms) for 3.0 s -> trips around t=0.63s
        t = 10.0
        dropped_after_trip = 0
        offered_after_trip = 0
        for _ in range(3000):
            was_blk = qos.is_blocked(ft, now=t)
            ok, _ = qos.filter_packet(ft, 1000, now=t)
            if was_blk:
                offered_after_trip += 1
                if not ok:
                    dropped_after_trip += 1
            t += 0.001
        self.assertTrue(qos.is_blocked(ft, now=t))
        drop_ratio = dropped_after_trip / offered_after_trip
        self.assertAlmostEqual(drop_ratio, 0.80, delta=0.04)

        # Traffic at t+30s (even tiny 1 pkt) renews cooldown!
        qos.filter_packet(ft, 100, now=t + 30.0)
        self.assertTrue(qos.is_blocked(ft, now=t + 70.0))  # past original t+60s!
        # Full silence > 60s after last packet clears the block
        self.assertFalse(qos.is_blocked(ft, now=t + 91.0))

    def test_forced_blackhole_injection(self) -> None:
        qos = QoSSimulator(QoSConfig(
            block_threshold_mbps=5.0,
            blackhole_at_sec=1.0,
            blackhole_dur_sec=2.0,
            blackhole_drop_rate=0.80,
            seed=7,
        ))
        qos.reset(now=0.0)
        ft = ("1.1.1.1", 1000, "2.2.2.2", 2000)
        drops = 0
        for i in range(500):
            ok, reason = qos.filter_packet(ft, 100, now=1.5 + i * 0.001)
            if reason == "forced_blackhole":
                drops += 1
        self.assertGreater(drops, 350)
        self.assertLess(drops, 450)


class TestPacerAndScheduler(unittest.TestCase):
    def test_gcra_pacing_rate(self) -> None:
        from hysterianet.pacer import enable_high_res_timer
        with enable_high_res_timer():
            pacer = GCRAPacer(rate_mbps=16.0, burst_packets=2, ref_packet_bytes=1250)
            t0 = time.perf_counter()
            n = 200  # 200 * 1250 * 8 = 2.0 Mbit -> expected ~125 ms at 16 Mbps
            for _ in range(n):
                pacer.pace(1250)
            elapsed = time.perf_counter() - t0
        actual_mbps = (n * 1250 * 8.0) / (elapsed * 1_000_000.0)
        self.assertGreater(actual_mbps, 12.0)
        self.assertLess(actual_mbps, 20.0)

    def test_hybrid_cc_pure_loss_never_cuts_rate_real_queue_cuts(self) -> None:
        cc = HybridRateController(target_mbps=50.0)
        t = 0.0
        # 30% pure packet loss with d_q = 0.5 ms (< 2 ms) -> MUST STAY AT 50 Mbps!
        for _ in range(20):
            rate = cc.update(owd_ms=15.5, loss_rate=0.30, now=t, explicit_dq_ms=0.5)
            self.assertEqual(rate, 50.0)
            self.assertEqual(cc.mode, CCMode.HOLD)
            t += 0.05

        # Real queueing d_q = 6.0 ms sustained >= 20 ms -> MUST BACKOFF!
        for _ in range(5):
            rate = cc.update(owd_ms=21.0, loss_rate=0.0, now=t, explicit_dq_ms=6.0)
            t += 0.02
        self.assertLess(rate, 50.0)
        self.assertEqual(cc.mode, CCMode.BACKOFF)

    def test_standby_failover_and_240s_silent_cooldown(self) -> None:
        sched = SubflowScheduler(per_subflow_cap_mbps=3.8, t_hop_sec=0.0, cooldown_sec=240.0)
        now = 100.0
        for i in range(4):
            st = SubflowState.ACTIVE if i < 2 else SubflowState.STANDBY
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

        # Simulate hard blackhole (>=45% loss) on subflow 0
        ev = sched.record_feedback(0, loss_rate=0.80, rtt_ms=30.0, now=now + 1.0)
        self.assertIsNotNone(ev)
        self.assertEqual(ev.reason, "HARD_BLACKHOLE")  # type: ignore[union-attr]
        self.assertEqual(sched.subflows[0].state, SubflowState.COOLDOWN)
        # Keepalive MUST be forbidden during 240s cooldown quarantine!
        self.assertFalse(sched.subflows[0].allow_keepalive())
        self.assertEqual(len(sched.active_subflows()), 2)

        # At +100s still quarantined (keep active subflows 1 & 2 alive with probes); at +245s released
        sched.record_probe_ack(1, 30.0, now=now + 100.0)
        sched.record_probe_ack(2, 30.0, now=now + 100.0)
        sched.maintenance_tick(now=now + 100.0)
        self.assertEqual(sched.subflows[0].state, SubflowState.COOLDOWN)
        sched.record_probe_ack(1, 30.0, now=now + 245.0)
        sched.record_probe_ack(2, 30.0, now=now + 245.0)
        sched.maintenance_tick(now=now + 245.0)
        self.assertEqual(sched.subflows[0].state, SubflowState.STANDBY)


class TestLoopbackAB(unittest.TestCase):
    def test_baseline_collapse_vs_hysterianet_stable(self) -> None:
        base_port = _find_free_port_block(30)
        dur = 4.0
        qos_common = dict(
            block_threshold_mbps=5.0,
            blocked_drop_rate=0.80,
            cooldown_sec=60.0,
            renew_on_traffic=True,
            base_loss_rate=0.05,
            extra_owd_ms=15.0,  # 30ms simulated RTT
            seed=123,
        )

        # --- Baseline single-5-tuple at 15 Mbps ---
        b_srv_thread = threading.Thread(
            target=run_baseline_server,
            kwargs=dict(bind_ip="127.0.0.1", port=base_port, extra_owd_ms=15.0, idle_timeout_sec=5.0, max_duration_sec=dur + 6.0),
            daemon=True,
        )
        b_srv_thread.start()
        time.sleep(0.15)
        b_rep = run_baseline_client(
            peer_ip="127.0.0.1",
            peer_port=base_port,
            local_ip="127.0.0.1",
            local_port=base_port + 1,
            target_mbps=15.0,
            duration_sec=dur,
            qos_cfg=QoSConfig(**qos_common),
        )
        b_srv_thread.join(timeout=3.0)

        # --- HysteriaNet multi-5-tuple (K=8, S_warm=2) at 15 Mbps ---
        hn_srv_port = base_port + 2
        hn_cli_port = base_port + 16
        h_srv_thread = threading.Thread(
            target=run_hysteria_server,
            kwargs=dict(
                bind_ip="127.0.0.1",
                port_base=hn_srv_port,
                total_ports=12,
                extra_owd_ms=15.0,
                idle_timeout_sec=5.0,
                max_duration_sec=dur + 6.0,
            ),
            daemon=True,
        )
        h_srv_thread.start()
        time.sleep(0.15)
        h_rep = run_hysteria_client(
            peer_ip="127.0.0.1",
            peer_port_base=hn_srv_port,
            local_ip="127.0.0.1",
            local_port_base=hn_cli_port,
            k_active=8,
            s_warm=2,
            extra_spare_ports=2,
            target_mbps=15.0,
            per_subflow_cap_mbps=3.8,
            duration_sec=dur,
            t_hop_sec=90.0,
            qos_cfg=QoSConfig(**qos_common),
        )
        h_srv_thread.join(timeout=3.0)

        print(
            f"\n[LOOPBACK A/B] Baseline: goodput={b_rep['net_goodput_mbps']:.2f} Mbps "
            f"loss={b_rep['loss_rate']*100:.1f}% trips={b_rep['qos_report']['summary']['total_trips']} "
            f"rtt_p50={b_rep['rtt_p50_ms']:.1f}ms | "
            f"HysteriaNet: goodput={h_rep['net_goodput_mbps']:.2f} Mbps "
            f"post_fec_loss={h_rep['post_fec_loss_rate']*100:.2f}% "
            f"max_tuple={h_rep['max_single_tuple_mbps']:.2f} Mbps "
            f"trips={h_rep['qos_report']['summary']['total_trips']} "
            f"rtt_p50={h_rep['rtt_p50_ms']:.1f}ms ({h_rep['rtt_ratio_pct']:.1f}%)"
        )

        # Baseline MUST trip the 5.0 Mbps QoS blocker and collapse
        self.assertGreaterEqual(b_rep["qos_report"]["summary"]["total_trips"], 1)
        self.assertLess(b_rep["net_goodput_mbps"], 7.5)

        # HysteriaNet MUST have zero trips, every tuple < 5.0 Mbps, high goodput, and RTT <= 125%
        self.assertEqual(h_rep["qos_report"]["summary"]["total_trips"], 0)
        self.assertLess(h_rep["max_single_tuple_mbps"], 5.0)
        self.assertGreater(h_rep["net_goodput_mbps"], 11.0)
        self.assertLess(h_rep["post_fec_loss_rate"], 0.05)
        self.assertLessEqual(h_rep["rtt_ratio_pct"], 125.0)


class TestNAT4Clustering(unittest.TestCase):
    def test_dual_bucket_cluster_prediction_and_no_phase_lock(self) -> None:
        from hysterianet.nat4_punch import _cluster_ports, _build_interleaved_cluster_targets
        win_ports = [31350, 31351, 5519, 5520, 31352, 5521, 31353, 5522]
        clusters = _cluster_ports(win_ports, gap=128)
        self.assertEqual(len(clusters), 2)
        self.assertEqual(clusters[0], [5519, 5520, 5521, 5522])
        self.assertEqual(clusters[1], [31350, 31351, 31352, 31353])

        targets = _build_interleaved_cluster_targets(win_ports, stride_hint=1, window_per_cluster=48)
        # First two targets must cover BOTH bucket anchors (5522 and 31353)!
        self.assertEqual(set(targets[:2]), {5522, 31353})
        # Verify forward coverage of both buckets
        self.assertIn(5540, targets)
        self.assertIn(31370, targets)

        # Verify phase-lock-free sweep: with P=96 and T=192, 96*10 probes visit 960 distinct (p,t) pairs!
        p_len, t_len = 96, 192
        pairs = set()
        for send_idx in range(p_len * 10):
            p_idx = send_idx % p_len
            round_idx = send_idx // p_len
            t_idx = (p_idx + round_idx) % t_len
            pairs.add((p_idx, t_idx))
        self.assertEqual(len(pairs), p_len * 10)


if __name__ == "__main__":
    unittest.main()
