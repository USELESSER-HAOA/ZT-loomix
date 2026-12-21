"""Tests and microbenchmarks for HysteriaNet C11 native data-plane acceleration."""

from __future__ import annotations

import ctypes
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from hysterianet import native_accel
from hysterianet.fec import CAUCHY_COEFFS, FecDecoder, FecEncoder, GF256


def _py_rs_encode(src_list: list[bytes], m: int, pkt_len: int) -> list[bytes]:
    k = len(src_list)
    padded = [p if len(p) == pkt_len else p + b"\x00" * (pkt_len - len(p)) for p in src_list]
    parities: list[bytes] = []
    if m <= 0:
        return parities
    # Row 0: pure XOR
    acc0 = 0
    for lp in padded:
        acc0 ^= int.from_bytes(lp, "big")
    parities.append(acc0.to_bytes(pkt_len, "big"))
    # Rows 1..m-1: Cauchy GF(256)
    for p_idx in range(1, m):
        coeffs = CAUCHY_COEFFS[p_idx]
        acc = 0
        for s_idx in range(k):
            c = coeffs[s_idx]
            lp = padded[s_idx]
            if c == 1:
                acc ^= int.from_bytes(lp, "big")
            elif c != 0:
                acc ^= int.from_bytes(lp.translate(GF256.MUL_TABLE[c]), "big")
        parities.append(acc.to_bytes(pkt_len, "big"))
    return parities


class TestNativeAccel(unittest.TestCase):
    def test_native_artifacts_available(self) -> None:
        self.assertTrue(native_accel.is_available(), "hysteria_native shared library not loaded")
        udp_bin = native_accel.find_native_udp_binary()
        self.assertIsNotNone(udp_bin, "hysteria_udp binary not found")
        self.assertTrue(Path(udp_bin).is_file())

    def test_rs_byte_exact_vs_python_and_recovery(self) -> None:
        rng = random.Random(20261220)
        configs = [
            (16, 2, 1200),
            (16, 4, 1200),
            (12, 4, 1200),
            (8, 4, 1300),
            (8, 8, 513),  # non-multiple of 16 to test tail handling
            (5, 3, 17),   # tiny odd packet length
        ]
        for k, m, pkt_len in configs:
            src = [bytes(rng.getrandbits(8) for _ in range(pkt_len)) for _ in range(k)]
            py_par = _py_rs_encode(src, m, pkt_len)
            c_par = native_accel.rs_encode_block(src, m, pkt_len)
            self.assertIsNotNone(c_par)
            self.assertEqual(len(c_par), m)
            for p_idx in range(m):
                self.assertEqual(c_par[p_idx], py_par[p_idx],
                                 f"Mismatch at (k={k}, m={m}, len={pkt_len}) parity row {p_idx}")

            # 1) Single-erasure XOR fast path (row 0 present)
            src_slots = list(src)
            src_slots[k // 2] = None
            par_slots = [c_par[0]] + [None] * (m - 1)
            rec1 = native_accel.rs_decode_block(src_slots, par_slots, k, m, pkt_len)
            self.assertIsNotNone(rec1)
            self.assertEqual(rec1, src)

            # 2) Single-erasure via non-zero parity row (Cauchy path)
            if m >= 2:
                src_slots2 = list(src)
                src_slots2[0] = None
                par_slots2 = [None, c_par[1]] + [None] * (m - 2)
                rec2 = native_accel.rs_decode_block(src_slots2, par_slots2, k, m, pkt_len)
                self.assertIsNotNone(rec2)
                self.assertEqual(rec2, src)

            # 3) Full m-erasure Cauchy RS recovery
            miss_idxs = rng.sample(range(k), min(m, k))
            src_slots_m = [None if i in miss_idxs else src[i] for i in range(k)]
            rec_m = native_accel.rs_decode_block(src_slots_m, c_par, k, m, pkt_len)
            self.assertIsNotNone(rec_m)
            self.assertEqual(rec_m, src)

            # 4) Unrecoverable (m + 1 erasures) must return None
            if k > m:
                over_miss = set(rng.sample(range(k), m + 1))
                src_over = [None if i in over_miss else src[i] for i in range(k)]
                self.assertIsNone(native_accel.rs_decode_block(src_over, c_par, k, m, pkt_len))

        # 5) Cross-verify end-to-end with FecEncoder / FecDecoder (length-prefixed framing)
        enc = FecEncoder(k=12, m=4)
        pkts = [bytes(rng.getrandbits(8) for _ in range(1100 + (i * 7))) for i in range(12)]
        shards = enc.encode_block(pkts, block_id=42)
        src_shards = [s for s in shards if not s.is_parity]
        par_shards = [s for s in shards if s.is_parity]
        dec = FecDecoder()
        got: dict[int, bytes] = {}
        drop_set = {1, 4, 7, 10}
        for s in src_shards:
            if s.index not in drop_set:
                for _bid, idx, payload in dec.push_source_shard(s.payload):
                    got[idx] = payload
        # Decode directly with C using the exact length-prefixed framing from fec.py
        import struct
        lp = [struct.pack("!H", len(p)) + p for p in pkts]
        max_len = max(len(x) for x in lp)
        c_par_lp = native_accel.rs_encode_block(lp, 4, max_len)
        self.assertIsNotNone(c_par_lp)
        for p_idx, ps in enumerate(par_shards):
            self.assertEqual(ps.payload[9:], c_par_lp[p_idx])
            for _bid, idx, payload in dec.push_parity_shard(ps.payload):
                got[idx] = payload
        for i in range(12):
            self.assertEqual(got[i], pkts[i])

    def test_xor_mask_48(self) -> None:
        rng = random.Random(99)
        ks = bytes(rng.getrandbits(8) for _ in range(48))
        buf = bytes(rng.getrandbits(8) for _ in range(120))
        expected = bytes((buf[i] ^ ks[i]) if i < 48 else buf[i] for i in range(len(buf)))
        masked = native_accel.xor_mask_48(buf, ks)
        self.assertEqual(masked, expected)
        self.assertEqual(native_accel.xor_mask_48(masked, ks), buf)

    def test_rs_c_throughput(self) -> None:
        lib = native_accel._load_library()
        self.assertIsNotNone(lib)
        k, m, pkt_len = 12, 4, 1200
        rng = random.Random(7)
        src_bytes = bytes(rng.getrandbits(8) for _ in range(k * pkt_len))
        par_buf = ctypes.create_string_buffer(m * pkt_len)

        # Warmup
        for _ in range(200):
            lib.hn_rs_encode(src_bytes, k, m, pkt_len, par_buf)

        iters = 20000
        t0 = time.perf_counter()
        for _ in range(iters):
            lib.hn_rs_encode(src_bytes, k, m, pkt_len, par_buf)
        enc_dt = time.perf_counter() - t0
        enc_gbps = (iters * k * pkt_len * 8.0) / enc_dt / 1e9
        enc_us = (enc_dt / iters) * 1e6

        # Decode benchmark: 4 erasures recovered from 4 parity rows
        src_mut = ctypes.create_string_buffer(src_bytes, k * pkt_len)
        src_pres = bytes(0 if i in (1, 4, 7, 10) else 1 for i in range(k))
        par_pres = bytes([1] * m)
        for _ in range(200):
            lib.hn_rs_decode(src_mut, src_pres, par_buf, par_pres, k, m, pkt_len)

        dec_iters = 10000
        t0 = time.perf_counter()
        for _ in range(dec_iters):
            lib.hn_rs_decode(src_mut, src_pres, par_buf, par_pres, k, m, pkt_len)
        dec_dt = time.perf_counter() - t0
        dec_gbps = (dec_iters * k * pkt_len * 8.0) / dec_dt / 1e9
        dec_us = (dec_dt / dec_iters) * 1e6

        print(
            f"\n[native RS bench] (k={k}, m={m}, pkt={pkt_len}) "
            f"encode={enc_gbps:.2f} Gbps ({enc_us:.2f} us/blk), "
            f"decode(4-loss)={dec_gbps:.2f} Gbps ({dec_us:.2f} us/blk)"
        )
        self.assertGreaterEqual(enc_gbps, 3.0)
        self.assertGreaterEqual(dec_gbps, 1.5)

    def test_native_gcra_pacer_accuracy(self) -> None:
        target_mbps = 20.0
        pkt_bytes = 1250  # 10,000 bits -> 2000 pps
        pacer = native_accel.NativeGCRAPacer(target_mbps, burst_packets=2, ref_packet_bytes=pkt_bytes)
        self.assertTrue(pacer.is_native)
        try:
            n_pkts = 1000  # ~0.5s
            t0 = time.perf_counter()
            for _ in range(n_pkts):
                pacer.pace(pkt_bytes)
            dt = time.perf_counter() - t0
            actual_mbps = (n_pkts * pkt_bytes * 8.0) / dt / 1e6
            print(f"\n[native pacer] target={target_mbps:.2f} Mbps actual={actual_mbps:.2f} Mbps (elapsed={dt:.4f}s)")
            self.assertGreaterEqual(actual_mbps, target_mbps * 0.92)
            self.assertLessEqual(actual_mbps, target_mbps * 1.08)
        finally:
            pacer.close()

    def test_udp_engine_punch_loopback(self) -> None:
        udp_bin = native_accel.find_native_udp_binary()
        self.assertIsNotNone(udp_bin)

        with tempfile.TemporaryDirectory() as td:
            ports_a = Path(td) / "ports_a.txt"
            ports_b = Path(td) / "ports_b.txt"
            out_a = Path(td) / "out_a.json"
            out_b = Path(td) / "out_b.json"

            # Reserve 192 non-overlapping loopback ports in two clean ephemeral ranges
            import socket
            socks_a = []
            socks_b = []
            pa_list = []
            pb_list = []
            try:
                for _ in range(64):
                    sa = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sa.bind(("127.0.0.1", 0))
                    socks_a.append(sa)
                    pa_list.append(sa.getsockname()[1])

                    sb = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sb.bind(("127.0.0.1", 0))
                    socks_b.append(sb)
                    pb_list.append(sb.getsockname()[1])
            finally:
                for s in socks_a + socks_b:
                    s.close()

            ports_a.write_text("\n".join(str(p) for p in pa_list), encoding="utf-8")
            ports_b.write_text("\n".join(str(p) for p in pb_list), encoding="utf-8")

            start_at_ms = int(time.time() * 1000) + 400
            tok = "deadbeef"
            # Overlap first few targets so handshake triggers quickly after ~50-200ms
            cmd_a = [
                udp_bin, "punch",
                "--peer-ip", "127.0.0.1",
                "--bind-ip", "127.0.0.1",
                "--targets", ",".join(str(p) for p in pb_list),
                "--pool-size", "64",
                "--pps", "1000",
                "--duration-sec", "5.0",
                "--start-at-ms", str(start_at_ms),
                "--token", tok,
                "--local-ports-file", str(ports_a),
                "--output", str(out_a),
            ]
            cmd_b = [
                udp_bin, "punch",
                "--peer-ip", "127.0.0.1",
                "--bind-ip", "127.0.0.1",
                "--targets", ",".join(str(p) for p in pa_list),
                "--pool-size", "64",
                "--pps", "1000",
                "--duration-sec", "5.0",
                "--start-at-ms", str(start_at_ms),
                "--token", tok,
                "--local-ports-file", str(ports_b),
                "--output", str(out_b),
            ]
            pa = subprocess.Popen(cmd_a, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            pb = subprocess.Popen(cmd_b, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            _, err_a = pa.communicate(timeout=15)
            _, err_b = pb.communicate(timeout=15)
            self.assertEqual(pa.returncode, 0, f"punch A failed: {err_a}")
            self.assertEqual(pb.returncode, 0, f"punch B failed: {err_b}")

            res_a = json.loads(out_a.read_text(encoding="utf-8"))
            res_b = json.loads(out_b.read_text(encoding="utf-8"))
            print(f"\n[native punch A] {res_a}")
            print(f"[native punch B] {res_b}")
            self.assertTrue(res_a["punched"])
            self.assertTrue(res_b["punched"])
            self.assertGreaterEqual(res_a["actual_pps"], 800.0)
            self.assertGreaterEqual(res_b["actual_pps"], 800.0)
            self.assertGreater(res_a["hits"], 0)
            self.assertGreater(res_b["hits"], 0)

    def test_udp_engine_dataplane_bench_loopback(self) -> None:
        udp_bin = native_accel.find_native_udp_binary()
        self.assertIsNotNone(udp_bin)

        with tempfile.TemporaryDirectory() as td:
            out_json = Path(td) / "dp_bench.json"
            cmd = [
                udp_bin, "dataplane-bench",
                "--mode", "loopback",
                "--target-mbps", "55.0",
                "--k-active", "20",
                "--s-warm", "3",
                "--per-tuple-cap", "3.95",
                "--block-threshold-mbps", "5.0",
                "--blocked-drop-rate", "0.80",
                "--base-loss", "0.10",
                "--extra-owd-ms", "15.0",
                "--duration-sec", "4.0",
                "--fec-k", "12",
                "--fec-m", "4",
                "--output", str(out_json),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, f"dataplane-bench failed: {proc.stderr}")
            res = json.loads(out_json.read_text(encoding="utf-8"))
            print(f"\n[native dataplane-bench] {res}")
            self.assertTrue(res["ok"])
            self.assertEqual(res["trips"], 0)
            self.assertGreaterEqual(res["net_goodput_mbps"], 50.0)
            self.assertLess(res["post_fec_loss_pct"], 2.0)
            self.assertLess(res["rtt_p95_ms"], 45.0)
            self.assertLessEqual(res["max_single_tuple_mbps"], 5.0)


if __name__ == "__main__":
    unittest.main()
