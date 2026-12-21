"""End-to-end tests for pure C11 hysteria_bridge and upgraded hysteria_udp punch.

Covers:
  1. hysteria_udp punch --targets-file --pool-size 256 --pps 2000 (dual-process
     loopback handshake, actual_pps >= 1800).
  2. hysteria_udp punch --pre-stun against local RFC 5389 mock STUN server
     (verifies anchored_ports match actual pool[0..7] socket ports with zero offset).
  3. Complete Sunshine protocol E2E:
       mock_sunshine (5-step PIN + RSA-2048 mTLS + RTSP + 60fps RTP video)
         -> pure C11 hysteria_bridge host
         -> pure C11 hysteria_bridge client
         -> Moonlight RTP/NV_VIDEO_PACKET consumer
     under 5.0 Mbps / 80% drop ISP QoS + 10% base loss + 30 ms physical RTT:
       - Baseline single-tuple collapses (trips >= 1)
       - Pure-C HysteriaNet achieves trips == 0, complete_frames >= 95%,
         post_fec_loss_rate < 2%, rtt_p95_ms < 42 ms.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from hysterianet.mock_sunshine import (
    MockSunshineServer,
    NV_FLAG_EOF,
    NV_FLAG_IDR,
    NV_FLAG_SOF,
    NV_VIDEO_PACKET_STRUCT,
    RTP_HEADER_STRUCT,
    aes128_ecb_decrypt,
    aes128_ecb_encrypt,
    extract_x509_signature,
    find_openssl,
    generate_self_signed_cert,
    openssl_rsa_sha256_sign,
    openssl_rsa_sha256_verify,
    pem_to_der,
)
from hysterianet.zt_mesh import ZTMeshNode

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = REPO_ROOT / "native" / "build"


def _find_binary(stem: str) -> Path:
    candidates = [BUILD_DIR / f"{stem}.exe", BUILD_DIR / stem]
    for p in candidates:
        if p.is_file():
            return p
    raise FileNotFoundError(f"Native binary {stem} not found in {BUILD_DIR}")


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tcp(host: str, port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Timed out waiting for TCP {host}:{port}")


def _http_get(host: str, port: int, path: str, timeout: float = 5.0) -> Tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _http_post_stop(port: int) -> None:
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
        conn.request("POST", "/stop", body=b"{}", headers={"Connection": "close"})
        conn.getresponse().read()
        conn.close()
    except OSError:
        pass


def _https_mtls_get(
    host: str,
    port: int,
    path: str,
    cert_path: Path,
    key_path: Path,
    timeout: float = 5.0,
) -> Tuple[int, bytes]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _xml_text(xml_bytes: bytes, tag: str) -> str:
    root = ET.fromstring(xml_bytes.decode("utf-8"))
    el = root.find(tag)
    return el.text.strip() if (el is not None and el.text is not None) else ""


def _do_5step_pair(
    host: str,
    http_port: int,
    https_port: int,
    pin: str,
    uniqueid: str,
    client_cert_path: Path,
    client_key_path: Path,
    openssl_bin: str,
) -> Tuple[bool, bytes]:
    client_pem = client_cert_path.read_bytes()
    client_der = pem_to_der(client_pem)
    client_sig = extract_x509_signature(client_der)
    salt = secrets.token_bytes(16)
    aes_key = hashlib.sha256(salt + pin.encode("utf-8")).digest()[:16]

    st, body = _http_get(
        host, http_port,
        f"/pair?uniqueid={uniqueid}&devicename=cbridge&updateState=1&phrase=getservercert"
        f"&salt={salt.hex()}&clientcert={client_pem.hex()}",
    )
    if st != 200 or _xml_text(body, "paired") != "1":
        return False, b""
    server_pem = bytes.fromhex(_xml_text(body, "plaincert"))
    server_sig = extract_x509_signature(pem_to_der(server_pem))

    cc = secrets.token_bytes(16)
    st, body = _http_get(
        host, http_port,
        f"/pair?uniqueid={uniqueid}&devicename=cbridge&updateState=1&clientchallenge={aes128_ecb_encrypt(aes_key, cc).hex()}",
    )
    if st != 200 or _xml_text(body, "paired") != "1":
        return False, server_pem
    dec_resp = aes128_ecb_decrypt(aes_key, bytes.fromhex(_xml_text(body, "challengeresponse")))
    server_hash = dec_resp[:32]
    server_challenge = dec_resp[32:48]

    client_secret = secrets.token_bytes(16)
    client_hash = hashlib.sha256(server_challenge + client_sig + client_secret).digest()
    st, body = _http_get(
        host, http_port,
        f"/pair?uniqueid={uniqueid}&devicename=cbridge&updateState=1&serverchallengeresp={aes128_ecb_encrypt(aes_key, client_hash).hex()}",
    )
    if st != 200 or _xml_text(body, "paired") != "1":
        return False, server_pem
    ps = bytes.fromhex(_xml_text(body, "pairingsecret"))
    server_secret, server_secret_sig = ps[:16], ps[16:]
    if hashlib.sha256(cc + server_sig + server_secret).digest() != server_hash:
        return False, server_pem
    if not openssl_rsa_sha256_verify(openssl_bin, server_pem, server_secret, server_secret_sig):
        return False, server_pem

    client_sig_over_secret = openssl_rsa_sha256_sign(openssl_bin, client_key_path, client_secret)
    st, body = _http_get(
        host, http_port,
        f"/pair?uniqueid={uniqueid}&devicename=cbridge&updateState=1&clientpairingsecret={(client_secret + client_sig_over_secret).hex()}",
    )
    if st != 200 or _xml_text(body, "paired") != "1":
        return False, server_pem

    st, body = _https_mtls_get(
        host, https_port,
        f"/pair?uniqueid={uniqueid}&devicename=cbridge&updateState=1&phrase=pairchallenge",
        client_cert_path, client_key_path,
    )
    if st != 200 or _xml_text(body, "paired") != "1":
        return False, server_pem
    return True, server_pem


def _rtsp_exchange(sock: socket.socket, req: str) -> str:
    sock.sendall(req.encode("utf-8"))
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    sep = buf.find(b"\r\n\r\n")
    if sep < 0:
        return buf.decode("utf-8", errors="ignore")
    hdr = buf[:sep + 4].decode("utf-8", errors="ignore")
    m = re.search(r"Content-Length:\s*(\d+)", hdr, re.IGNORECASE)
    clen = int(m.group(1)) if m else 0
    rest = buf[sep + 4:]
    while len(rest) < clen:
        chunk = sock.recv(4096)
        if not chunk:
            break
        rest += chunk
    return (buf[:sep + 4] + rest[:clen]).decode("utf-8", errors="ignore")


def _negotiate_rtsp(host: str, rtsp_port: int) -> Tuple[socket.socket, Dict[str, int]]:
    sock = socket.create_connection((host, rtsp_port), timeout=5.0)
    resp_opt = _rtsp_exchange(sock, f"OPTIONS rtsp://{host}:{rtsp_port} RTSP/1.0\r\nCSeq: 1\r\n\r\n")
    assert "200 OK" in resp_opt, resp_opt
    resp_desc = _rtsp_exchange(sock, f"DESCRIBE rtsp://{host}:{rtsp_port} RTSP/1.0\r\nCSeq: 2\r\n\r\n")
    assert "200 OK" in resp_desc, resp_desc

    server_ports: Dict[str, int] = {}
    for cseq, track in ((3, "video"), (4, "audio"), (5, "control")):
        resp = _rtsp_exchange(
            sock,
            f"SETUP rtsp://{host}:{rtsp_port}/streamid={track} RTSP/1.0\r\n"
            f"CSeq: {cseq}\r\nTransport: unicast\r\n\r\n",
        )
        assert "200 OK" in resp, resp
        m = re.search(r"server_port=(\d+)", resp)
        assert m is not None, resp
        server_ports[track] = int(m.group(1))

    sdp = "v=0\r\na=x-nv-video[0].packetSize:1200\r\n"
    resp_ann = _rtsp_exchange(
        sock,
        f"ANNOUNCE rtsp://{host}:{rtsp_port}/streamid=control RTSP/1.0\r\n"
        f"CSeq: 6\r\nContent-Type: application/sdp\r\nContent-Length: {len(sdp)}\r\n\r\n{sdp}",
    )
    assert "200 OK" in resp_ann, resp_ann
    return sock, server_ports


def _collect_video_frames(vid_sock: socket.socket, duration_sec: float) -> Dict[str, Any]:
    vid_sock.settimeout(0.05)
    deadline = time.monotonic() + duration_sec
    packets = 0
    total_bytes = 0
    frames: Dict[int, Dict[str, Any]] = {}
    t_first: Optional[float] = None
    t_last: Optional[float] = None

    while time.monotonic() < deadline:
        try:
            data, _ = vid_sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        if len(data) < RTP_HEADER_STRUCT.size + NV_VIDEO_PACKET_STRUCT.size:
            continue
        if data[:4] == b"PING":
            continue
        now = time.monotonic()
        if t_first is None:
            t_first = now
        t_last = now
        packets += 1
        total_bytes += len(data)

        sp_idx_raw, frame_idx, flags, _res, _mff, _mfb, _feci = NV_VIDEO_PACKET_STRUCT.unpack_from(
            data, RTP_HEADER_STRUCT.size
        )
        sp_idx = sp_idx_raw >> 8
        fr = frames.get(frame_idx)
        if fr is None:
            fr = {"sof": False, "eof": False, "idr": False, "pkts": set(), "min_i": sp_idx, "max_i": sp_idx}
            frames[frame_idx] = fr
        if flags & NV_FLAG_SOF:
            fr["sof"] = True
        if flags & NV_FLAG_EOF:
            fr["eof"] = True
        if flags & NV_FLAG_IDR:
            fr["idr"] = True
        fr["pkts"].add(sp_idx)
        if sp_idx < fr["min_i"]:
            fr["min_i"] = sp_idx
        if sp_idx > fr["max_i"]:
            fr["max_i"] = sp_idx

    dur = (t_last - t_first) if (t_first is not None and t_last is not None and t_last > t_first) else duration_sec
    mbps = (total_bytes * 8.0 / 1_000_000.0 / dur) if dur > 0 else 0.0

    complete_frames = 0
    for fr in frames.values():
        expected_cnt = fr["max_i"] - fr["min_i"] + 1
        if fr["sof"] and fr["eof"] and len(fr["pkts"]) == expected_cnt:
            complete_frames += 1

    expected_frames = (max(frames.keys()) - min(frames.keys()) + 1) if frames else 0
    ratio = (complete_frames / expected_frames) if expected_frames > 0 else 0.0
    return {
        "packets": packets,
        "bytes": total_bytes,
        "mbps": round(mbps, 3),
        "frames_seen": len(frames),
        "expected_frames": expected_frames,
        "complete_frames": complete_frames,
        "complete_frame_ratio": round(ratio, 4),
    }


class _MockStunServer:
    """Minimal RFC 5389 Binding Request responder returning XOR-MAPPED-ADDRESS."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.05)
        self.port = int(self.sock.getsockname()[1])
        self._stop = threading.Event()
        self.seen_ports: List[int] = []
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> "_MockStunServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self.sock.close()

    def _run(self) -> None:
        magic = 0x2112A442
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 20:
                continue
            mtype, _mlen, mcookie = struct.unpack_from("!HHI", data, 0)
            if mtype != 0x0001 or mcookie != magic:
                continue
            txid = data[8:20]
            ip_int = struct.unpack("!I", socket.inet_aton(addr[0]))[0]
            self.seen_ports.append(int(addr[1]))
            xport = int(addr[1]) ^ 0x2112
            xip = ip_int ^ magic
            attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, xport, xip)
            resp = struct.pack("!HHI", 0x0101, len(attr), magic) + txid + attr
            self.sock.sendto(resp, addr)


class TestCBridgeAndPunch(unittest.TestCase):
    def test_punch_256x256_targets_file_and_pre_stun_anchor(self) -> None:
        udp_bin = str(_find_binary("hysteria_udp"))
        stun = _MockStunServer().start()
        try:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                ports_a = td_p / "ports_a.txt"
                ports_b = td_p / "ports_b.txt"
                targets_a = td_p / "targets_a.txt"
                targets_b = td_p / "targets_b.txt"
                out_a = td_p / "out_a.json"
                out_b = td_p / "out_b.json"

                # Reserve 256 non-overlapping UDP ports for each side
                sa_list, sb_list = [], []
                pa_ports, pb_ports = [], []
                try:
                    for _ in range(256):
                        sa = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        sa.bind(("127.0.0.1", 0))
                        sa_list.append(sa)
                        pa_ports.append(sa.getsockname()[1])

                        sb = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        sb.bind(("127.0.0.1", 0))
                        sb_list.append(sb)
                        pb_ports.append(sb.getsockname()[1])
                finally:
                    for s in sa_list + sb_list:
                        s.close()

                ports_a.write_text("\n".join(str(p) for p in pa_ports), encoding="utf-8")
                ports_b.write_text("\n".join(str(p) for p in pb_ports), encoding="utf-8")
                targets_a.write_text("\n".join(str(p) for p in pb_ports), encoding="utf-8")
                targets_b.write_text("\n".join(str(p) for p in pa_ports), encoding="utf-8")

                start_at_ms = int(time.time() * 1000) + 700
                tok = "cafebabe"
                cmd_a = [
                    udp_bin, "punch",
                    "--peer-ip", "127.0.0.1",
                    "--bind-ip", "127.0.0.1",
                    "--targets-file", str(targets_a),
                    "--pool-size", "256",
                    "--pps", "2000",
                    "--duration-sec", "5.0",
                    "--start-at-ms", str(start_at_ms),
                    "--token", tok,
                    "--local-ports-file", str(ports_a),
                    "--pre-stun", f"127.0.0.1:{stun.port}",
                    "--output", str(out_a),
                ]
                cmd_b = [
                    udp_bin, "punch",
                    "--peer-ip", "127.0.0.1",
                    "--bind-ip", "127.0.0.1",
                    "--targets-file", str(targets_b),
                    "--pool-size", "256",
                    "--pps", "2000",
                    "--duration-sec", "5.0",
                    "--start-at-ms", str(start_at_ms),
                    "--token", tok,
                    "--local-ports-file", str(ports_b),
                    "--pre-stun", f"127.0.0.1:{stun.port}",
                    "--output", str(out_b),
                ]
                pa = subprocess.Popen(cmd_a, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                pb = subprocess.Popen(cmd_b, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                _, err_a = pa.communicate(timeout=20)
                _, err_b = pb.communicate(timeout=20)
                self.assertEqual(pa.returncode, 0, f"punch A failed: {err_a}")
                self.assertEqual(pb.returncode, 0, f"punch B failed: {err_b}")

                res_a = json.loads(out_a.read_text(encoding="utf-8"))
                res_b = json.loads(out_b.read_text(encoding="utf-8"))
                print(f"\n[c-punch A] {res_a}")
                print(f"[c-punch B] {res_b}")

                self.assertTrue(res_a["punched"])
                self.assertTrue(res_b["punched"])
                self.assertEqual(res_a["pool_size"], 256)
                self.assertEqual(res_b["pool_size"], 256)
                self.assertEqual(res_a["targets_count"], 256)
                self.assertGreaterEqual(res_a["actual_pps"], 1800.0)
                self.assertGreaterEqual(res_b["actual_pps"], 1800.0)
                # Verify zero-offset STUN anchoring on pool[0..7]
                self.assertEqual(res_a["pre_stun_count"], 8)
                self.assertEqual(res_b["pre_stun_count"], 8)
                self.assertEqual(res_a["anchored_ports"], pa_ports[:8])
                self.assertEqual(res_b["anchored_ports"], pb_ports[:8])
        finally:
            stun.stop()

    def _run_c_bridge_e2e(
        self,
        *,
        mode: str,
        duration_sec: float,
        base_loss: float,
        extra_owd_ms: float = 15.0,
        use_mesh: bool = False,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        bridge_bin = str(_find_binary("hysteria_bridge"))
        openssl_bin = find_openssl()
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            c_cert, c_key = generate_self_signed_cert(openssl_bin, td_p, prefix="cli", cn="CBridgeClient")

            srv = MockSunshineServer(
                bind_ip="127.0.0.1",
                http_port=0, https_port=0, rtsp_port=0,
                video_port=0, audio_port=0, control_port=0,
                auto_pin="1234",
                bitrate_mbps=15.0,
                fps=60,
                packetsize=1200,
                gop_frames=60,
            )
            srv.start()

            b_http = _free_tcp_port()
            b_https = _free_tcp_port()
            b_rtsp = _free_tcp_port()
            b_ctrl = _free_udp_port()
            h_stats_port = _free_tcp_port()
            h_out = td_p / "host_stats.json"

            l_http = _free_tcp_port()
            l_https = _free_tcp_port()
            l_rtsp = _free_tcp_port()
            l_vid = _free_udp_port()
            l_aud = _free_udp_port()
            l_ctl = _free_udp_port()
            c_data = _free_udp_port()
            c_stats_port = _free_tcp_port()
            c_out = td_p / "client_stats.json"

            host_mesh: Optional[ZTMeshNode] = None
            cli_mesh: Optional[ZTMeshNode] = None
            host_proc: Optional[subprocess.Popen[str]] = None
            cli_proc: Optional[subprocess.Popen[str]] = None
            rtsp_sock: Optional[socket.socket] = None
            vid_sock: Optional[socket.socket] = None
            aud_sock: Optional[socket.socket] = None
            ctl_sock: Optional[socket.socket] = None

            try:
                mesh_api_url = ""
                if use_mesh:
                    host_mesh = ZTMeshNode(
                        zt_ip="127.0.0.1", mesh_port=0, api_port=-1,
                        roles=["sunshine-host"],
                        sunshine_http_port=srv.http_port,
                        disable_mcast=True, disable_bcast=True,
                        beacon_interval_sec=0.2, pex_interval_sec=0.3,
                        node_id="c-host",
                    )
                    host_mesh.bridge_ports = {"http": b_http, "https": b_https, "rtsp": b_rtsp, "ctrl": b_ctrl}
                    host_mesh.start()

                    c_api_port = _free_tcp_port()
                    cli_mesh = ZTMeshNode(
                        zt_ip="127.0.0.1", mesh_port=0, api_port=c_api_port,
                        roles=["moonlight-client"],
                        auto_probe_sunshine=False,
                        disable_mcast=True, disable_bcast=True,
                        seed_peers=[("127.0.0.1", host_mesh.mesh_port)],
                        beacon_interval_sec=0.2, pex_interval_sec=0.3,
                        node_id="c-cli",
                    ).start()
                    host_mesh.add_seed_peer("127.0.0.1", cli_mesh.mesh_port)
                    host_mesh.send_beacon_now()
                    cli_mesh.send_beacon_now()
                    mesh_api_url = f"http://127.0.0.1:{c_api_port}"

                host_cmd = [
                    bridge_bin, "host",
                    "--bind-ip", "127.0.0.1",
                    "--sunshine-host", "127.0.0.1",
                    "--sunshine-http-port", str(srv.http_port),
                    "--sunshine-https-port", str(srv.https_port),
                    "--sunshine-rtsp-port", str(srv.rtsp_port),
                    "--bridge-http-port", str(b_http),
                    "--bridge-https-port", str(b_https),
                    "--bridge-rtsp-port", str(b_rtsp),
                    "--ctrl-port", str(b_ctrl),
                    "--mode", mode,
                    "--k-active", "8",
                    "--s-warm", "2",
                    "--per-tuple-cap", "3.8",
                    "--initial-mbps", "10.0",
                    "--max-mbps", "1000.0",
                    "--t-hop-sec", "15.0",
                    "--block-threshold-mbps", "5.0",
                    "--blocked-drop-rate", "0.80",
                    "--base-loss", str(base_loss),
                    "--extra-owd-ms", str(extra_owd_ms),
                    "--stats-port", str(h_stats_port),
                    "--output", str(h_out),
                ]
                host_proc = subprocess.Popen(host_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                _wait_tcp("127.0.0.1", b_http, timeout=5.0)
                _wait_tcp("127.0.0.1", h_stats_port, timeout=5.0)

                cli_cmd = [
                    bridge_bin, "client",
                    "--bind-ip", "127.0.0.1",
                    "--local-bind-ip", "127.0.0.1",
                    "--host-http-port", str(b_http),
                    "--host-https-port", str(b_https),
                    "--host-rtsp-port", str(b_rtsp),
                    "--host-ctrl-port", str(b_ctrl),
                    "--local-http-port", str(l_http),
                    "--local-https-port", str(l_https),
                    "--local-rtsp-port", str(l_rtsp),
                    "--local-video-port", str(l_vid),
                    "--local-audio-port", str(l_aud),
                    "--local-control-port", str(l_ctl),
                    "--data-port", str(c_data),
                    "--mode", mode,
                    "--extra-owd-ms", str(extra_owd_ms),
                    "--stats-port", str(c_stats_port),
                    "--output", str(c_out),
                ]
                if mesh_api_url:
                    cli_cmd.extend(["--mesh-api-url", mesh_api_url])
                else:
                    cli_cmd.extend(["--host-ip", "127.0.0.1"])

                cli_proc = subprocess.Popen(cli_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                _wait_tcp("127.0.0.1", l_http, timeout=8.0)
                _wait_tcp("127.0.0.1", c_stats_port, timeout=5.0)

                # 5-step PIN pairing through pure C transparent TCP/mTLS proxy
                ok, srv_pem = _do_5step_pair(
                    "127.0.0.1", l_http, l_https,
                    "1234", "UID-CBRIDGE", c_cert, c_key, openssl_bin,
                )
                self.assertTrue(ok, "5-step pairing through C bridge failed")
                self.assertEqual(srv_pem.strip(), srv.server_cert_pem.strip())

                st_l, _ = _https_mtls_get(
                    "127.0.0.1", l_https,
                    "/launch?uniqueid=UID-CBRIDGE&appid=881448767&mode=1920x1080x60&rikey=00112233445566778899aabbccddeeff&rikeyid=5",
                    c_cert, c_key,
                )
                self.assertEqual(st_l, 200)

                # RTSP SETUP negotiation (verifies sniffing on host & rewrite on client)
                rtsp_sock, local_sports = _negotiate_rtsp("127.0.0.1", l_rtsp)
                self.assertEqual(local_sports["video"], l_vid)
                self.assertEqual(local_sports["audio"], l_aud)
                self.assertEqual(local_sports["control"], l_ctl)

                # Send UDP pings via INPUT_FAST dual-send uplink
                vid_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                vid_sock.bind(("127.0.0.1", 0))
                vid_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                vid_sock.sendto(b"PING", ("127.0.0.1", l_vid))

                aud_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                aud_sock.bind(("127.0.0.1", 0))
                aud_sock.sendto(b"PING", ("127.0.0.1", l_aud))

                ctl_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                ctl_sock.bind(("127.0.0.1", 0))
                ctl_sock.sendto(b"KEEPALIVE", ("127.0.0.1", l_ctl))

                time.sleep(0.25)
                _rtsp_exchange(rtsp_sock, f"PLAY rtsp://127.0.0.1:{l_rtsp}/ RTSP/1.0\r\nCSeq: 7\r\n\r\n")

                vid_metrics = _collect_video_frames(vid_sock, duration_sec=duration_sec)
                time.sleep(0.15)  # let final TWCC_FB reach host

                _http_post_stop(c_stats_port)
                _http_post_stop(h_stats_port)
                cli_proc.wait(timeout=8)
                host_proc.wait(timeout=8)

                hstats = json.loads(h_out.read_text(encoding="utf-8"))
                cstats = json.loads(c_out.read_text(encoding="utf-8"))
                return vid_metrics, cstats, hstats
            finally:
                for s in (rtsp_sock, vid_sock, aud_sock, ctl_sock):
                    if s is not None:
                        try:
                            s.close()
                        except OSError:
                            pass
                for proc, sp in ((cli_proc, c_stats_port), (host_proc, h_stats_port)):
                    if proc is not None and proc.poll() is None:
                        _http_post_stop(sp)
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=3)
                if cli_mesh is not None:
                    cli_mesh.stop()
                if host_mesh is not None:
                    host_mesh.stop()
                srv.stop()

    def test_sunshine_e2e_ab_pure_c_bridge(self) -> None:
        # 1) Baseline single-tuple under 5.0M/80% + 10% base loss + 30ms RTT
        base_vid, base_cli, base_host = self._run_c_bridge_e2e(
            mode="baseline-single-tuple",
            duration_sec=3.5,
            base_loss=0.10,
            extra_owd_ms=15.0,
            use_mesh=False,
        )
        print(
            f"\n[C-BRIDGE BASELINE] video={base_vid} trips={base_host['trips']} "
            f"max_tuple={base_host['max_single_tuple_mbps']} "
            f"rtt_p50={base_host['rtt_p50_ms']}ms rtt_p95={base_host['rtt_p95_ms']}ms",
            flush=True,
        )
        self.assertGreaterEqual(base_host["trips"], 1, "Baseline must trip the 5.0 Mbps QoS block")
        self.assertLess(base_vid["complete_frame_ratio"], 0.30)

        # 2) Pure-C HysteriaNet under 5.0M/80% + 10% base loss + 30ms RTT (+ mesh discovery)
        hn_vid, hn_cli, hn_host = self._run_c_bridge_e2e(
            mode="hysteria",
            duration_sec=5.0,
            base_loss=0.10,
            extra_owd_ms=15.0,
            use_mesh=True,
        )
        print(
            f"[C-BRIDGE HYSTERIA] video={hn_vid} trips={hn_host['trips']} "
            f"max_tuple={hn_host['max_single_tuple_mbps']} fec=({hn_host['fec_k']},{hn_host['fec_m']}) "
            f"pre_loss={hn_cli['pre_fec_loss_rate']*100:.2f}% post_loss={hn_cli['post_fec_loss_rate']*100:.2f}% "
            f"fec_rec={hn_cli['fec_recovered_packets']} "
            f"rtt_p50={hn_host['rtt_p50_ms']}ms rtt_p95={hn_host['rtt_p95_ms']}ms rtt_p99={hn_host['rtt_p99_ms']}ms "
            f"startup_peak_wb={hn_host['startup_peak_wire_budget_mbps']}Mbps",
            flush=True,
        )
        self.assertEqual(hn_host["trips"], 0, "Pure-C HysteriaNet must keep all tuples below 5.0 Mbps")
        self.assertLess(hn_host["max_single_tuple_mbps"], 5.0)
        self.assertGreaterEqual(hn_vid["complete_frame_ratio"], 0.95, f"Expected >=95% complete frames, got {hn_vid}")
        self.assertLess(hn_cli["post_fec_loss_rate"], 0.02, f"Expected post-FEC loss <2%, got {hn_cli['post_fec_loss_rate']}")
        self.assertLess(hn_host["rtt_p95_ms"], 42.0, f"Expected rtt_p95 <42ms, got {hn_host['rtt_p95_ms']}")
        self.assertGreaterEqual(hn_cli["fec_recovered_packets"], 1)


if __name__ == "__main__":
    unittest.main()
