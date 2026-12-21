"""End-to-end loopback tests for mock_sunshine.py and sunshine_bridge.py.

Covers:
  1. Pure-Python FIPS-197 AES-128-ECB known-answer test vector.
  2. MockSunshineServer standalone: /serverinfo, 5-step PIN pairing (real
     RSA-2048 mTLS), wrong-PIN rejection, /applist, /launch, RTSP, 60fps
     RTP + NV_VIDEO_PACKET streaming, and /cancel.
  3. ZTMeshNode zero-manual-IP discovery + transparent HTTPS mTLS passthrough
     + RTSP SETUP dynamic server_port sniffing & rewriting.
  4. Strictly fair A/B test under 5.0 Mbps / 80%-drop QoS simulator:
     Baseline single-tuple collapses vs HysteriaNet K=8+2 stays trips=0 with
     high complete video frame rate and forced blackhole failover.
"""

from __future__ import annotations

import hashlib
import http.client
import os
import re
import secrets
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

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
from hysterianet.qos_sim import QoSConfig
from hysterianet.sunshine_bridge import (
    MoonlightClientBridge,
    SunshineHostBridge,
)
from hysterianet.zt_mesh import ZTMeshNode


def _http_get(host: str, port: int, path: str, timeout: float = 5.0) -> Tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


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
    """Perform exact Moonlight/Sunshine 5-step PIN pairing."""
    client_pem = client_cert_path.read_bytes()
    client_der = pem_to_der(client_pem)
    client_sig = extract_x509_signature(client_der)
    salt = secrets.token_bytes(16)
    aes_key = hashlib.sha256(salt + pin.encode("utf-8")).digest()[:16]

    # Step 1: getservercert
    st, body = _http_get(
        host, http_port,
        f"/pair?uniqueid={uniqueid}&devicename=test&updateState=1&phrase=getservercert"
        f"&salt={salt.hex()}&clientcert={client_pem.hex()}",
    )
    if st != 200 or _xml_text(body, "paired") != "1":
        return False, b""
    server_pem = bytes.fromhex(_xml_text(body, "plaincert"))
    server_der = pem_to_der(server_pem)
    server_sig = extract_x509_signature(server_der)

    # Step 2: clientchallenge
    client_challenge = secrets.token_bytes(16)
    enc_cc = aes128_ecb_encrypt(aes_key, client_challenge)
    st, body = _http_get(
        host, http_port,
        f"/pair?uniqueid={uniqueid}&devicename=test&updateState=1&clientchallenge={enc_cc.hex()}",
    )
    if st != 200 or _xml_text(body, "paired") != "1":
        return False, server_pem
    enc_resp = bytes.fromhex(_xml_text(body, "challengeresponse"))
    dec_resp = aes128_ecb_decrypt(aes_key, enc_resp)
    server_hash = dec_resp[:32]
    server_challenge = dec_resp[32:48]

    # Step 3: serverchallengeresp
    client_secret = secrets.token_bytes(16)
    client_hash = hashlib.sha256(server_challenge + client_sig + client_secret).digest()
    enc_ch = aes128_ecb_encrypt(aes_key, client_hash)
    st, body = _http_get(
        host, http_port,
        f"/pair?uniqueid={uniqueid}&devicename=test&updateState=1&serverchallengeresp={enc_ch.hex()}",
    )
    if st != 200 or _xml_text(body, "paired") != "1":
        return False, server_pem
    pairing_secret = bytes.fromhex(_xml_text(body, "pairingsecret"))
    server_secret = pairing_secret[:16]
    server_secret_sig = pairing_secret[16:]

    # Verify server challenge hash and RSA signature
    expected_server_hash = hashlib.sha256(client_challenge + server_sig + server_secret).digest()
    if expected_server_hash != server_hash:
        return False, server_pem
    if not openssl_rsa_sha256_verify(openssl_bin, server_pem, server_secret, server_secret_sig):
        return False, server_pem

    # Step 4: clientpairingsecret
    client_sig_over_secret = openssl_rsa_sha256_sign(openssl_bin, client_key_path, client_secret)
    client_blob = client_secret + client_sig_over_secret
    st, body = _http_get(
        host, http_port,
        f"/pair?uniqueid={uniqueid}&devicename=test&updateState=1&clientpairingsecret={client_blob.hex()}",
    )
    if st != 200 or _xml_text(body, "paired") != "1":
        return False, server_pem

    # Step 5: HTTPS mTLS pairchallenge
    st, body = _https_mtls_get(
        host, https_port,
        f"/pair?uniqueid={uniqueid}&devicename=test&updateState=1&phrase=pairchallenge",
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


def _collect_video_frames(
    vid_sock: socket.socket,
    duration_sec: float,
) -> Dict[str, Any]:
    """Receive Moonlight RTP + NV_VIDEO_PACKET packets and compute frame completeness."""
    vid_sock.settimeout(0.05)
    deadline = time.monotonic() + duration_sec
    packets = 0
    total_bytes = 0
    # frame_idx -> {"sof": bool, "eof": bool, "idr": bool, "pkts": set[int], "min_i": int, "max_i": int}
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
    complete_idr = 0
    total_idr = 0
    for fr in frames.values():
        if fr["idr"]:
            total_idr += 1
        expected_cnt = fr["max_i"] - fr["min_i"] + 1
        is_complete = fr["sof"] and fr["eof"] and (len(fr["pkts"]) == expected_cnt)
        if is_complete:
            complete_frames += 1
            if fr["idr"]:
                complete_idr += 1

    # Span of frame indices seen
    if frames:
        expected_frames = max(frames.keys()) - min(frames.keys()) + 1
    else:
        expected_frames = 0
    complete_ratio = (complete_frames / expected_frames) if expected_frames > 0 else 0.0
    return {
        "packets": packets,
        "bytes": total_bytes,
        "mbps": round(mbps, 3),
        "frames_seen": len(frames),
        "expected_frames": expected_frames,
        "complete_frames": complete_frames,
        "complete_frame_ratio": round(complete_ratio, 4),
        "total_idr": total_idr,
        "complete_idr": complete_idr,
    }


class TestAES128PurePython(unittest.TestCase):
    def test_fips_197_vector(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct_expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        ct = aes128_ecb_encrypt(key, pt)
        self.assertEqual(ct, ct_expected)
        self.assertEqual(aes128_ecb_decrypt(key, ct), pt)


class TestMockSunshineStandalone(unittest.TestCase):
    def test_pairing_mtls_rtsp_and_rtp_stream(self) -> None:
        openssl_bin = find_openssl()
        with tempfile.TemporaryDirectory() as td:
            c_cert, c_key = generate_self_signed_cert(openssl_bin, Path(td), prefix="cli", cn="TestClient")
            srv = MockSunshineServer(
                bind_ip="127.0.0.1",
                http_port=0,
                https_port=0,
                rtsp_port=0,
                video_port=0,
                audio_port=0,
                control_port=0,
                auto_pin="1234",
                bitrate_mbps=15.0,
                fps=60,
                packetsize=1200,
            )
            srv.start()
            try:
                # 1. /serverinfo XML
                st, body = _http_get("127.0.0.1", srv.http_port, "/serverinfo")
                self.assertEqual(st, 200)
                self.assertEqual(_xml_text(body, "state"), "SUNSHINE_SERVER_FREE")
                self.assertEqual(_xml_text(body, "HttpsPort"), str(srv.https_port))

                # 2. Unauthorized /applist over HTTP -> 401
                st_unauth, _ = _http_get("127.0.0.1", srv.http_port, "/applist")
                self.assertEqual(st_unauth, 401)

                # 3. Wrong PIN fails Step 4
                ok_bad, _ = _do_5step_pair(
                    "127.0.0.1", srv.http_port, srv.https_port,
                    "9999", "UID-BAD", c_cert, c_key, openssl_bin,
                )
                self.assertFalse(ok_bad)

                # 4. Correct 5-step PIN pairing + real mTLS pairchallenge
                ok, srv_pem = _do_5step_pair(
                    "127.0.0.1", srv.http_port, srv.https_port,
                    "1234", "UID-GOOD", c_cert, c_key, openssl_bin,
                )
                self.assertTrue(ok)
                self.assertIn(b"BEGIN CERTIFICATE", srv_pem)

                # 5. mTLS /applist and /launch
                st_apps, apps_xml = _https_mtls_get(
                    "127.0.0.1", srv.https_port, "/applist?uniqueid=UID-GOOD", c_cert, c_key,
                )
                self.assertEqual(st_apps, 200)
                self.assertIn(b"Desktop", apps_xml)

                st_launch, launch_xml = _https_mtls_get(
                    "127.0.0.1", srv.https_port,
                    "/launch?uniqueid=UID-GOOD&appid=881448767&mode=1920x1080x60&rikey=00112233445566778899aabbccddeeff&rikeyid=1",
                    c_cert, c_key,
                )
                self.assertEqual(st_launch, 200)
                self.assertIn(b"rtsp://", launch_xml)

                # 6. RTSP negotiation + UDP ping + 60fps RTP stream
                rtsp_sock, sports = _negotiate_rtsp("127.0.0.1", srv.rtsp_port)
                self.assertEqual(sports["video"], srv.video_port)
                self.assertEqual(sports["audio"], srv.audio_port)
                self.assertEqual(sports["control"], srv.control_port)

                vid_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                vid_sock.bind(("127.0.0.1", 0))
                vid_sock.sendto(b"PING", ("127.0.0.1", sports["video"]))
                _rtsp_exchange(rtsp_sock, f"PLAY rtsp://127.0.0.1:{srv.rtsp_port}/ RTSP/1.0\r\nCSeq: 7\r\n\r\n")

                metrics = _collect_video_frames(vid_sock, duration_sec=1.5)
                vid_sock.close()
                rtsp_sock.close()

                self.assertGreater(metrics["packets"], 1000)
                self.assertGreater(metrics["complete_frame_ratio"], 0.95)
                self.assertGreaterEqual(metrics["complete_idr"], 1)

                # 7. mTLS /cancel restores SUNSHINE_SERVER_FREE
                st_cancel, _ = _https_mtls_get(
                    "127.0.0.1", srv.https_port, "/cancel?uniqueid=UID-GOOD", c_cert, c_key,
                )
                self.assertEqual(st_cancel, 200)
                _, si_after = _http_get("127.0.0.1", srv.http_port, "/serverinfo")
                self.assertEqual(_xml_text(si_after, "state"), "SUNSHINE_SERVER_FREE")
            finally:
                srv.stop()


class TestSunshineBridgeEndToEnd(unittest.TestCase):
    def _run_ab_scenario(
        self,
        *,
        mode: str,
        duration_sec: float,
        base_loss_rate: float,
        blackhole_at_sec: Optional[float] = None,
        blackhole_dur_sec: float = 0.0,
        use_mesh_discovery: bool = True,
        t_hop_sec: float = 15.0,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        openssl_bin = find_openssl()
        with tempfile.TemporaryDirectory() as td:
            c_cert, c_key = generate_self_signed_cert(openssl_bin, Path(td), prefix="cli", cn="BridgeClient")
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

            host_mesh: Optional[ZTMeshNode] = None
            cli_mesh: Optional[ZTMeshNode] = None
            host_bridge: Optional[SunshineHostBridge] = None
            cli_bridge: Optional[MoonlightClientBridge] = None
            rtsp_sock: Optional[socket.socket] = None
            vid_sock: Optional[socket.socket] = None
            aud_sock: Optional[socket.socket] = None
            ctl_sock: Optional[socket.socket] = None

            try:
                if use_mesh_discovery:
                    host_mesh = ZTMeshNode(
                        zt_ip="127.0.0.1",
                        mesh_port=0,
                        api_port=-1,
                        roles=["sunshine-host"],
                        sunshine_http_port=srv.http_port,
                        disable_mcast=True,
                        disable_bcast=True,
                        beacon_interval_sec=0.2,
                        pex_interval_sec=0.3,
                        node_id="host-node",
                    ).start()
                    cli_mesh = ZTMeshNode(
                        zt_ip="127.0.0.1",
                        mesh_port=0,
                        api_port=-1,
                        roles=["moonlight-client"],
                        auto_probe_sunshine=False,
                        disable_mcast=True,
                        disable_bcast=True,
                        seed_peers=[("127.0.0.1", host_mesh.mesh_port)],
                        beacon_interval_sec=0.2,
                        pex_interval_sec=0.3,
                        node_id="cli-node",
                    ).start()
                    host_mesh.add_seed_peer("127.0.0.1", cli_mesh.mesh_port)

                qos_cfg = QoSConfig(
                    enabled=True,
                    block_threshold_mbps=5.0,
                    blocked_drop_rate=0.80,
                    cooldown_sec=60.0,
                    renew_on_traffic=True,
                    base_loss_rate=base_loss_rate,
                    extra_owd_ms=10.0,
                    blackhole_at_sec=blackhole_at_sec,
                    blackhole_dur_sec=blackhole_dur_sec,
                    blackhole_drop_rate=0.80,
                    seed=42,
                )
                host_bridge = SunshineHostBridge(
                    bind_ip="127.0.0.1",
                    sunshine_host="127.0.0.1",
                    sunshine_http_port=srv.http_port,
                    sunshine_https_port=srv.https_port,
                    sunshine_rtsp_port=srv.rtsp_port,
                    sunshine_video_port=9999,   # intentionally stale to prove RTSP SETUP sniffing!
                    sunshine_audio_port=9998,
                    sunshine_control_port=9997,
                    bridge_http_port=0,
                    bridge_https_port=0,
                    bridge_rtsp_port=0,
                    ctrl_port=0,
                    mode=mode,
                    active_subflows=8,
                    warm_standby=2,
                    per_subflow_cap_mbps=3.8,
                    target_bitrate_mbps=15.0,
                    t_hop_sec=t_hop_sec,
                    initial_fec_level=0,
                    qos_config=qos_cfg,
                    mesh_node=host_mesh,
                )
                host_bridge.start()

                if use_mesh_discovery and host_mesh and cli_mesh:
                    host_mesh.send_beacon_now()
                    cli_mesh.send_beacon_now()

                # Client bridge discovers Host automatically via ZTMesh (zero manual host_zt_ip!)
                cli_bridge = MoonlightClientBridge(
                    bind_ip="127.0.0.1",
                    local_bind_ip="127.0.0.1",
                    host_zt_ip="" if use_mesh_discovery else "127.0.0.1",
                    host_http_port=host_bridge.bridge_http_port,
                    host_https_port=host_bridge.bridge_https_port,
                    host_rtsp_port=host_bridge.bridge_rtsp_port,
                    host_ctrl_port=host_bridge.ctrl_port,
                    local_http_port=0,
                    local_https_port=0,
                    local_rtsp_port=0,
                    local_video_port=0,
                    local_audio_port=0,
                    local_control_port=0,
                    data_port=0,
                    extra_owd_ms=10.0,
                    mesh_node=cli_mesh,
                    discovery_timeout_sec=6.0,
                )
                cli_bridge.start()
                self.assertTrue(cli_bridge._host_connected.is_set())

                # Verify full 5-step PIN pairing through transparent TCP/mTLS proxies
                ok, srv_pem = _do_5step_pair(
                    "127.0.0.1",
                    cli_bridge.local_http_port,
                    cli_bridge.local_https_port,
                    "1234", "UID-BRIDGE", c_cert, c_key, openssl_bin,
                )
                self.assertTrue(ok, "5-step pairing through bridge failed")
                self.assertEqual(srv_pem.strip(), srv.server_cert_pem.strip(), "mTLS server cert must pass through untouched")

                # mTLS /launch through bridge
                st_l, _ = _https_mtls_get(
                    "127.0.0.1", cli_bridge.local_https_port,
                    "/launch?uniqueid=UID-BRIDGE&appid=881448767&mode=1920x1080x60&rikey=00112233445566778899aabbccddeeff&rikeyid=7",
                    c_cert, c_key,
                )
                self.assertEqual(st_l, 200)

                # RTSP negotiation through bridge (verifies server_port sniffing & rewrite)
                rtsp_sock, local_sports = _negotiate_rtsp("127.0.0.1", cli_bridge.local_rtsp_port)
                self.assertEqual(local_sports["video"], cli_bridge.local_video_port)
                self.assertEqual(local_sports["audio"], cli_bridge.local_audio_port)
                self.assertEqual(local_sports["control"], cli_bridge.local_control_port)
                # Host must have dynamically learned mock_sunshine's real UDP ports
                self.assertEqual(host_bridge.discovered_udp_ports["video"], srv.video_port)
                self.assertEqual(host_bridge.discovered_udp_ports["audio"], srv.audio_port)
                self.assertEqual(host_bridge.discovered_udp_ports["control"], srv.control_port)

                # Send UDP pings via INPUT_FAST uplink
                vid_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                vid_sock.bind(("127.0.0.1", 0))
                vid_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
                vid_sock.sendto(b"PING", ("127.0.0.1", local_sports["video"]))

                aud_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                aud_sock.bind(("127.0.0.1", 0))
                aud_sock.sendto(b"PING", ("127.0.0.1", local_sports["audio"]))

                ctl_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                ctl_sock.bind(("127.0.0.1", 0))
                ctl_sock.sendto(b"KEEPALIVE", ("127.0.0.1", local_sports["control"]))

                time.sleep(0.15)
                _rtsp_exchange(rtsp_sock, f"PLAY rtsp://127.0.0.1:{cli_bridge.local_rtsp_port}/ RTSP/1.0\r\nCSeq: 7\r\n\r\n")

                video_metrics = _collect_video_frames(vid_sock, duration_sec=duration_sec)
                cstats = cli_bridge.get_stats(fetch_host=True)
                hstats = host_bridge.get_stats()
                return video_metrics, cstats, hstats
            finally:
                for s in (rtsp_sock, vid_sock, aud_sock, ctl_sock):
                    if s is not None:
                        try:
                            s.close()
                        except OSError:
                            pass
                if cli_bridge is not None:
                    cli_bridge.stop()
                if host_bridge is not None:
                    host_bridge.stop()
                if cli_mesh is not None:
                    cli_mesh.stop()
                if host_mesh is not None:
                    host_mesh.stop()
                srv.stop()

    def test_ab_baseline_collapses_vs_hysterianet_survives(self) -> None:
        # Baseline single-tuple: 15 Mbps vs 5.0 Mbps / 80% drop block
        base_vid, base_cli, base_host = self._run_ab_scenario(
            mode="baseline-single-tuple",
            duration_sec=3.5,
            base_loss_rate=0.0,
            use_mesh_discovery=True,
        )
        print(
            f"\n[BASELINE] video={base_vid} max_tuple={base_host['max_single_tuple_mbps']} "
            f"trips={base_host['trips']} rtt_p50={base_cli['rtt_p50_ms']}ms",
            flush=True,
        )
        self.assertGreaterEqual(base_host["trips"], 1, "Baseline must trip the 5.0 Mbps QoS block")
        self.assertGreater(base_host["max_single_tuple_mbps"], 5.0)
        self.assertLess(base_vid["complete_frame_ratio"], 0.30, "Baseline complete frame rate should collapse under 80% drop")

        # HysteriaNet K=8+2: 15 Mbps + 5% base loss + forced 80% blackhole at t=2.2s
        hn_vid, hn_cli, hn_host = self._run_ab_scenario(
            mode="hysteria",
            duration_sec=4.0,
            base_loss_rate=0.05,
            blackhole_at_sec=2.2,
            blackhole_dur_sec=2.0,
            use_mesh_discovery=True,
            t_hop_sec=10.0,
        )
        print(
            f"[HYSTERIANET] video={hn_vid} max_tuple={hn_host['max_single_tuple_mbps']} "
            f"trips={hn_host['trips']} pre_loss={hn_cli['pre_fec_loss_rate']*100:.2f}% "
            f"post_loss={hn_cli['post_fec_loss_rate']*100:.2f}% fec_rec={hn_cli['fec_recovered_packets']} "
            f"failovers={hn_host['failover_switches']} hops={hn_host['proactive_hops']} "
            f"rtt_p50={hn_cli['rtt_p50_ms']}ms ({hn_cli['rtt_ratio_pct']}%)",
            flush=True,
        )
        self.assertEqual(hn_host["trips"], 0, "HysteriaNet must keep every 5-tuple below 5.0 Mbps")
        self.assertLess(hn_host["max_single_tuple_mbps"], 5.0)
        self.assertGreater(hn_vid["complete_frame_ratio"], 0.80, "HysteriaNet must preserve high complete frame rate")
        self.assertGreater(hn_vid["mbps"], base_vid["mbps"] * 2.5)
        self.assertGreaterEqual(hn_cli["fec_recovered_packets"], 1)

    def test_constrained_link_dynamic_bitrate_and_no_fec_death_spiral(self) -> None:
        """50 Mbps requested over a 20 Mbps constrained link (+10% random loss).

        Verifies:
          - mock_sunshine POST /control/bitrate dynamic rate control works & records history.
          - BidirectionalBandwidthManager converges without hardcoded 20M hint (initial=10, max=1000).
          - Congestion-gated FEC never enters L4 (8,8) death spiral.
          - min_mbps never inflates above wire_budget_mbps.
          - trips == 0 (< 5.0 Mbps/tuple) and MoonlightClientBridge records non-null host_stats.
        """
        openssl_bin = find_openssl()
        with tempfile.TemporaryDirectory() as td:
            c_cert, c_key = generate_self_signed_cert(openssl_bin, Path(td), prefix="cli", cn="AdaptClient")
            srv = MockSunshineServer(
                bind_ip="127.0.0.1",
                http_port=0, https_port=0, rtsp_port=0,
                video_port=0, audio_port=0, control_port=0,
                auto_pin="1234",
                bitrate_mbps=50.0,  # Intentionally request 50 Mbps over a 20 Mbps link!
                fps=60,
                packetsize=1200,
                gop_frames=60,
            )
            srv.start()

            host_bridge: Optional[SunshineHostBridge] = None
            cli_bridge: Optional[MoonlightClientBridge] = None
            rtsp_sock: Optional[socket.socket] = None
            vid_sock: Optional[socket.socket] = None
            try:
                # Verify standalone POST /control/bitrate bounds & validation
                conn = http.client.HTTPConnection("127.0.0.1", srv.http_port, timeout=3.0)
                conn.request("POST", "/control/bitrate", body=b'{"bad": 1}', headers={"Content-Type": "application/json"})
                self.assertEqual(conn.getresponse().status, 400)
                conn.close()

                qos_cfg = QoSConfig(
                    enabled=True,
                    block_threshold_mbps=5.0,
                    blocked_drop_rate=0.80,
                    cooldown_sec=60.0,
                    renew_on_traffic=True,
                    base_loss_rate=0.10,
                    extra_owd_ms=10.0,
                    seed=7,
                )
                host_bridge = SunshineHostBridge(
                    bind_ip="127.0.0.1",
                    sunshine_host="127.0.0.1",
                    sunshine_http_port=srv.http_port,
                    sunshine_https_port=srv.https_port,
                    sunshine_rtsp_port=srv.rtsp_port,
                    sunshine_video_port=srv.video_port,
                    sunshine_audio_port=srv.audio_port,
                    sunshine_control_port=srv.control_port,
                    bridge_http_port=0,
                    bridge_https_port=0,
                    bridge_rtsp_port=0,
                    ctrl_port=0,
                    mode="hysteria",
                    active_subflows=8,
                    warm_standby=2,
                    per_subflow_cap_mbps=3.8,
                    target_bitrate_mbps=50.0,
                    t_hop_sec=15.0,
                    initial_fec_level=0,
                    qos_config=qos_cfg,
                    enable_bw_adapt=True,
                    bw_initial_mbps=10.0,
                    bw_min_mbps=2.0,
                    bw_max_mbps=1000.0,  # Zero manual 20M hint!
                    enable_bitrate_control=True,
                )
                host_bridge.start()

                # Wrap host dispatch with a deterministic 20 Mbps bottleneck (queueing delay + drop)
                link_cap_bps = 20_000_000.0
                queue_cap_ms = 25.0
                orig_dispatch = host_bridge._dispatch_wire_packet
                orig_probe_append = host_bridge.probe_rtt_samples_ms.append
                tb_lock = threading.Lock()
                queue_release_at = [0.0]

                class _QueueingRttDeque(deque):  # type: ignore[type-arg]
                    def append(self, val: float) -> None:
                        now = time.monotonic()
                        with tb_lock:
                            q_ms = max(0.0, (queue_release_at[0] - now) * 1000.0)
                        super().append(val + q_ms)

                host_bridge.probe_rtt_samples_ms = _QueueingRttDeque(maxlen=4000)

                def _shaped_dispatch(sock: socket.socket, ft: Any, dst: Tuple[str, int], raw: bytes) -> bool:
                    now = time.monotonic()
                    ser_s = (len(raw) * 8.0) / link_cap_bps
                    with tb_lock:
                        start_t = max(now, queue_release_at[0])
                        q_ms = (start_t - now) * 1000.0
                        if q_ms > queue_cap_ms:
                            return False
                        queue_release_at[0] = start_t + ser_s
                    return orig_dispatch(sock, ft, dst, raw)

                host_bridge._dispatch_wire_packet = _shaped_dispatch  # type: ignore[method-assign]

                cli_bridge = MoonlightClientBridge(
                    bind_ip="127.0.0.1",
                    local_bind_ip="127.0.0.1",
                    host_zt_ip="127.0.0.1",
                    host_http_port=host_bridge.bridge_http_port,
                    host_https_port=host_bridge.bridge_https_port,
                    host_rtsp_port=host_bridge.bridge_rtsp_port,
                    host_ctrl_port=host_bridge.ctrl_port,
                    local_http_port=0, local_https_port=0, local_rtsp_port=0,
                    local_video_port=0, local_audio_port=0, local_control_port=0,
                    data_port=0,
                    extra_owd_ms=10.0,
                )
                cli_bridge.start()
                self.assertTrue(cli_bridge._host_connected.is_set())

                ok, _ = _do_5step_pair(
                    "127.0.0.1", cli_bridge.local_http_port, cli_bridge.local_https_port,
                    "1234", "UID-ADAPT", c_cert, c_key, openssl_bin,
                )
                self.assertTrue(ok)
                st_l, _ = _https_mtls_get(
                    "127.0.0.1", cli_bridge.local_https_port,
                    "/launch?uniqueid=UID-ADAPT&appid=881448767&mode=1920x1080x60&rikey=00112233445566778899aabbccddeeff&rikeyid=9",
                    c_cert, c_key,
                )
                self.assertEqual(st_l, 200)
                rtsp_sock, local_sports = _negotiate_rtsp("127.0.0.1", cli_bridge.local_rtsp_port)

                vid_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                vid_sock.bind(("127.0.0.1", 0))
                vid_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
                vid_sock.sendto(b"PING", ("127.0.0.1", local_sports["video"]))
                time.sleep(0.15)
                _rtsp_exchange(rtsp_sock, f"PLAY rtsp://127.0.0.1:{cli_bridge.local_rtsp_port}/ RTSP/1.0\r\nCSeq: 7\r\n\r\n")

                vid_metrics = _collect_video_frames(vid_sock, duration_sec=6.0)
                cstats = cli_bridge.get_stats(fetch_host=True)
                hstats = host_bridge.get_stats()
                sstats = srv.get_stats()

                dl = hstats["bw_adapt"]["downlink"]
                print(
                    f"\n[P4-ADAPT-20M] req=50M -> mock_final={sstats['bitrate_target_mbps']}M "
                    f"c_est={dl['c_est_mbps']}M wire_budget={dl['wire_budget_mbps']}M "
                    f"fec={hstats['current_fec']} fec_gated={hstats['fec_gated_events']} "
                    f"br_changes={len(sstats['bitrate_history'])} trips={hstats['trips']} "
                    f"max_tuple={hstats['max_single_tuple_mbps']}M "
                    f"failovers={hstats['failover_switches']} corr_cong={hstats['correlated_congestion_events']} "
                    f"video={vid_metrics}",
                    flush=True,
                )

                if os.environ.get("HN_DEBUG_TRACE"):
                    for row in hstats["bw_adapt_trace"][::2]:
                        print("  TR", row, flush=True)
                self.assertIsNotNone(cstats["host_stats"], "client_bridge must sync non-null host_stats")
                self.assertEqual(hstats["trips"], 0)
                self.assertLess(hstats["max_single_tuple_mbps"], 5.0)
                self.assertLess(sstats["bitrate_target_mbps"], 30.0, "mock_sunshine must dynamically step down from 50 Mbps")
                self.assertGreaterEqual(len(sstats["bitrate_history"]), 2, "bitrate_history must record dynamic changes")
                self.assertLessEqual(dl["wire_budget_mbps"], 35.0, "wire_budget must converge near the 20 Mbps bottleneck (not 50+)")
                self.assertGreaterEqual(dl["wire_budget_mbps"], 6.0, "must not ratchet down to min_mbps death spiral")
                self.assertNotIn("L4", hstats["current_fec"], "Must NOT spiral into L4 (8,8) FEC death spiral")
                self.assertLessEqual(host_bridge._rate_ctrl.min_mbps, dl["wire_budget_mbps"] + 1e-6)
                self.assertGreater(vid_metrics["complete_frames"], 10)
            finally:
                for s in (rtsp_sock, vid_sock):
                    if s is not None:
                        try:
                            s.close()
                        except OSError:
                            pass
                if cli_bridge is not None:
                    cli_bridge.stop()
                if host_bridge is not None:
                    host_bridge.stop()
                srv.stop()


if __name__ == "__main__":
    unittest.main()
