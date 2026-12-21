"""Unit tests for HysteriaNet ZeroTier multi-node self-discovery mesh (zt_mesh.py)."""

from __future__ import annotations

import http.client
import http.server
import json
import socket
import threading
import time
import unittest
from typing import Any, Dict, List

from hysterianet.zt_mesh import (
    ZTMeshNode,
    detect_zerotier_interface,
    encode_signed_message,
    parse_sunshine_serverinfo_xml,
    sign_message,
    verify_message,
)

REAL_SUNSHINE_XML = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<root status_code="200">'
    "<hostname>haoa</hostname>"
    "<appversion>7.1.431.-1</appversion>"
    "<GfeVersion>3.23.0.74</GfeVersion>"
    "<SunshineVersion>Sunshine v2026.608.173618.杂鱼</SunshineVersion>"
    "<uniqueid>6F71FE5E-DB8C-3705-970C-7A6C060DAE85</uniqueid>"
    "<HttpsPort>47984</HttpsPort>"
    "<ExternalPort>47989</ExternalPort>"
    "<PairStatus>0</PairStatus>"
    "<currentgame>0</currentgame>"
    "<state>SUNSHINE_SERVER_FREE</state>"
    "</root>"
)


def _http_get_json(port: int, path: str, timeout: float = 2.0) -> tuple[int, Dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def _wait_until(predicate, timeout: float = 5.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


class _FakeSunshineHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/serverinfo":
            body = REAL_SUNSHINE_XML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/xml; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


class _MockSignalingServer:
    """In-memory mock matching src/signaling_server.py /register contract."""

    def __init__(self) -> None:
        self.rooms: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self.lock = threading.Lock()
        self.max_body_seen = 0
        self.register_calls = 0

        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                if not self.path.endswith("/register"):
                    self.send_response(404)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                if length > 2048:
                    self.send_response(413)
                    self.end_headers()
                    return
                payload = json.loads(raw.decode("utf-8"))
                room_id = payload.get("room", "")
                peer_id = payload.get("peer_id", "")
                now_ms = int(time.time() * 1000)
                with outer.lock:
                    outer.register_calls += 1
                    outer.max_body_seen = max(outer.max_body_seen, length)
                    room = outer.rooms.setdefault(room_id, {})
                    room[peer_id] = {
                        "peer_id": peer_id,
                        "client_ip": "127.0.0.1",
                        "nat_type": payload.get("nat_type", "zt-mesh"),
                        "pub_ip": payload.get("pub_ip", "127.0.0.1"),
                        "mapped_ports": payload.get("mapped_ports", []),
                        "stride": payload.get("stride", 0),
                        "candidates": payload.get("candidates", []),
                        "ts_ms": payload.get("ts_ms", now_ms),
                        "registered_ms": now_ms,
                    }
                    resp_obj = {
                        "ok": True,
                        "room": room_id,
                        "peer_id": peer_id,
                        "client_ip": "127.0.0.1",
                        "peers": dict(room),
                        "server_ms": now_ms,
                    }
                body = json.dumps(resp_obj).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> str:
        self.thread.start()
        return f"http://127.0.0.1:{self.port}/hysteria-sig"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=1.0)


class TestZTMesh(unittest.TestCase):
    def test_sunshine_xml_parsing(self) -> None:
        info = parse_sunshine_serverinfo_xml(REAL_SUNSHINE_XML.encode("utf-8"), http_port=47989)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info["hostname"], "haoa")
        self.assertEqual(info["uniqueid"], "6F71FE5E-DB8C-3705-970C-7A6C060DAE85")
        self.assertEqual(info["version"], "Sunshine v2026.608.173618.杂鱼")
        self.assertEqual(info["https_port"], 47984)
        self.assertEqual(info["external_port"], 47989)
        self.assertEqual(info["rtsp_port"], 48010)
        self.assertEqual(info["state"], "SUNSHINE_SERVER_FREE")
        self.assertEqual(info["status_code"], 200)

        # Malformed or unrelated XML returns None
        self.assertIsNone(parse_sunshine_serverinfo_xml("<not-closed"))
        self.assertIsNone(parse_sunshine_serverinfo_xml("<root><foo>bar</foo></root>"))
        self.assertIsNone(parse_sunshine_serverinfo_xml(b""))

    def test_sunshine_auto_probe_http_server(self) -> None:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeSunshineHandler)
        ss_port = int(srv.server_address[1])
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            node = ZTMeshNode(
                zt_ip="127.0.0.1",
                mesh_port=0,
                api_port=0,
                node_id="host-auto",
                sunshine_http_port=ss_port,
                disable_mcast=True,
                disable_bcast=True,
            ).start()
            try:
                self.assertIn("sunshine-host", node.roles)
                self.assertEqual(node.services["sunshine"]["hostname"], "haoa")
                self.assertEqual(node.services["sunshine"]["version"], "Sunshine v2026.608.173618.杂鱼")
                self.assertEqual(node.bridge_ports["https"], 47984)
                self.assertEqual(node.bridge_ports["rtsp"], 48010)

                code, hosts_resp = _http_get_json(node.api_port, "/mesh/hosts")
                self.assertEqual(code, 200)
                self.assertEqual(hosts_resp["count"], 1)
                self.assertTrue(hosts_resp["hosts"][0]["is_self"])

                code2, hosts_excl = _http_get_json(node.api_port, "/mesh/hosts?exclude_self=1")
                self.assertEqual(code2, 200)
                self.assertEqual(hosts_excl["count"], 0)
            finally:
                node.stop()
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=1.0)

    def test_hmac_verification_and_live_tamper_rejection(self) -> None:
        key = "test-secret-mesh-key"
        now_ms = int(time.time() * 1000)
        msg = {
            "type": "beacon",
            "node_id": "n1",
            "zt_ip": "10.0.0.100",
            "mesh_port": 35999,
            "roles": ["sunshine-host"],
            "services": {"sunshine": {"version": "Sunshine v2026.608.173618.杂鱼"}},
            "ts_ms": now_ms,
            "seq": 1,
        }
        raw = encode_signed_message(msg, key)
        ok, decoded, reason = verify_message(raw, key, max_skew_ms=10000, now_ms=now_ms)
        self.assertTrue(ok, reason)
        assert decoded is not None
        self.assertEqual(decoded["services"]["sunshine"]["version"], "Sunshine v2026.608.173618.杂鱼")

        # Tampered field rejected
        tampered = dict(decoded)
        tampered["zt_ip"] = "10.0.0.250"
        ok, _, reason = verify_message(tampered, key, max_skew_ms=10000, now_ms=now_ms)
        self.assertFalse(ok)
        self.assertEqual(reason, "bad_hmac")

        # Wrong key rejected
        ok, _, reason = verify_message(raw, "wrong-key", max_skew_ms=10000, now_ms=now_ms)
        self.assertFalse(ok)
        self.assertEqual(reason, "bad_hmac")

        # Missing signature rejected
        ok, _, reason = verify_message(msg, key, max_skew_ms=10000, now_ms=now_ms)
        self.assertFalse(ok)
        self.assertEqual(reason, "missing_sig")

        # Stale timestamp rejected
        ok, _, reason = verify_message(raw, key, max_skew_ms=1000, now_ms=now_ms + 5000)
        self.assertFalse(ok)
        self.assertEqual(reason, "clock_skew")

        # Live node must drop tampered UDP packet and keep peers empty
        node = ZTMeshNode(
            zt_ip="127.0.0.1",
            mesh_port=0,
            api_port=0,
            node_id="guard",
            mesh_key=key,
            auto_probe_sunshine=False,
            disable_mcast=True,
            disable_bcast=True,
            beacon_interval_sec=0.5,
            pex_interval_sec=0.5,
        ).start()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            evil = sign_message(
                {
                    "type": "beacon",
                    "node_id": "evil-node",
                    "zt_ip": "127.0.0.1",
                    "mesh_port": 39999,
                    "roles": ["sunshine-host"],
                    "ts_ms": int(time.time() * 1000),
                    "seq": 1,
                },
                "attacker-key",
            )
            sock.sendto(json.dumps(evil).encode("utf-8"), ("127.0.0.1", node.mesh_port))
            tampered_raw = json.dumps(tampered).encode("utf-8")
            sock.sendto(tampered_raw, ("127.0.0.1", node.mesh_port))
            sock.sendto(b"{not-json", ("127.0.0.1", node.mesh_port))

            def _all_dropped() -> bool:
                c = node.get_status()["counts"]
                return (
                    c["dropped_hmac"] >= 2
                    and c["dropped_invalid"] >= 1
                    and c["beacon_invalid"] >= 3
                )

            self.assertTrue(_wait_until(_all_dropped, timeout=2.0))
            st = node.get_status()
            self.assertEqual(len(st["peers"]), 0)
            self.assertGreaterEqual(st["counts"]["dropped_hmac"], 2)
            self.assertGreaterEqual(st["counts"]["dropped_invalid"], 1)
            self.assertGreaterEqual(st["counts"]["beacon_invalid"], 3)
        finally:
            sock.close()
            node.stop()

    def test_three_node_loopback_discovery_and_http_api(self) -> None:
        key = "mesh-key-3node"
        a = ZTMeshNode(
            zt_ip="127.0.0.1",
            mesh_port=0,
            api_port=0,
            node_id="node-A",
            roles=["sunshine-host"],
            bridge_ports={"https": 47984, "http": 47989, "rtsp": 48010, "data": 36010},
            mesh_key=key,
            auto_probe_sunshine=False,
            disable_mcast=True,
            disable_bcast=True,
            beacon_interval_sec=0.2,
            pex_interval_sec=0.25,
            ttl_sec=6.0,
        )
        a.set_service("sunshine", {"hostname": "haoa", "version": "Sunshine v2026.608.173618.杂鱼", "state": "SUNSHINE_SERVER_FREE"})
        a.start()

        b = ZTMeshNode(
            zt_ip="127.0.0.1",
            mesh_port=0,
            api_port=0,
            node_id="node-B",
            roles=["consumer"],
            mesh_key=key,
            auto_probe_sunshine=False,
            disable_mcast=True,
            disable_bcast=True,
            seed_peers=[("127.0.0.1", a.mesh_port)],
            beacon_interval_sec=0.2,
            pex_interval_sec=0.25,
            ttl_sec=6.0,
        ).start()

        c = ZTMeshNode(
            zt_ip="127.0.0.1",
            mesh_port=0,
            api_port=0,
            node_id="node-C",
            roles=["relay-helper"],
            mesh_key=key,
            auto_probe_sunshine=False,
            disable_mcast=True,
            disable_bcast=True,
            seed_peers=[("127.0.0.1", a.mesh_port), ("127.0.0.1", b.mesh_port)],
            beacon_interval_sec=0.2,
            pex_interval_sec=0.25,
            ttl_sec=6.0,
        ).start()

        try:
            for node, expected in ((a, {"node-B", "node-C"}), (b, {"node-A", "node-C"}), (c, {"node-A", "node-B"})):
                self.assertTrue(
                    _wait_until(
                        lambda n=node, e=expected: {p["node_id"] for p in n.get_peers()} == e,
                        timeout=4.0,
                    ),
                    f"{node.node_id} did not discover {expected}: got {node.get_peers()}",
                )

            # Wait for at least one ping/pong RTT sample on B
            self.assertTrue(
                _wait_until(
                    lambda: any(p["metrics"].get("rtt_ms") is not None and p["node_id"] == "node-A" for p in b.get_peers()),
                    timeout=3.0,
                )
            )

            # Verify HTTP API on node B
            code_h, health = _http_get_json(b.api_port, "/health")
            self.assertEqual(code_h, 200)
            self.assertTrue(health["ok"])

            code_s, status = _http_get_json(b.api_port, "/mesh/status")
            self.assertEqual(code_s, 200)
            self.assertTrue(status["ok"])
            self.assertEqual(status["self"]["node_id"], "node-B")
            self.assertEqual(status["counts"]["active_peers"], 2)
            self.assertEqual(status["counts"]["sunshine_hosts"], 1)
            self.assertGreater(status["counts"]["beacon_rx"], 0)
            self.assertGreater(status["counts"]["pex_rx"], 0)
            self.assertEqual(status["counts"]["vps_relay_bytes"], 0)

            code_hosts, hosts_resp = _http_get_json(b.api_port, "/mesh/hosts")
            self.assertEqual(code_hosts, 200)
            self.assertEqual(hosts_resp["count"], 1)
            host = hosts_resp["hosts"][0]
            self.assertEqual(host["node_id"], "node-A")
            self.assertEqual(host["bridge_ports"]["data"], 36010)
            self.assertEqual(host["sunshine"]["version"], "Sunshine v2026.608.173618.杂鱼")
            self.assertFalse(host["is_self"])
        finally:
            c.stop()
            b.stop()
            a.stop()

    def test_pex_transitive_discovery_a_via_b_to_c(self) -> None:
        """A knows ONLY B; C knows ONLY B; A MUST discover C through B's PEX gossip."""
        key = "mesh-key-pex"
        b = ZTMeshNode(
            zt_ip="127.0.0.1",
            mesh_port=0,
            api_port=0,
            node_id="node-B",
            mesh_key=key,
            auto_probe_sunshine=False,
            disable_mcast=True,
            disable_bcast=True,
            beacon_interval_sec=0.15,
            pex_interval_sec=0.2,
            ttl_sec=8.0,
        ).start()

        a = ZTMeshNode(
            zt_ip="127.0.0.1",
            mesh_port=0,
            api_port=0,
            node_id="node-A",
            mesh_key=key,
            auto_probe_sunshine=False,
            disable_mcast=True,
            disable_bcast=True,
            seed_peers=[("127.0.0.1", b.mesh_port)],
            beacon_interval_sec=0.15,
            pex_interval_sec=0.2,
            ttl_sec=8.0,
        ).start()

        c = ZTMeshNode(
            zt_ip="127.0.0.1",
            mesh_port=0,
            api_port=0,
            node_id="node-C",
            roles=["sunshine-host"],
            mesh_key=key,
            auto_probe_sunshine=False,
            disable_mcast=True,
            disable_bcast=True,
            seed_peers=[("127.0.0.1", b.mesh_port)],
            beacon_interval_sec=0.15,
            pex_interval_sec=0.2,
            ttl_sec=8.0,
        ).start()

        try:
            # A must discover C via PEX even though A never had C as a seed
            self.assertTrue(
                _wait_until(lambda: {p["node_id"] for p in a.get_peers()} >= {"node-B", "node-C"}, timeout=4.0),
                f"A peers: {a.get_peers()}",
            )
            a_peer_c = next(p for p in a.get_peers() if p["node_id"] == "node-C")
            self.assertIn("pex", a_peer_c["discovered_via"])
            self.assertIn("sunshine-host", a_peer_c["roles"])

            # A's wait_for_host should return node-C immediately
            host = a.wait_for_host(timeout_sec=1.0, role="sunshine-host", include_self=False)
            self.assertIsNotNone(host)
            assert host is not None
            self.assertEqual(host["node_id"], "node-C")

            # And C must also learn A via B
            self.assertTrue(
                _wait_until(lambda: {p["node_id"] for p in c.get_peers()} >= {"node-A", "node-B"}, timeout=4.0),
                f"C peers: {c.get_peers()}",
            )
        finally:
            c.stop()
            a.stop()
            b.stop()

    def test_peer_ttl_eviction_no_resurrection(self) -> None:
        key = "mesh-key-ttl"
        b = ZTMeshNode(
            zt_ip="127.0.0.1",
            mesh_port=0,
            api_port=0,
            node_id="node-B",
            mesh_key=key,
            auto_probe_sunshine=False,
            disable_mcast=True,
            disable_bcast=True,
            beacon_interval_sec=0.1,
            pex_interval_sec=0.12,
            ttl_sec=0.8,
        ).start()
        a = ZTMeshNode(
            zt_ip="127.0.0.1",
            mesh_port=0,
            api_port=0,
            node_id="node-A",
            mesh_key=key,
            auto_probe_sunshine=False,
            disable_mcast=True,
            disable_bcast=True,
            seed_peers=[("127.0.0.1", b.mesh_port)],
            beacon_interval_sec=0.1,
            pex_interval_sec=0.12,
            ttl_sec=0.8,
        ).start()
        c = ZTMeshNode(
            zt_ip="127.0.0.1",
            mesh_port=0,
            api_port=0,
            node_id="node-C",
            mesh_key=key,
            auto_probe_sunshine=False,
            disable_mcast=True,
            disable_bcast=True,
            seed_peers=[("127.0.0.1", b.mesh_port)],
            beacon_interval_sec=0.1,
            pex_interval_sec=0.12,
            ttl_sec=0.8,
        ).start()
        try:
            self.assertTrue(
                _wait_until(lambda: {p["node_id"] for p in a.get_peers()} >= {"node-B", "node-C"}, timeout=3.0)
            )
            c.stop()
            # Both B and A must evict C shortly after ttl_sec (0.8s)
            self.assertTrue(
                _wait_until(lambda: "node-C" not in {p["node_id"] for p in b.get_peers()}, timeout=3.0),
                f"B failed to evict C: {b.get_peers()}",
            )
            self.assertTrue(
                _wait_until(lambda: "node-C" not in {p["node_id"] for p in a.get_peers()}, timeout=3.0),
                f"A failed to evict C: {a.get_peers()}",
            )
            self.assertGreaterEqual(b.get_status()["counts"]["peers_expired"], 1)
            self.assertGreaterEqual(a.get_status()["counts"]["peers_expired"], 1)
        finally:
            c.stop()
            a.stop()
            b.stop()

    def test_l2_vps_directory_fallback(self) -> None:
        mock_vps = _MockSignalingServer()
        sig_url = mock_vps.start()
        key = "mesh-key-vps"
        try:
            # No seed peers, no bcast, no mcast -> ONLY L2 VPS directory!
            n1 = ZTMeshNode(
                zt_ip="127.0.0.1",
                mesh_port=0,
                api_port=-1,
                node_id="vps-host",
                roles=["sunshine-host"],
                sig_url=sig_url,
                room="zt-mesh-test",
                mesh_key=key,
                auto_probe_sunshine=False,
                disable_mcast=True,
                disable_bcast=True,
                beacon_interval_sec=0.2,
                pex_interval_sec=0.2,
                vps_interval_sec=1.0,
            ).start()
            n2 = ZTMeshNode(
                zt_ip="127.0.0.1",
                mesh_port=0,
                api_port=-1,
                node_id="vps-client",
                roles=["consumer"],
                sig_url=sig_url,
                room="zt-mesh-test",
                mesh_key=key,
                auto_probe_sunshine=False,
                disable_mcast=True,
                disable_bcast=True,
                beacon_interval_sec=0.2,
                pex_interval_sec=0.2,
                vps_interval_sec=1.0,
            ).start()
            try:
                self.assertTrue(
                    _wait_until(lambda: any(p["node_id"] == "vps-host" for p in n2.get_peers()), timeout=4.0),
                    f"n2 peers: {n2.get_peers()}, vps calls: {mock_vps.register_calls}",
                )
                self.assertLessEqual(mock_vps.max_body_seen, 2048)
                self.assertEqual(n2.get_status()["counts"]["vps_relay_bytes"], 0)
                self.assertGreaterEqual(n2.get_status()["counts"]["vps_rx"], 1)
            finally:
                n2.stop()
                n1.stop()
        finally:
            mock_vps.stop()

    def test_detect_zerotier_interface_structure(self) -> None:
        info = detect_zerotier_interface()
        self.assertIn("zt_ip", info)
        self.assertIn("bcast_ip", info)
        self.assertIn("iface", info)
        self.assertIn("source", info)


if __name__ == "__main__":
    unittest.main()
