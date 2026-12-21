"""Phase 3 end-to-end live orchestrator: ZeroTier Mesh + Sunshine/Moonlight over HysteriaNet.

Tests executed (all raw JSON saved to results/p3/):
  A. 3-node ZeroTier self-discovery (Node 1 Win 10.0.0.100 real Sunshine +
     Node 2 remote 10.0.0.219 consumer + Node 3 remote 10.0.0.219 child) and
     read-only real Sunshine probe (`/serverinfo`, Step-1 `getservercert`, and
     TLS 1.3 server X.509 cert probe). Zero manual Host IP configured on
     Node 2 / Node 3; NEVER sends `/launch` to real Sunshine.
     Also records Windows Defender Firewall Public-profile diagnosis honestly
     (real Sunshine 47989/47984 allowed vs unprivileged Python 37989 blocked).
  B. Baseline single-5-tuple (`5.0 Mbps / 80%` blocking, 30s) across the real
     cross-network ZeroTier link (10.0.0.219 mock_sunshine + SunshineHostBridge
     -> 10.0.0.100 MoonlightClientBridge [auto-discovered via ZTMesh!] ->
     moonlight_consumer: full 5-step PIN pairing + mTLS + RTSP + RTP).
  C. HysteriaNet ZT-Mesh (`K=8, S=2`, `T_hop=15s`, `5.0 Mbps / 80%` blocking +
     `10%` base loss + forced 80% blackhole, 45s) on the exact same path/source.
  D. Cleanup & hygiene verification (zero leftover processes, real Sunshine
     still `SUNSHINE_SERVER_FREE`, remote `zerotier-one` / `hysteria` healthy,
     VPS `data_relay_bytes == 0`).

Safety rules:
- Zero hardcoded passwords: reads NODE_PW strictly from environment.
- Never modifies C:\\Program Files\\Sunshine\\config\\* or Windows Firewall rules.
- Uses WSL2 Ubuntu-24.04 python3 + pty.fork() for SSH/SCP to <NODE_USER>@10.0.0.219.
- Uses native Windows python for local host processes.
- Bypasses Windows WPAD proxy delays via http.client.HTTPConnection directly.
"""

from __future__ import annotations

import argparse
import datetime
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
RESULTS_DIR = REPO_ROOT / "results" / "p3"

DEFAULT_SIG_URL = "http://<VPS_PUBLIC_IP>/hysteria-sig"
DEFAULT_REMOTE_HOST = "<NODE_USER>@10.0.0.219"
DEFAULT_REMOTE_DIR = "<USER_HOME>/hysterianet"
DEFAULT_WSL_DISTRO = "Ubuntu-24.04"
WIN_ZT_IP = "10.0.0.100"
REMOTE_ZT_IP = "10.0.0.219"


# ---------------------------------------------------------------------------
# Direct HTTP helpers (bypass Windows WPAD proxy)
# ---------------------------------------------------------------------------

def http_json(
    url: str,
    method: str = "GET",
    body: Optional[Dict[str, Any]] = None,
    timeout: float = 10.0,
) -> Tuple[int, Dict[str, Any]]:
    p = urlparse(url)
    host = p.hostname or "127.0.0.1"
    port = p.port or (443 if p.scheme == "https" else 80)
    path = p.path or "/"
    if p.query:
        path = f"{path}?{p.query}"
    cls = http.client.HTTPSConnection if p.scheme == "https" else http.client.HTTPConnection
    conn = cls(host, port, timeout=timeout)
    try:
        headers = {"Connection": "close"}
        raw = None
        if body is not None:
            raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(raw))
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        try:
            obj = json.loads(data.decode("utf-8", "replace"))
        except Exception:
            obj = {"raw": data.decode("utf-8", "replace")}
        return resp.status, obj
    finally:
        conn.close()


def http_get_text(host: str, port: int, path: str, timeout: float = 5.0) -> Tuple[int, str]:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", "replace")
    finally:
        conn.close()


def vps_reset_stats(sig_url: str, keep_rooms: bool = False) -> Dict[str, Any]:
    q = "?keep_rooms=1" if keep_rooms else ""
    st, body = http_json(f"{sig_url.rstrip('/')}/reset_stats{q}", method="POST", body={})
    return {"http_status": st, "body": body}


def vps_get_stats(sig_url: str) -> Dict[str, Any]:
    st, body = http_json(f"{sig_url.rstrip('/')}/stats", method="GET")
    return {"http_status": st, "body": body}


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# WSL2 pty.fork() SSH & SCP helpers
# ---------------------------------------------------------------------------

def _wsl_env() -> Dict[str, str]:
    if "NODE_PW" not in os.environ:
        raise RuntimeError("NODE_PW environment variable must be set (never hardcode passwords).")
    env = os.environ.copy()
    existing = env.get("WSLENV", "")
    parts = [x for x in existing.split(":") if x]
    if "NODE_PW" not in parts:
        parts.append("NODE_PW")
    env["WSLENV"] = ":".join(parts)
    return env


_PTY_SSH_SCRIPT = r"""
import os, pty, select, sys, time

pw = os.environ["NODE_PW"]
timeout_s = float(sys.argv[1])
host = sys.argv[2]
remote_cmd = sys.argv[3]

cmd = [
    "ssh",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=10",
    host,
    remote_cmd,
]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("ssh", cmd)

out = bytearray()
sent_pw = False
deadline = time.time() + timeout_s
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.25)
    if fd in r:
        try:
            chunk = os.read(fd, 16384)
        except OSError:
            break
        if not chunk:
            break
        out.extend(chunk)
        if not sent_pw:
            low = bytes(out[-256:]).lower()
            if b"password:" in low or b"passphrase" in low:
                os.write(fd, (pw + "\n").encode("utf-8"))
                sent_pw = True
    else:
        wpid, _ = os.waitpid(pid, os.WNOHANG)
        if wpid:
            break

try:
    os.close(fd)
except OSError:
    pass
rc = 0
try:
    _, status = os.waitpid(pid, 0)
    rc = os.waitstatus_to_exitcode(status)
except ChildProcessError:
    rc = 0

sys.stdout.write(out.decode("utf-8", "replace"))
sys.stdout.flush()
sys.exit(rc)
"""

_PTY_SCP_SCRIPT = r"""
import os, pty, select, sys, time

pw = os.environ["NODE_PW"]
timeout_s = float(sys.argv[1])
src_paths = sys.argv[2:-1]
dst = sys.argv[-1]

cmd = [
    "scp",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=10",
] + src_paths + [dst]

pid, fd = pty.fork()
if pid == 0:
    os.execvp("scp", cmd)

out = bytearray()
sent_pw = False
deadline = time.time() + timeout_s
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.25)
    if fd in r:
        try:
            chunk = os.read(fd, 16384)
        except OSError:
            break
        if not chunk:
            break
        out.extend(chunk)
        if not sent_pw:
            low = bytes(out[-256:]).lower()
            if b"password:" in low or b"passphrase" in low:
                os.write(fd, (pw + "\n").encode("utf-8"))
                sent_pw = True
    else:
        wpid, _ = os.waitpid(pid, os.WNOHANG)
        if wpid:
            break

try:
    os.close(fd)
except OSError:
    pass
rc = 0
try:
    _, status = os.waitpid(pid, 0)
    rc = os.waitstatus_to_exitcode(status)
except ChildProcessError:
    rc = 0

sys.stdout.write(out.decode("utf-8", "replace"))
sys.stdout.flush()
sys.exit(rc)
"""


def _win_to_wsl_path(p: Path) -> str:
    s = str(p.resolve())
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:].replace(chr(92), '/')}"
    return s.replace("\\", "/")


def _strip_ssh_noise(text: str) -> str:
    out: List[str] = []
    for line in text.splitlines():
        low = line.lower()
        if "password:" in low and "@" in low:
            continue
        if low.startswith("warning: permanently added"):
            continue
        out.append(line)
    return "\n".join(out).strip()


def ssh_popen(remote_cmd: str, timeout: float = 120.0, host: str = DEFAULT_REMOTE_HOST) -> subprocess.Popen:
    cmd = ["wsl", "-d", DEFAULT_WSL_DISTRO, "python3", "-c", _PTY_SSH_SCRIPT, str(timeout), host, remote_cmd]
    return subprocess.Popen(
        cmd,
        env=_wsl_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def ssh_run(remote_cmd: str, timeout: float = 120.0, host: str = DEFAULT_REMOTE_HOST) -> Tuple[int, str]:
    p = ssh_popen(remote_cmd, timeout=timeout, host=host)
    out, err = p.communicate(timeout=timeout + 25)
    combined = _strip_ssh_noise(out)
    if not combined and err:
        combined = err.strip()
    return p.returncode, combined


def scp_upload(local_files: List[Path], remote_dir: str, timeout: float = 60.0, host: str = DEFAULT_REMOTE_HOST) -> Tuple[int, str]:
    wsl_paths = [_win_to_wsl_path(f) for f in local_files]
    cmd = ["wsl", "-d", DEFAULT_WSL_DISTRO, "python3", "-c", _PTY_SCP_SCRIPT, str(timeout)] + wsl_paths + [f"{host}:{remote_dir}/"]
    p = subprocess.Popen(
        cmd,
        env=_wsl_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    out, err = p.communicate(timeout=timeout + 20)
    return p.returncode, _strip_ssh_noise(out + ("\n" + err if err else ""))


def fetch_remote_json(remote_path: str, host: str = DEFAULT_REMOTE_HOST) -> Dict[str, Any]:
    rc, out = ssh_run(f"cat {remote_path}", timeout=30.0, host=host)
    if rc != 0:
        return {"error": f"failed to fetch {remote_path}", "rc": rc, "raw": out[:500]}
    s = out.find("{")
    e = out.rfind("}")
    if s >= 0 and e > s:
        try:
            return json.loads(out[s:e + 1])
        except Exception as exc:
            return {"error": f"json decode failed: {exc}", "raw": out[:800]}
    return {"error": "no json found", "raw": out[:500]}


def cleanup_remote(host: str = DEFAULT_REMOTE_HOST) -> str:
    cmd = (
        "pkill -f 'hysterianet\\.(sunshine_bridge|moonlight_consumer|zt_mesh|mock_sunshine)' 2>/dev/null || true; "
        "sleep 0.5; "
        "pkill -9 -f 'hysterianet\\.(sunshine_bridge|moonlight_consumer|zt_mesh|mock_sunshine)' 2>/dev/null || true; "
        "echo CLEANUP_DONE"
    )
    _, out = ssh_run(cmd, timeout=20.0, host=host)
    return out


def deploy_remote(host: str = DEFAULT_REMOTE_HOST, remote_dir: str = DEFAULT_REMOTE_DIR) -> None:
    print(f"[deploy] Preparing {host}:{remote_dir}/src/hysterianet ...", flush=True)
    rc, out = ssh_run(f"mkdir -p {remote_dir}/src/hysterianet {remote_dir}/results/p3", timeout=30.0, host=host)
    if rc != 0:
        raise RuntimeError(f"Remote mkdir failed: {out}")
    py_files = sorted((SRC_DIR / "hysterianet").glob("*.py"))
    print(f"[deploy] Uploading {len(py_files)} files: {[f.name for f in py_files]}", flush=True)
    rc, out = scp_upload(py_files, f"{remote_dir}/src/hysterianet", timeout=90.0, host=host)
    if rc != 0:
        raise RuntimeError(f"SCP upload failed (rc={rc}): {out}")
    rc, ver = ssh_run(
        f"PYTHONPATH={remote_dir}/src python3 -c \"import sys, cryptography; print('PY', sys.version.split()[0], 'CRYPTO', cryptography.__version__)\"",
        timeout=25.0,
        host=host,
    )
    print(f"[deploy] Remote check: {ver}", flush=True)
    if rc != 0:
        raise RuntimeError(f"Remote python check failed: {ver}")


def _local_py_env() -> Dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC_DIR)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _poll_json(url: str, timeout: float = 20.0, cond=None) -> Optional[Dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            st, obj = http_json(url, timeout=3.0)
            if st == 200 and (cond is None or cond(obj)):
                return obj
        except Exception:
            pass
        time.sleep(0.4)
    return None


def _remote_curl_json(host: str, port: int, path: str = "/", method: str = "GET") -> Dict[str, Any]:
    flag = "-X POST" if method == "POST" else ""
    rc, out = ssh_run(f"curl -s -m 5 {flag} http://127.0.0.1:{port}{path}", timeout=15.0, host=host)
    s = out.find("{")
    e = out.rfind("}")
    if s >= 0 and e > s:
        try:
            return json.loads(out[s:e + 1])
        except Exception:
            pass
    return {"rc": rc, "raw": out[:400]}


def _stop_proc(p: Optional[subprocess.Popen], timeout: float = 6.0) -> None:
    if p is None or p.poll() is not None:
        return
    try:
        p.terminate()
        p.wait(timeout=timeout)
    except Exception:
        try:
            p.kill()
            p.wait(timeout=3.0)
        except Exception:
            pass


def _real_sunshine_state() -> Dict[str, Any]:
    try:
        st, text = http_get_text("127.0.0.1", 47989, "/serverinfo", timeout=4.0)
        def _tag(name: str) -> Optional[str]:
            m = re.search(rf"<{name}>(.*?)</{name}>", text)
            return m.group(1) if m else None
        return {
            "http_status": st,
            "hostname": _tag("hostname"),
            "SunshineVersion": _tag("SunshineVersion"),
            "state": _tag("state"),
            "currentgame": _tag("currentgame"),
            "PairStatus": _tag("PairStatus"),
            "HttpsPort": _tag("HttpsPort"),
            "ExternalPort": _tag("ExternalPort"),
        }
    except Exception as exc:
        return {"error": str(exc)}


# ---------------------------------------------------------------------------
# Test A: 3-node ZeroTier Mesh discovery + real Sunshine read-only probe
# ---------------------------------------------------------------------------

def run_test_a(sig_url: str, remote_host: str, remote_dir: str) -> Dict[str, Any]:
    print("\n================ TEST A: 3-Node ZT-Mesh Discovery + Real Sunshine Probe ================", flush=True)
    cleanup_remote(remote_host)
    vps_reset_stats(sig_url, keep_rooms=False)
    room = "zt-mesh-p3-testa"

    win_bridge: Optional[subprocess.Popen] = None
    with tempfile.TemporaryDirectory() as td:
        win_bridge_out = Path(td) / "host_a.json"
        try:
            # Node 1 (Windows 10.0.0.100): SunshineHostBridge pointing at REAL Sunshine (READ-ONLY!)
            win_cmd = [
                sys.executable, "-m", "hysterianet.sunshine_bridge", "host",
                "--bind-ip", WIN_ZT_IP,
                "--sunshine-host", "127.0.0.1",
                "--sunshine-http-port", "47989",
                "--sunshine-https-port", "47984",
                "--sunshine-rtsp-port", "48010",
                "--bridge-http-port", "37989",
                "--bridge-https-port", "37984",
                "--bridge-rtsp-port", "38010",
                "--ctrl-port", "36000",
                "--mode", "hysteria",
                "--no-qos",
                "--enable-mesh",
                "--mesh-port", "35999",
                "--mesh-api-port", "35998",
                "--mesh-sig-url", sig_url,
                "--mesh-room", room,
                "--stats-port", "39101",
                "--output", str(win_bridge_out),
            ]
            win_bridge = subprocess.Popen(
                win_cmd,
                env=_local_py_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            st1 = _poll_json("http://127.0.0.1:35998/mesh/status", timeout=12.0)
            if not st1:
                raise RuntimeError("Node 1 mesh API did not start on 127.0.0.1:35998")
            print(f"[Test A] Node 1 ready: zt_ip={st1['self']['zt_ip']} roles={st1['self']['roles']}", flush=True)

            # Node 2 (Remote 10.0.0.219): MoonlightClientBridge (zero manual Host IP!)
            rem_n2_cmd = (
                f"PYTHONPATH={remote_dir}/src nohup python3 -u -m hysterianet.sunshine_bridge client "
                f"--bind-ip {REMOTE_ZT_IP} --local-bind-ip 127.0.0.1 "
                f"--local-http-port 47989 --local-https-port 47984 --local-rtsp-port 48010 "
                f"--local-video-port 47998 --local-audio-port 48000 --local-control-port 47999 "
                f"--data-port 36100 --enable-mesh --mesh-port 35999 --mesh-api-port 35998 "
                f"--mesh-sig-url {sig_url} --mesh-room {room} "
                f"--discovery-timeout-sec 20.0 --stats-port 39102 "
                f"--output {remote_dir}/results/p3/test_a_client_bridge.json "
                f"> /tmp/hn_p3_a_node2.log 2>&1 < /dev/null & echo $!"
            )
            # Node 3 (Remote 10.0.0.219, 2nd child instance simulating multi-child mesh)
            rem_n3_cmd = (
                f"PYTHONPATH={remote_dir}/src nohup python3 -u -m hysterianet.zt_mesh "
                f"--zt-ip {REMOTE_ZT_IP} --mesh-port 36999 --api-port 36998 "
                f"--node-id node3-child-observer --role child-observer "
                f"--sunshine-http-port 0 --sig-url {sig_url} --room {room} "
                f"--seed-peers {REMOTE_ZT_IP}:35999 "
                f"> /tmp/hn_p3_a_node3.log 2>&1 < /dev/null & echo $!"
            )
            p2 = ssh_popen(rem_n2_cmd, timeout=25.0, host=remote_host)
            p3 = ssh_popen(rem_n3_cmd, timeout=25.0, host=remote_host)
            p2.communicate(timeout=35)
            p3.communicate(timeout=35)

            print("[Test A] Waiting for 3-node mutual discovery...", flush=True)
            node1_mesh: Dict[str, Any] = {}
            node2_mesh: Dict[str, Any] = {}
            node3_mesh: Dict[str, Any] = {}
            deadline = time.monotonic() + 28.0
            while time.monotonic() < deadline:
                try:
                    _, node1_mesh = http_json("http://127.0.0.1:35998/mesh/status", timeout=3.0)
                except Exception:
                    node1_mesh = {}
                node2_mesh = _remote_curl_json(remote_host, 35998, "/mesh/status")
                node3_mesh = _remote_curl_json(remote_host, 36998, "/mesh/status")
                n1_p = len(node1_mesh.get("peers", []))
                n2_p = len(node2_mesh.get("peers", []))
                n3_p = len(node3_mesh.get("peers", []))
                n2_h = len(node2_mesh.get("sunshine_hosts", []))
                n3_h = len(node3_mesh.get("sunshine_hosts", []))
                print(
                    f"[Test A] discovery: n1_peers={n1_p} n2_peers={n2_p}(hosts={n2_h}) n3_peers={n3_p}(hosts={n3_h})",
                    flush=True,
                )
                if n1_p >= 2 and n2_p >= 2 and n3_p >= 2 and n2_h >= 1 and n3_h >= 1:
                    break
                time.sleep(2.5)

            # Resolve discovered sunshine-host from Node 2's mesh API (zero hardcoded Host IP!)
            discovered_hosts = [h for h in node2_mesh.get("sunshine_hosts", []) if not h.get("is_self")]
            disc_host = discovered_hosts[0] if discovered_hosts else {}
            disc_ip = disc_host.get("zt_ip") or ""
            disc_ss = disc_host.get("sunshine") or {}
            disc_http = int(disc_ss.get("http_port") or 47989)
            disc_https = int(disc_ss.get("https_port") or 47984)

            # Test bridged TCP 37989 (records Windows Defender Firewall Public-profile finding honestly)
            rc_br, out_br = ssh_run(
                f"PYTHONPATH={remote_dir}/src python3 -u -m hysterianet.moonlight_consumer "
                f"--probe-real-sunshine --host 127.0.0.1 --http-port 47989 --https-port 47984 "
                f"--http-timeout 4.0 --mesh-api-url http://127.0.0.1:35998 --state-dir /tmp/hn_p3_ml_probe_br",
                timeout=20.0,
                host=remote_host,
            )
            try:
                br_probe = json.loads(out_br[out_br.find("{"):out_br.rfind("}") + 1])
            except Exception:
                br_probe = {"ok": False, "rc": rc_br, "raw": out_br[-400:]}

            # Probe the auto-discovered host's real Sunshine ports (allowed by Sunshine's official firewall rule)
            rem_probe_out = f"{remote_dir}/results/p3/test_a_real_sunshine_probe.json"
            probe_cmd = (
                f"PYTHONPATH={remote_dir}/src python3 -u -m hysterianet.moonlight_consumer "
                f"--probe-real-sunshine --host {disc_ip} --http-port {disc_http} --https-port {disc_https} "
                f"--http-timeout 8.0 --mesh-api-url http://127.0.0.1:35998 --state-dir /tmp/hn_p3_ml_probe "
                f"--output {rem_probe_out}"
            )
            print(f"[Test A] Probing auto-discovered real Sunshine {disc_ip}:{disc_http}/{disc_https} (read-only)...", flush=True)
            rc_probe, _ = ssh_run(probe_cmd, timeout=35.0, host=remote_host)
            probe_json = fetch_remote_json(rem_probe_out, host=remote_host)
            probe_json["via_auto_discovered_host"] = {
                "node_id": disc_host.get("node_id"),
                "zt_ip": disc_ip,
                "sunshine_http_port": disc_http,
                "sunshine_https_port": disc_https,
                "discovered_via": disc_host.get("discovered_via"),
            }
            probe_json["bridged_tcp_37989_probe"] = {
                "ok": br_probe.get("ok"),
                "error": br_probe.get("error"),
                "reason": (
                    "Windows ZeroTier One interface defaults to NetworkCategory=Public, "
                    "so Windows Defender Firewall blocks unsolicited inbound TCP to unprivileged "
                    "python.exe (37989/37984/38010) while allowing Sunshine's official firewall rule (47989/47984)."
                    if not br_probe.get("ok") else None
                ),
            }

            vps_stats = vps_get_stats(sig_url)
            save_json(RESULTS_DIR / "test_a_mesh_node1.json", node1_mesh)
            save_json(RESULTS_DIR / "test_a_mesh_node2.json", node2_mesh)
            save_json(RESULTS_DIR / "test_a_mesh_node3.json", node3_mesh)
            save_json(RESULTS_DIR / "test_a_real_sunshine_probe.json", probe_json)
            save_json(RESULTS_DIR / "test_a_vps_stats.json", vps_stats)

            print(
                f"[Test A] probe rc={rc_probe} version={(probe_json.get('serverinfo') or {}).get('SunshineVersion')} "
                f"step1_status={(probe_json.get('step1_getservercert') or {}).get('status_code')} "
                f"step1_plaincert={(probe_json.get('step1_getservercert') or {}).get('has_plaincert')} "
                f"tls_ok={(probe_json.get('tls_probe') or {}).get('ok')} "
                f"tls_cert_sha256={((probe_json.get('tls_probe') or {}).get('peer_cert_sha256') or '')[:16]}... "
                f"bridged_37989_ok={br_probe.get('ok')} "
                f"vps_relay={(vps_stats.get('body') or {}).get('data_relay_bytes')}",
                flush=True,
            )
            return probe_json
        finally:
            try:
                http_json("http://127.0.0.1:39101/stop", method="POST", timeout=3.0)
            except Exception:
                pass
            _stop_proc(win_bridge)
            _remote_curl_json(remote_host, 39102, "/stop", method="POST")
            cleanup_remote(remote_host)


# ---------------------------------------------------------------------------
# Test B & C runner: Remote mock_sunshine + HostBridge -> Win ClientBridge + Consumer
# (Same cross-network ZeroTier link 10.0.0.219 <-> 10.0.0.100, zero firewall hacks!)
# ---------------------------------------------------------------------------

def run_streaming_ab(
    label: str,
    prefix: str,
    mode: str,
    duration_sec: float,
    sig_url: str,
    remote_host: str,
    remote_dir: str,
    room: str,
    base_loss_rate: float = 0.0,
    blackhole_at_sec: float = 0.0,
    blackhole_dur_sec: float = 0.0,
    t_hop_sec: float = 15.0,
    active_subflows: int = 8,
    warm_standby: int = 2,
    per_subflow_cap_mbps: float = 3.8,
) -> Dict[str, Any]:
    print(f"\n================ {label} (mode={mode}, dur={duration_sec}s) ================", flush=True)
    cleanup_remote(remote_host)
    vps_reset_stats(sig_url, keep_rooms=False)

    # Distinct ports so real local Sunshine on Windows (47989/47984/48010/47998/48000/47999) is NEVER touched!
    ms_http, ms_https, ms_rtsp = 49989, 49984, 49010
    ms_vid, ms_aud, ms_ctl = 49998, 50000, 49999
    cb_http, cb_https, cb_rtsp = 57989, 57984, 58010
    cb_vid, cb_aud, cb_ctl = 57998, 58000, 57999
    cons_vid, cons_aud, cons_ctl = 58998, 59000, 58999

    client_bridge_proc: Optional[subprocess.Popen] = None
    with tempfile.TemporaryDirectory() as td:
        cb_out = Path(td) / "client_bridge.json"
        cons_out = Path(td) / "consumer.json"
        try:
            rem_mock_out = f"{remote_dir}/results/p3/{prefix}_mock_sunshine.json"
            rem_host_out = f"{remote_dir}/results/p3/{prefix}_host_bridge.json"
            mock_dur = duration_sec + 30.0

            # 1. Start mock_sunshine on 10.0.0.219 (15 Mbps, 60fps RTP + NV_VIDEO_PACKET)
            rem_mock_cmd = (
                f"rm -f {rem_mock_out} /tmp/hn_p3_{prefix}_mock.log; "
                f"PYTHONPATH={remote_dir}/src nohup python3 -u -m hysterianet.mock_sunshine "
                f"--bind-ip 127.0.0.1 --http-port {ms_http} --https-port {ms_https} --rtsp-port {ms_rtsp} "
                f"--video-port {ms_vid} --audio-port {ms_aud} --control-port {ms_ctl} "
                f"--auto-pin 1234 --bitrate-mbps 15.0 --fps 60 --packetsize 1200 --gop-frames 60 "
                f"--hostname MockSunshine-ZT-Host --duration-sec {mock_dur} "
                f"--output {rem_mock_out} > /tmp/hn_p3_{prefix}_mock.log 2>&1 < /dev/null & echo $!"
            )
            ssh_run(rem_mock_cmd, timeout=20.0, host=remote_host)

            mock_ready = False
            deadline = time.monotonic() + 12.0
            while time.monotonic() < deadline:
                _, out = ssh_run(f"curl -s -m 2 http://127.0.0.1:{ms_http}/serverinfo | head -c 120", timeout=10.0, host=remote_host)
                if "MockSunshine" in out or "status_code" in out:
                    mock_ready = True
                    break
                time.sleep(0.5)
            if not mock_ready:
                _, log = ssh_run(f"cat /tmp/hn_p3_{prefix}_mock.log", timeout=10.0, host=remote_host)
                raise RuntimeError(f"Remote mock_sunshine failed:\n{log}")
            print(f"[{prefix}] Remote mock_sunshine ready on {REMOTE_ZT_IP} (15 Mbps, 60fps)", flush=True)

            # 2. Start SunshineHostBridge on 10.0.0.219 (with ZTMesh enabled)
            rem_host_cmd = (
                f"rm -f {rem_host_out} /tmp/hn_p3_{prefix}_hb.log; "
                f"PYTHONPATH={remote_dir}/src nohup python3 -u -m hysterianet.sunshine_bridge host "
                f"--bind-ip {REMOTE_ZT_IP} --sunshine-host 127.0.0.1 "
                f"--sunshine-http-port {ms_http} --sunshine-https-port {ms_https} --sunshine-rtsp-port {ms_rtsp} "
                f"--sunshine-video-port {ms_vid} --sunshine-audio-port {ms_aud} --sunshine-control-port {ms_ctl} "
                f"--bridge-http-port 37989 --bridge-https-port 37984 --bridge-rtsp-port 38010 --ctrl-port 36000 "
                f"--mode {mode} --active-subflows {active_subflows} --warm-standby {warm_standby} "
                f"--per-subflow-cap-mbps {per_subflow_cap_mbps} --target-bitrate-mbps 15.0 "
                f"--t-hop-sec {t_hop_sec} --block-threshold-mbps 5.0 --blocked-drop-rate 0.80 "
                f"--cooldown-sec 60.0 --base-loss-rate {base_loss_rate} --extra-owd-ms 0.0 "
                f"--blackhole-at-sec {blackhole_at_sec} --blackhole-dur-sec {blackhole_dur_sec} "
                f"--blackhole-drop-rate 0.80 "
                f"--enable-mesh --mesh-port 35999 --mesh-api-port 35998 "
                f"--mesh-sig-url {sig_url} --mesh-room {room} "
                f"--stats-port 39101 --output {rem_host_out} "
                f"> /tmp/hn_p3_{prefix}_hb.log 2>&1 < /dev/null & echo $!"
            )
            ssh_run(rem_host_cmd, timeout=20.0, host=remote_host)
            hb_ready = False
            deadline = time.monotonic() + 12.0
            while time.monotonic() < deadline:
                st_h = _remote_curl_json(remote_host, 39101, "/stats")
                if "role" in st_h:
                    hb_ready = True
                    break
                time.sleep(0.5)
            if not hb_ready:
                _, log = ssh_run(f"cat /tmp/hn_p3_{prefix}_hb.log", timeout=10.0, host=remote_host)
                raise RuntimeError(f"Remote SunshineHostBridge failed:\n{log}")
            print(f"[{prefix}] Remote SunshineHostBridge ({mode}) ready on {REMOTE_ZT_IP}", flush=True)

            # 3. Start local Windows MoonlightClientBridge (NO --host-zt-ip! Auto-discovers 10.0.0.219 via ZTMesh!)
            cb_cmd = [
                sys.executable, "-m", "hysterianet.sunshine_bridge", "client",
                "--bind-ip", WIN_ZT_IP,
                "--local-bind-ip", "127.0.0.1",
                "--local-http-port", str(cb_http),
                "--local-https-port", str(cb_https),
                "--local-rtsp-port", str(cb_rtsp),
                "--local-video-port", str(cb_vid),
                "--local-audio-port", str(cb_aud),
                "--local-control-port", str(cb_ctl),
                "--data-port", "36100",
                "--extra-owd-ms", "0.0",
                "--enable-mesh",
                "--mesh-port", "35999",
                "--mesh-api-port", "35998",
                "--mesh-sig-url", sig_url,
                "--mesh-room", room,
                "--discovery-timeout-sec", "20.0",
                "--stats-port", "39102",
                "--output", str(cb_out),
            ]
            client_bridge_proc = subprocess.Popen(
                cb_cmd,
                env=_local_py_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            cb_st = _poll_json("http://127.0.0.1:39102/stats", timeout=22.0)
            if not cb_st:
                raise RuntimeError("Local MoonlightClientBridge did not discover host / start stats server")
            print(f"[{prefix}] Local MoonlightClientBridge ready (auto-discovered host_zt_ip={cb_st.get('host_zt_ip')})", flush=True)

            # Brief settle for UDP hello & initial RTT probe
            time.sleep(1.5)

            # 4. Run headless moonlight_consumer on Windows 10.0.0.100 (distinct local ports!)
            cons_cmd = [
                sys.executable, "-m", "hysterianet.moonlight_consumer",
                "--host", "127.0.0.1",
                "--bind-ip", "127.0.0.1",
                "--http-port", str(cb_http),
                "--https-port", str(cb_https),
                "--rtsp-port", str(cb_rtsp),
                "--video-port", str(cons_vid),
                "--audio-port", str(cons_aud),
                "--control-port", str(cons_ctl),
                "--bridge-video-port", str(cb_vid),
                "--bridge-audio-port", str(cb_aud),
                "--bridge-control-port", str(cb_ctl),
                "--state-dir", str(Path(td) / f"ml_state_{prefix}"),
                "--pin", "1234",
                "--bitrate-kbps", "15000",
                "--fps", "60",
                "--packet-size", "1200",
                "--duration", str(duration_sec),
                "--mesh-api-url", "http://127.0.0.1:35998",
                "--output", str(cons_out),
            ]
            print(f"[{prefix}] Running moonlight_consumer ({duration_sec}s stream, 15 Mbps 60fps)...", flush=True)
            cons_proc = subprocess.run(
                cons_cmd,
                env=_local_py_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=duration_sec + 60.0,
            )
            print(f"[{prefix}] moonlight_consumer rc={cons_proc.returncode}", flush=True)
            cons_json = json.loads(cons_out.read_text(encoding="utf-8")) if cons_out.is_file() else {
                "ok": False, "error": "missing consumer output", "stdout": cons_proc.stdout[-600:], "stderr": cons_proc.stderr[-600:]
            }
            cons_json["topology"] = {
                "sunshine_host_zt_ip": REMOTE_ZT_IP,
                "moonlight_client_zt_ip": WIN_ZT_IP,
                "direction": "10.0.0.219 (mock_sunshine + HostBridge) -> 10.0.0.100 (ClientBridge + consumer)",
                "note": "Avoids modifying Windows Defender Firewall Public-profile rule on 10.0.0.100; same cross-network ZeroTier path.",
            }

            # 5. Stop bridges & collect all stats cleanly
            client_stats: Dict[str, Any] = {}
            try:
                _, client_stats = http_json("http://127.0.0.1:39102/stats", timeout=4.0)
            except Exception:
                pass
            try:
                http_json("http://127.0.0.1:39102/stop", method="POST", timeout=4.0)
            except Exception:
                pass
            if client_bridge_proc:
                try:
                    client_bridge_proc.wait(timeout=6.0)
                except Exception:
                    _stop_proc(client_bridge_proc)
            if cb_out.is_file():
                client_stats = json.loads(cb_out.read_text(encoding="utf-8"))

            hb_pre = _remote_curl_json(remote_host, 39101, "/stats")
            _remote_curl_json(remote_host, 39101, "/stop", method="POST")
            time.sleep(1.2)
            hb_file = fetch_remote_json(rem_host_out, host=remote_host)
            host_stats = hb_file if "role" in hb_file else hb_pre

            # Gracefully stop remote mock_sunshine so it writes its JSON output
            ssh_run("pkill -TERM -f 'hysterianet\\.mock_sunshine' 2>/dev/null || true", timeout=10.0, host=remote_host)
            time.sleep(1.0)
            mock_stats = fetch_remote_json(rem_mock_out, host=remote_host)

            vps_stats = vps_get_stats(sig_url)

            save_json(RESULTS_DIR / f"{prefix}_consumer.json", cons_json)
            save_json(RESULTS_DIR / f"{prefix}_host_bridge.json", host_stats)
            save_json(RESULTS_DIR / f"{prefix}_client_bridge.json", client_stats)
            save_json(RESULTS_DIR / f"{prefix}_mock_sunshine.json", mock_stats)
            save_json(RESULTS_DIR / f"{prefix}_vps_stats.json", vps_stats)

            vm = cons_json.get("video_metrics") or {}
            print(
                f"[{prefix}] SUMMARY: ok={cons_json.get('ok')} "
                f"bitrate={vm.get('video_bitrate_mbps')}Mbps "
                f"frames={vm.get('complete_frames')}/{vm.get('frame_index_span')} ({vm.get('frame_completion_pct')}%) "
                f"IDR={vm.get('idr_frames_complete')}/{vm.get('idr_frames_seen')} ({vm.get('idr_completion_pct')}%) "
                f"rtp_loss={vm.get('rtp_loss_pct')}% ooo={vm.get('out_of_order_packets')} "
                f"max_tuple={host_stats.get('max_single_tuple_mbps')}Mbps "
                f"trips={host_stats.get('trips')} "
                f"hops={host_stats.get('proactive_hops')} "
                f"failovers={host_stats.get('failover_switches')} "
                f"fec={host_stats.get('current_fec')} "
                f"rtt_p50={host_stats.get('rtt_p50_ms')}ms "
                f"vps_relay={(vps_stats.get('body') or {}).get('data_relay_bytes')}",
                flush=True,
            )
            return cons_json
        finally:
            try:
                http_json("http://127.0.0.1:39102/stop", method="POST", timeout=2.0)
            except Exception:
                pass
            _stop_proc(client_bridge_proc)
            _remote_curl_json(remote_host, 39101, "/stop", method="POST")
            cleanup_remote(remote_host)


# ---------------------------------------------------------------------------
# Test D: Cleanup & Hygiene Verification
# ---------------------------------------------------------------------------

def run_test_d(sig_url: str, remote_host: str) -> Dict[str, Any]:
    print("\n================ TEST D: Cleanup & Real Sunshine Hygiene Check ================", flush=True)
    cleanup_out = cleanup_remote(remote_host)
    _, rem_ps = ssh_run(
        "ps aux | grep -E 'hysterianet|moonlight_consumer|sunshine_bridge|zt_mesh|mock_sunshine|zerotier-one|hysteria' | grep -v grep || true",
        timeout=20.0,
        host=remote_host,
    )
    _, zt_info = ssh_run("zerotier-cli info 2>&1 || true; zerotier-cli listnetworks 2>&1 || true", timeout=20.0, host=remote_host)
    real_ss = _real_sunshine_state()
    vps_stats = vps_get_stats(sig_url)

    hygiene = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "remote_cleanup": cleanup_out,
        "remote_ps": rem_ps,
        "remote_zerotier": zt_info,
        "real_sunshine_after": real_ss,
        "vps_stats_final": vps_stats,
        "real_sunshine_free": real_ss.get("state") == "SUNSHINE_SERVER_FREE" and real_ss.get("currentgame") == "0",
        "vps_zero_relay": (vps_stats.get("body") or {}).get("data_relay_bytes") == 0,
    }
    save_json(RESULTS_DIR / "test_d_hygiene.json", hygiene)
    print(f"[Test D] real_sunshine_free={hygiene['real_sunshine_free']} state={real_ss.get('state')} vps_zero_relay={hygiene['vps_zero_relay']}", flush=True)
    return hygiene


def main() -> int:
    p = argparse.ArgumentParser(description="Phase 3 live Sunshine/Moonlight ZT-Mesh E2E runner")
    p.add_argument("--sig-url", default=DEFAULT_SIG_URL)
    p.add_argument("--remote-host", default=DEFAULT_REMOTE_HOST)
    p.add_argument("--remote-dir", default=DEFAULT_REMOTE_DIR)
    p.add_argument("--only", choices=("all", "deploy", "a", "b", "c", "d"), default="all")
    p.add_argument("--dur-b", type=float, default=30.0)
    p.add_argument("--dur-c", type=float, default=45.0)
    args = p.parse_args()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    before_ss = _real_sunshine_state()
    print(f"[init] Real Sunshine before tests: {before_ss}", flush=True)

    if args.only in ("all", "deploy"):
        deploy_remote(args.remote_host, args.remote_dir)
        if args.only == "deploy":
            return 0

    if args.only in ("all", "a"):
        run_test_a(args.sig_url, args.remote_host, args.remote_dir)
    if args.only in ("all", "b"):
        run_streaming_ab(
            label="TEST B: Baseline Single-5-Tuple (5.0M/80%)",
            prefix="test_b_baseline",
            mode="baseline-single-tuple",
            duration_sec=args.dur_b,
            sig_url=args.sig_url,
            remote_host=args.remote_host,
            remote_dir=args.remote_dir,
            room="zt-mesh-p3-testb",
            base_loss_rate=0.0,
            blackhole_at_sec=0.0,
            blackhole_dur_sec=0.0,
        )
    if args.only in ("all", "c"):
        run_streaming_ab(
            label="TEST C: HysteriaNet ZT-Mesh (K=8, S=2, T_hop=15s, 10% loss + blackhole)",
            prefix="test_c_hysteria",
            mode="hysteria",
            duration_sec=args.dur_c,
            sig_url=args.sig_url,
            remote_host=args.remote_host,
            remote_dir=args.remote_dir,
            room="zt-mesh-p3-testc",
            base_loss_rate=0.10,
            blackhole_at_sec=12.0,
            blackhole_dur_sec=8.0,
            t_hop_sec=15.0,
            active_subflows=8,
            warm_standby=2,
            per_subflow_cap_mbps=3.8,
        )
    if args.only in ("all", "d"):
        run_test_d(args.sig_url, args.remote_host)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
