"""Phase 4 end-to-end adaptive bandwidth benchmark & scaling verifier.

Tests executed (raw JSON saved to results/p4/):
  1. P4-Test 1 (`test1`): Real cross-network ZeroTier "20M link requesting 50M"
     (10.0.0.219 mock_sunshine @ 50 Mbps + HostBridge [initial=10M, max=1000M,
     ZERO manual 20M hint] -> 10.0.0.100 ClientBridge [auto-discovered via
     ZTMesh] -> moonlight_consumer, 45s, 5.0M/80% blocking + 10% base loss +
     forced blackhole).
  2. P4-Test 2 (`test2`): Remote 10.0.0.219 8-core loopback high-bandwidth
     adaptive scaling stress test (30ms RTT, 5.0M/80% blocking, 5% base loss,
     initial=10M, max=1000M, ZERO manual hint, target >= 50 Mbps net goodput,
     trips == 0, Err < 2%, RTT P50 < 40 ms).
  3. Deterministic scaling trajectories (`scaling`): 20M (req 50M), 200M/20M
     asymmetric, 1000M symmetric (from 10M), and 20M->200M->30M dynamic step.
     Saved to results/p4/p4_scaling_1000m.json.
  4. P4-Test 3 (`test3`): Cleanup & hygiene check (zero leftover processes,
     real Sunshine still SUNSHINE_SERVER_FREE, VPS data_relay_bytes == 0).

Safety rules:
- Zero hardcoded passwords: reads NODE_PW (and optional VPS_PW) strictly from os.environ.
- Never modifies C:\\Program Files\\Sunshine\\config\\* or Windows Firewall rules.
- Uses WSL2 Ubuntu-24.04 python3 + pty.fork() for SSH/SCP to <NODE_USER>@10.0.0.219.
- Uses native Windows python for local processes.
- Bypasses Windows WPAD proxy via http.client.HTTPConnection directly.
"""

from __future__ import annotations

import argparse
import datetime
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
RESULTS_DIR = REPO_ROOT / "results" / "p4"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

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
    if not os.environ.get("NODE_PW"):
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


def ssh_run(remote_cmd: str, timeout: float = 120.0, host: str = DEFAULT_REMOTE_HOST) -> Tuple[int, str]:
    cmd = ["wsl", "-d", DEFAULT_WSL_DISTRO, "python3", "-c", _PTY_SSH_SCRIPT, str(timeout), host, remote_cmd]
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
    out, err = p.communicate(timeout=timeout + 25)
    combined = _strip_ssh_noise(out)
    if not combined and err:
        combined = err.strip()
    return p.returncode, combined


def scp_upload(local_files: List[Path], remote_dir: str, timeout: float = 90.0, host: str = DEFAULT_REMOTE_HOST) -> Tuple[int, str]:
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
    rc, out = ssh_run(f"mkdir -p {remote_dir}/src/hysterianet {remote_dir}/results/p4", timeout=30.0, host=host)
    if rc != 0:
        raise RuntimeError(f"Remote mkdir failed: {out}")
    py_files = sorted((SRC_DIR / "hysterianet").glob("*.py"))
    print(f"[deploy] Uploading {len(py_files)} files: {[f.name for f in py_files]}", flush=True)
    rc, out = scp_upload(py_files, f"{remote_dir}/src/hysterianet", timeout=90.0, host=host)
    if rc != 0:
        raise RuntimeError(f"SCP upload failed (rc={rc}): {out}")
    rc, ver = ssh_run(
        f"PYTHONPATH={remote_dir}/src python3 -c \"import sys; from hysterianet import bandwidth_adapt, sunshine_bridge, mock_sunshine; print('PY', sys.version.split()[0], 'OK')\"",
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
# P4-Test 1: Real cross-network ZeroTier "20M link requesting 50M"
# ---------------------------------------------------------------------------

def run_p4_test1(
    sig_url: str,
    remote_host: str,
    remote_dir: str,
    duration_sec: float = 45.0,
) -> Dict[str, Any]:
    print(f"\n================ P4-TEST 1: Cross-ZT 20M Link Requesting 50M ({duration_sec}s) ================", flush=True)
    cleanup_remote(remote_host)
    vps_reset_stats(sig_url, keep_rooms=False)

    room = "zt-mesh-p4-test1"
    ms_http, ms_https, ms_rtsp = 49989, 49984, 49010
    ms_vid, ms_aud, ms_ctl = 49998, 50000, 49999
    cb_http, cb_https, cb_rtsp = 57989, 57984, 58010
    cb_vid, cb_aud, cb_ctl = 57998, 58000, 57999
    cons_vid, cons_aud, cons_ctl = 58998, 59000, 58999

    client_bridge_proc: Optional[subprocess.Popen] = None
    with tempfile.TemporaryDirectory() as td:
        cb_out = Path(td) / "p4_test1_client_bridge.json"
        cons_out = Path(td) / "p4_test1_consumer.json"
        try:
            rem_mock_out = f"{remote_dir}/results/p4/p4_test1_mock_sunshine.json"
            rem_host_out = f"{remote_dir}/results/p4/p4_test1_host_bridge.json"
            mock_dur = duration_sec + 35.0

            # 1. Start mock_sunshine intentionally requesting 50.0 Mbps!
            rem_mock_cmd = (
                f"rm -f {rem_mock_out} /tmp/hn_p4_t1_mock.log; "
                f"PYTHONPATH={remote_dir}/src nohup python3 -u -m hysterianet.mock_sunshine "
                f"--bind-ip 127.0.0.1 --http-port {ms_http} --https-port {ms_https} --rtsp-port {ms_rtsp} "
                f"--video-port {ms_vid} --audio-port {ms_aud} --control-port {ms_ctl} "
                f"--auto-pin 1234 --bitrate-mbps 50.0 --fps 60 --packetsize 1200 --gop-frames 60 "
                f"--hostname MockSunshine-P4-ZT --duration-sec {mock_dur} "
                f"--output {rem_mock_out} > /tmp/hn_p4_t1_mock.log 2>&1 < /dev/null & echo $!"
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
                _, log = ssh_run("cat /tmp/hn_p4_t1_mock.log", timeout=10.0, host=remote_host)
                raise RuntimeError(f"Remote mock_sunshine failed:\n{log}")
            print("[p4_t1] Remote mock_sunshine ready @ 50.0 Mbps initial", flush=True)

            # 2. Start SunshineHostBridge with ZERO manual 20M hint (initial=10M, max=1000M)!
            rem_host_cmd = (
                f"rm -f {rem_host_out} /tmp/hn_p4_t1_hb.log; "
                f"PYTHONPATH={remote_dir}/src nohup python3 -u -m hysterianet.sunshine_bridge host "
                f"--bind-ip {REMOTE_ZT_IP} --sunshine-host 127.0.0.1 "
                f"--sunshine-http-port {ms_http} --sunshine-https-port {ms_https} --sunshine-rtsp-port {ms_rtsp} "
                f"--sunshine-video-port {ms_vid} --sunshine-audio-port {ms_aud} --sunshine-control-port {ms_ctl} "
                f"--bridge-http-port 37989 --bridge-https-port 37984 --bridge-rtsp-port 38010 --ctrl-port 36000 "
                f"--mode hysteria --active-subflows 8 --warm-standby 2 "
                f"--per-subflow-cap-mbps 3.8 --target-bitrate-mbps 50.0 "
                f"--bw-initial-mbps 10.0 --bw-min-mbps 2.0 --bw-max-mbps 1000.0 "
                f"--bw-k-min 4 --bw-k-max 32 --bw-probe-interval-sec 5.0 "
                f"--t-hop-sec 15.0 --block-threshold-mbps 5.0 --blocked-drop-rate 0.80 "
                f"--cooldown-sec 60.0 --base-loss-rate 0.10 --extra-owd-ms 0.0 "
                f"--blackhole-at-sec 12.0 --blackhole-dur-sec 8.0 --blackhole-drop-rate 0.80 "
                f"--enable-mesh --mesh-port 35999 --mesh-api-port 35998 "
                f"--mesh-sig-url {sig_url} --mesh-room {room} "
                f"--stats-port 39101 --output {rem_host_out} "
                f"> /tmp/hn_p4_t1_hb.log 2>&1 < /dev/null & echo $!"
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
                _, log = ssh_run("cat /tmp/hn_p4_t1_hb.log", timeout=10.0, host=remote_host)
                raise RuntimeError(f"Remote SunshineHostBridge failed:\n{log}")
            print("[p4_t1] Remote SunshineHostBridge ready (initial=10M, max=1000M, NO 20M hint)", flush=True)

            # 3. Start local Windows MoonlightClientBridge (auto-discover via ZTMesh!)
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
                "--discovery-timeout-sec", "22.0",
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
            cb_st = _poll_json("http://127.0.0.1:39102/stats", timeout=25.0)
            if not cb_st:
                raise RuntimeError("Local MoonlightClientBridge did not discover host")
            print(f"[p4_t1] Local MoonlightClientBridge ready (auto-discovered {cb_st.get('host_zt_ip')})", flush=True)

            time.sleep(1.5)

            # 4. Run moonlight_consumer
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
                "--state-dir", str(Path(td) / "ml_state_p4_t1"),
                "--pin", "1234",
                "--bitrate-kbps", "50000",
                "--fps", "60",
                "--packet-size", "1200",
                "--duration", str(duration_sec),
                "--mesh-api-url", "http://127.0.0.1:35998",
                "--output", str(cons_out),
            ]
            print(f"[p4_t1] Running moonlight_consumer ({duration_sec}s, 50M requested over ZT)...", flush=True)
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
            print(f"[p4_t1] consumer rc={cons_proc.returncode}", flush=True)
            cons_json = json.loads(cons_out.read_text(encoding="utf-8")) if cons_out.is_file() else {
                "ok": False, "error": "missing consumer output", "stderr": cons_proc.stderr[-600:],
            }
            cons_json["topology"] = {
                "sunshine_host_zt_ip": REMOTE_ZT_IP,
                "moonlight_client_zt_ip": WIN_ZT_IP,
                "direction": "10.0.0.219 (mock_sunshine 50M + HostBridge) -> 10.0.0.100 (ClientBridge + consumer)",
                "requested_initial_bitrate_mbps": 50.0,
                "bw_initial_mbps": 10.0,
                "bw_max_mbps": 1000.0,
                "manual_20m_hint": False,
            }

            # 5. Graceful stop: signal /stop BEFORE reading output JSON so client_bridge syncs host_stats!
            try:
                http_json("http://127.0.0.1:39102/stop", method="POST", timeout=4.0)
            except Exception:
                pass
            if client_bridge_proc:
                try:
                    client_bridge_proc.wait(timeout=10.0)
                except Exception:
                    _stop_proc(client_bridge_proc)
            client_stats = json.loads(cb_out.read_text(encoding="utf-8")) if cb_out.is_file() else {}

            _remote_curl_json(remote_host, 39101, "/stop", method="POST")
            time.sleep(1.5)
            host_stats = fetch_remote_json(rem_host_out, host=remote_host)

            ssh_run("pkill -TERM -f 'hysterianet\\.mock_sunshine' 2>/dev/null || true", timeout=10.0, host=remote_host)
            time.sleep(1.0)
            mock_stats = fetch_remote_json(rem_mock_out, host=remote_host)
            vps_stats = vps_get_stats(sig_url)

            save_json(RESULTS_DIR / "p4_test1_consumer.json", cons_json)
            save_json(RESULTS_DIR / "p4_test1_host_bridge.json", host_stats)
            save_json(RESULTS_DIR / "p4_test1_client_bridge.json", client_stats)
            save_json(RESULTS_DIR / "p4_test1_mock_sunshine.json", mock_stats)
            save_json(RESULTS_DIR / "p4_test1_vps_stats.json", vps_stats)

            vm = cons_json.get("video_metrics") or {}
            dl = (host_stats.get("bw_adapt") or {}).get("downlink") or {}
            print(
                f"[p4_t1] SUMMARY: ok={cons_json.get('ok')} "
                f"bitrate={vm.get('video_bitrate_mbps')}Mbps "
                f"frames={vm.get('complete_frames')}/{vm.get('frame_index_span')} ({vm.get('frame_completion_pct')}%) "
                f"IDR={vm.get('idr_frames_complete')}/{vm.get('idr_frames_seen')} ({vm.get('idr_completion_pct')}%) "
                f"rtp_loss={vm.get('rtp_loss_pct')}% "
                f"c_est={dl.get('c_est_mbps')}M wire_budget={dl.get('wire_budget_mbps')}M "
                f"mock_final={mock_stats.get('bitrate_target_mbps')}M "
                f"fec={host_stats.get('current_fec')} gated={host_stats.get('fec_gated_events')} "
                f"max_tuple={host_stats.get('max_single_tuple_mbps')}M trips={host_stats.get('trips')} "
                f"failovers={host_stats.get('failover_switches')} "
                f"corr_cong={host_stats.get('correlated_congestion_events')} "
                f"suppressed={host_stats.get('suppressed_failovers')} "
                f"rtt_p50={host_stats.get('rtt_p50_ms')}ms "
                f"client_host_stats_ok={client_stats.get('host_stats') is not None} "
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
# P4-Test 2: Remote 8-core loopback high-bandwidth adaptive scaling (>= 50 Mbps)
# ---------------------------------------------------------------------------

def run_p4_test2_loopback(
    remote_host: str,
    remote_dir: str,
    duration_sec: float = 25.0,
    requested_mbps: float = 70.0,
    base_loss_rate: float = 0.05,
) -> Dict[str, Any]:
    print(
        f"\n================ P4-TEST 2: Remote 8-Core Loopback High-BW Scaling "
        f"(req={requested_mbps}M, loss={base_loss_rate*100:.0f}%, 30ms RTT, {duration_sec}s) ================",
        flush=True,
    )
    cleanup_remote(remote_host)

    # Self-contained remote script runs mock_sunshine + HostBridge + ClientBridge + consumer on 10.0.0.219
    rem_prefix = f"{remote_dir}/results/p4/p4_test2_loopback"
    rem_driver = f"""
PYTHONPATH={remote_dir}/src python3 - <<'PYEOF'
import json, os, signal, subprocess, sys, tempfile, time, http.client
from pathlib import Path

def wait_http(port, path="/stats", timeout=15.0):
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
            c.request("GET", path, headers={{"Connection": "close"}})
            r = c.getresponse()
            r.read()
            c.close()
            if r.status == 200:
                return True
        except Exception:
            pass
        time.sleep(0.25)
    return False

def post_stop(port):
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
        c.request("POST", "/stop", headers={{"Connection": "close"}})
        r = c.getresponse()
        r.read()
        c.close()
    except Exception:
        pass

ms_http, ms_https, ms_rtsp = 49989, 49984, 49010
ms_vid, ms_aud, ms_ctl = 49998, 50000, 49999
hb_http, hb_https, hb_rtsp, hb_ctrl = 37989, 37984, 38010, 36000
cb_http, cb_https, cb_rtsp = 57989, 57984, 58010
cb_vid, cb_aud, cb_ctl, cb_data = 57998, 58000, 57999, 36100
cons_vid, cons_aud, cons_ctl = 58998, 59000, 58999

dur = {duration_sec}
req_mbps = {requested_mbps}
base_loss = {base_loss_rate}

mock_out = "{rem_prefix}_mock_sunshine.json"
host_out = "{rem_prefix}_host_bridge.json"
cli_out = "{rem_prefix}_client_bridge.json"
cons_out = "{rem_prefix}_consumer.json"

procs = []
with tempfile.TemporaryDirectory() as td:
    try:
        p_mock = subprocess.Popen([
            sys.executable, "-u", "-m", "hysterianet.mock_sunshine",
            "--bind-ip", "127.0.0.1",
            "--http-port", str(ms_http), "--https-port", str(ms_https), "--rtsp-port", str(ms_rtsp),
            "--video-port", str(ms_vid), "--audio-port", str(ms_aud), "--control-port", str(ms_ctl),
            "--auto-pin", "1234", "--bitrate-mbps", str(req_mbps),
            "--fps", "60", "--packetsize", "1200", "--gop-frames", "60",
            "--hostname", "MockSunshine-P4-Loopback", "--duration-sec", str(dur + 25.0),
            "--output", mock_out,
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        procs.append(p_mock)
        assert wait_http(ms_http, "/serverinfo", 12.0), "mock_sunshine not ready"

        p_host = subprocess.Popen([
            sys.executable, "-u", "-m", "hysterianet.sunshine_bridge", "host",
            "--bind-ip", "127.0.0.1", "--sunshine-host", "127.0.0.1",
            "--sunshine-http-port", str(ms_http), "--sunshine-https-port", str(ms_https), "--sunshine-rtsp-port", str(ms_rtsp),
            "--sunshine-video-port", str(ms_vid), "--sunshine-audio-port", str(ms_aud), "--sunshine-control-port", str(ms_ctl),
            "--bridge-http-port", str(hb_http), "--bridge-https-port", str(hb_https), "--bridge-rtsp-port", str(hb_rtsp),
            "--ctrl-port", str(hb_ctrl),
            "--mode", "hysteria", "--active-subflows", "8", "--warm-standby", "4",
            "--per-subflow-cap-mbps", "3.8", "--target-bitrate-mbps", str(req_mbps),
            "--bw-initial-mbps", "10.0", "--bw-min-mbps", "2.0", "--bw-max-mbps", "1000.0",
            "--bw-k-min", "4", "--bw-k-max", "48", "--bw-probe-interval-sec", "2.5",
            "--t-hop-sec", "15.0", "--block-threshold-mbps", "5.0", "--blocked-drop-rate", "0.80",
            "--cooldown-sec", "60.0", "--base-loss-rate", str(base_loss), "--extra-owd-ms", "15.0",
            "--stats-port", "39101", "--output", host_out,
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        procs.append(p_host)
        assert wait_http(39101, "/stats", 12.0), "host_bridge not ready"

        p_cli = subprocess.Popen([
            sys.executable, "-u", "-m", "hysterianet.sunshine_bridge", "client",
            "--bind-ip", "127.0.0.1", "--local-bind-ip", "127.0.0.1",
            "--host-zt-ip", "127.0.0.1",
            "--host-http-port", str(hb_http), "--host-https-port", str(hb_https),
            "--host-rtsp-port", str(hb_rtsp), "--host-ctrl-port", str(hb_ctrl),
            "--local-http-port", str(cb_http), "--local-https-port", str(cb_https), "--local-rtsp-port", str(cb_rtsp),
            "--local-video-port", str(cb_vid), "--local-audio-port", str(cb_aud), "--local-control-port", str(cb_ctl),
            "--data-port", str(cb_data), "--extra-owd-ms", "15.0",
            "--stats-port", "39102", "--output", cli_out,
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        procs.append(p_cli)
        assert wait_http(39102, "/stats", 12.0), "client_bridge not ready"

        time.sleep(0.8)

        p_cons = subprocess.run([
            sys.executable, "-u", "-m", "hysterianet.moonlight_consumer",
            "--host", "127.0.0.1", "--bind-ip", "127.0.0.1",
            "--http-port", str(cb_http), "--https-port", str(cb_https), "--rtsp-port", str(cb_rtsp),
            "--video-port", str(cons_vid), "--audio-port", str(cons_aud), "--control-port", str(cons_ctl),
            "--bridge-video-port", str(cb_vid), "--bridge-audio-port", str(cb_aud), "--bridge-control-port", str(cb_ctl),
            "--state-dir", str(Path(td) / "ml_lb"),
            "--pin", "1234", "--bitrate-kbps", str(int(req_mbps * 1000)),
            "--fps", "60", "--packet-size", "1200", "--duration", str(dur),
            "--output", cons_out,
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=dur + 45.0)
        print("CONS_RC", p_cons.returncode, flush=True)

        post_stop(39102)
        p_cli.wait(timeout=8.0)
        post_stop(39101)
        p_host.wait(timeout=8.0)
        p_mock.send_signal(signal.SIGTERM)
        p_mock.wait(timeout=8.0)
        print("LOOPBACK_BENCH_DONE", flush=True)
    finally:
        for p in procs:
            if p.poll() is None:
                try:
                    p.terminate()
                    p.wait(timeout=3.0)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass
PYEOF
"""
    rc, out = ssh_run(rem_driver, timeout=duration_sec + 110.0, host=remote_host)
    print(f"[p4_t2] remote rc={rc} tail={out[-300:]}", flush=True)

    cons_json = fetch_remote_json(f"{rem_prefix}_consumer.json", host=remote_host)
    host_stats = fetch_remote_json(f"{rem_prefix}_host_bridge.json", host=remote_host)
    cli_stats = fetch_remote_json(f"{rem_prefix}_client_bridge.json", host=remote_host)
    mock_stats = fetch_remote_json(f"{rem_prefix}_mock_sunshine.json", host=remote_host)

    save_json(RESULTS_DIR / "p4_test2_loopback_consumer.json", cons_json)
    save_json(RESULTS_DIR / "p4_test2_loopback_host_bridge.json", host_stats)
    save_json(RESULTS_DIR / "p4_test2_loopback_client_bridge.json", cli_stats)
    save_json(RESULTS_DIR / "p4_test2_loopback_mock_sunshine.json", mock_stats)

    vm = cons_json.get("video_metrics") or {}
    dl = (host_stats.get("bw_adapt") or {}).get("downlink") or {}
    print(
        f"[p4_t2] SUMMARY: ok={cons_json.get('ok')} "
        f"bitrate={vm.get('video_bitrate_mbps')}Mbps "
        f"frames={vm.get('complete_frames')}/{vm.get('frame_index_span')} ({vm.get('frame_completion_pct')}%) "
        f"rtp_loss={vm.get('rtp_loss_pct')}% "
        f"c_est={dl.get('c_est_mbps')}M wire_budget={dl.get('wire_budget_mbps')}M "
        f"k_target={host_stats.get('target_active_subflows')} "
        f"max_tuple={host_stats.get('max_single_tuple_mbps')}M trips={host_stats.get('trips')} "
        f"rtt_p50={host_stats.get('rtt_p50_ms')}ms rtt_p95={host_stats.get('rtt_p95_ms')}ms "
        f"fec={host_stats.get('current_fec')} mock_final={mock_stats.get('bitrate_target_mbps')}M "
        f"client_host_stats_ok={cli_stats.get('host_stats') is not None}",
        flush=True,
    )
    return cons_json


# ---------------------------------------------------------------------------
# Deterministic scaling trajectory simulations (20M / 200M-20M / 1000M / Step)
# ---------------------------------------------------------------------------

def _sim_unidirectional_trajectory(
    name: str,
    cap_fn,
    base_owd_ms: float,
    loss_rate: float,
    duration_sec: float,
    dt: float = 0.1,
    encoder_req_mbps: Optional[float] = None,
    k_max: int = 32,
    initial_mbps: float = 10.0,
    max_mbps: float = 1000.0,
    probe_interval_sec: float = 3.0,
) -> Dict[str, Any]:
    from hysterianet.bandwidth_adapt import AdaptiveBandwidthController

    ctrl = AdaptiveBandwidthController(
        initial_mbps=initial_mbps,
        min_mbps=2.0,
        max_mbps=max_mbps,
        encap_overhead=1.12,
        per_tuple_limit_mbps=3.8,
        k_min=4,
        k_max=k_max,
        probe_interval_sec=probe_interval_sec,
    )
    trace: List[Dict[str, Any]] = []
    q_ms = 0.0
    t = 0.0
    while t <= duration_sec + 1e-9:
        cap = cap_fn(t)
        offered = ctrl.wire_budget_mbps if encoder_req_mbps is None else max(ctrl.wire_budget_mbps, encoder_req_mbps)
        if offered > cap:
            excess = offered - cap
            q_ms = min(35.0, q_ms + (excess / max(1.0, cap)) * 18.0)
            delivered = cap * (1.0 - loss_rate)
        else:
            headroom = cap - offered
            q_ms = max(0.0, q_ms - (headroom / max(1.0, cap)) * 20.0 - 1.5)
            delivered = offered * (1.0 - loss_rate)
        owd = base_owd_ms + q_ms
        dec = ctrl.on_feedback(
            delivery_mbps=delivered,
            offered_mbps=offered,
            owd_ms=owd,
            loss_rate=loss_rate,
            correlated_congestion=(q_ms >= 6.0),
            current_fec_redundancy=0.25 if loss_rate <= 0.06 else 0.333,
            current_fec_level=1 if loss_rate <= 0.06 else 2,
            now=t,
        )
        if int(round(t / dt)) % 5 == 0 or t <= 1.5 or abs(t - duration_sec) < dt:
            trace.append({
                "t_sec": round(t, 2),
                "link_cap_mbps": round(cap, 2),
                "phase": dec.phase.value,
                "c_est_mbps": round(dec.c_est_mbps, 2),
                "wire_budget_mbps": round(dec.wire_budget_mbps, 2),
                "video_target_mbps": round(dec.video_target_mbps, 2),
                "dq_ms": round(dec.dq_ms, 2),
                "k_active": dec.recommended_k_active,
                "max_fec": dec.max_allowed_fec_level,
                "congested": dec.is_congested,
            })
        t += dt
        if encoder_req_mbps is not None:
            encoder_req_mbps = dec.video_target_mbps * 1.12 * (1.0 + (0.25 if loss_rate <= 0.06 else 0.333))
    return {
        "scenario": name,
        "initial_mbps": initial_mbps,
        "max_mbps": max_mbps,
        "k_max": k_max,
        "final": ctrl.snapshot(),
        "trace": trace,
    }


def run_scaling_simulations() -> Dict[str, Any]:
    print("\n================ DETERMINISTIC SCALING TRAJECTORIES (20M / 200M-20M / 1000M / STEP) ================", flush=True)
    from hysterianet.bandwidth_adapt import BidirectionalBandwidthManager, AdaptiveBandwidthController

    # 1. 20 Mbps link, encoder initially requests 50 Mbps, 10% random loss
    s_20m = _sim_unidirectional_trajectory(
        "20M_symmetric_req50M_10pct_loss",
        cap_fn=lambda _t: 20.0,
        base_owd_ms=15.0,
        loss_rate=0.10,
        duration_sec=15.0,
        encoder_req_mbps=50.0,
        k_max=32,
    )

    # 2. 200 Mbps downlink / 20 Mbps uplink asymmetric, 10% random loss
    mgr = BidirectionalBandwidthManager(
        downlink_controller=AdaptiveBandwidthController(
            initial_mbps=10.0, min_mbps=2.0, max_mbps=1000.0, k_min=4, k_max=64, probe_interval_sec=3.0
        ),
        uplink_controller=AdaptiveBandwidthController(
            initial_mbps=10.0, min_mbps=2.0, max_mbps=1000.0, k_min=4, k_max=32, probe_interval_sec=3.0
        ),
    )
    asym_trace = []
    q_dl = 0.0
    q_ul = 0.0
    t = 0.0
    dt = 0.1
    while t <= 20.0 + 1e-9:
        dl_cap, ul_cap = 200.0, 20.0
        dl_off = mgr.downlink.wire_budget_mbps
        ul_off = mgr.uplink.wire_budget_mbps
        if dl_off > dl_cap:
            q_dl = min(35.0, q_dl + ((dl_off - dl_cap) / dl_cap) * 18.0)
            dl_del = dl_cap * 0.90
        else:
            q_dl = max(0.0, q_dl - ((dl_cap - dl_off) / dl_cap) * 20.0 - 1.5)
            dl_del = dl_off * 0.90
        if ul_off > ul_cap:
            q_ul = min(35.0, q_ul + ((ul_off - ul_cap) / ul_cap) * 18.0)
            ul_del = ul_cap * 0.90
        else:
            q_ul = max(0.0, q_ul - ((ul_cap - ul_off) / ul_cap) * 20.0 - 1.5)
            ul_del = ul_off * 0.90
        d_dl = mgr.on_downlink_feedback(dl_del, dl_off, 15.0 + q_dl, 0.10, correlated_congestion=(q_dl >= 6.0), now=t)
        d_ul = mgr.on_uplink_feedback(ul_del, ul_off, 15.0 + q_ul, 0.10, correlated_congestion=(q_ul >= 6.0), now=t)
        if int(round(t / dt)) % 10 == 0 or t <= 1.5 or abs(t - 20.0) < dt:
            asym_trace.append({
                "t_sec": round(t, 2),
                "dl_c_est_mbps": round(d_dl.c_est_mbps, 2),
                "dl_wire_budget_mbps": round(d_dl.wire_budget_mbps, 2),
                "dl_k_active": d_dl.recommended_k_active,
                "dl_phase": d_dl.phase.value,
                "ul_c_est_mbps": round(d_ul.c_est_mbps, 2),
                "ul_wire_budget_mbps": round(d_ul.wire_budget_mbps, 2),
                "ul_k_active": d_ul.recommended_k_active,
                "ul_phase": d_ul.phase.value,
            })
        t += dt
    s_asym = {
        "scenario": "200M_down_20M_up_asymmetric_10pct_loss",
        "final": mgr.summary(),
        "trace": asym_trace,
    }

    # 3. 1000 Mbps symmetric, 5% random loss (from initial=10 Mbps, k_max=300)
    s_1000m = _sim_unidirectional_trajectory(
        "1000M_symmetric_5pct_loss",
        cap_fn=lambda _t: 1000.0,
        base_owd_ms=15.0,
        loss_rate=0.05,
        duration_sec=15.0,
        k_max=300,
        initial_mbps=10.0,
        max_mbps=1000.0,
    )

    # 4. Dynamic step 20M -> 200M -> 30M
    def _step_cap(ts: float) -> float:
        if ts < 10.0:
            return 20.0
        if ts < 25.0:
            return 200.0
        return 30.0

    s_step = _sim_unidirectional_trajectory(
        "dynamic_step_20M_200M_30M",
        cap_fn=_step_cap,
        base_owd_ms=15.0,
        loss_rate=0.05,
        duration_sec=35.0,
        k_max=64,
        probe_interval_sec=2.0,
    )

    result = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "scenarios": {
            "20m_req50m": s_20m,
            "200m_20m_asymmetric": s_asym,
            "1000m_symmetric": s_1000m,
            "step_20m_200m_30m": s_step,
        },
    }
    save_json(RESULTS_DIR / "p4_scaling_1000m.json", result)
    print(
        f"[scaling] 20M_req50M final={s_20m['final']['c_est_mbps']}M (budget={s_20m['final']['wire_budget_mbps']}M, k={s_20m['final']['recommended_k_active']}) | "
        f"200M/20M DL={s_asym['final']['downlink']['c_est_mbps']}M UL={s_asym['final']['uplink']['c_est_mbps']}M | "
        f"1000M final={s_1000m['final']['c_est_mbps']}M (budget={s_1000m['final']['wire_budget_mbps']}M, k={s_1000m['final']['recommended_k_active']}) | "
        f"step final={s_step['final']['c_est_mbps']}M",
        flush=True,
    )
    return result


# ---------------------------------------------------------------------------
# P4-Test 3: Cleanup & Hygiene Verification
# ---------------------------------------------------------------------------

def run_p4_test3(sig_url: str, remote_host: str) -> Dict[str, Any]:
    print("\n================ P4-TEST 3: Cleanup & Real Sunshine Hygiene Check ================", flush=True)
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
    save_json(RESULTS_DIR / "p4_test3_hygiene.json", hygiene)
    print(f"[p4_t3] real_sunshine_free={hygiene['real_sunshine_free']} state={real_ss.get('state')} vps_zero_relay={hygiene['vps_zero_relay']}", flush=True)
    return hygiene


def main() -> int:
    p = argparse.ArgumentParser(description="Phase 4 adaptive bandwidth benchmark runner")
    p.add_argument("--sig-url", default=DEFAULT_SIG_URL)
    p.add_argument("--remote-host", default=DEFAULT_REMOTE_HOST)
    p.add_argument("--remote-dir", default=DEFAULT_REMOTE_DIR)
    p.add_argument("--only", choices=("all", "deploy", "test1", "test2", "scaling", "test3"), default="all")
    p.add_argument("--dur-t1", type=float, default=45.0)
    p.add_argument("--dur-t2", type=float, default=25.0)
    p.add_argument("--t2-mbps", type=float, default=70.0)
    p.add_argument("--t2-loss", type=float, default=0.05)
    args = p.parse_args()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    before_ss = _real_sunshine_state()
    print(f"[init] Real Sunshine before tests: {before_ss}", flush=True)

    if args.only in ("all", "scaling"):
        run_scaling_simulations()
        if args.only == "scaling":
            return 0

    if args.only in ("all", "deploy"):
        deploy_remote(args.remote_host, args.remote_dir)
        if args.only == "deploy":
            return 0

    if args.only in ("all", "test1"):
        run_p4_test1(args.sig_url, args.remote_host, args.remote_dir, duration_sec=args.dur_t1)

    if args.only in ("all", "test2"):
        run_p4_test2_loopback(
            args.remote_host,
            args.remote_dir,
            duration_sec=args.dur_t2,
            requested_mbps=args.t2_mbps,
            base_loss_rate=args.t2_loss,
        )

    if args.only in ("all", "test3"):
        run_p4_test3(args.sig_url, args.remote_host)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
