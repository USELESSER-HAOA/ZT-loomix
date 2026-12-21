"""Phase 5 end-to-end benchmark orchestrator (C11 native accel + STARTUP cap + 12-STUN NAT4 punch).

Tests executed (raw JSON saved to results/p5/):
  1. `deploy`: Upload latest `src/hysterianet/*.py` and `native/` to `<NODE_USER>@10.0.0.219:<USER_HOME>/hysterianet/`,
     run `python3 native/build.py` (gcc -O3 -> libhysteria_native.so + hysteria_udp), and verify
     `native_accel.is_available() == True` and `find_native_udp_binary()` is present.
  2. `test1` (Direction ③): Run 12+ diverse-origin STUN `classify_cgnat_allocation()` on both
     Windows native (`10.0.0.100`) and remote (`10.0.0.219`), reset VPS stats, coordinate
     synchronized `T_punch` via VPS signaling (zero data relay, < 10 KB/s), and concurrently run
     native C `hysteria_udp punch --pool-size 192 --pps 1000 --duration-sec 15`.
  3. `test2` (Direction ② + native ctypes accel): Real cross-network ZeroTier `50M` request over
     `~20M` link (45s, `initial=10M, max=1000M`, NO 20M hint, `5.0M/80%` + `10%` base loss +
     `t=12s` forced blackhole `8s`) — identical scenario to Phase 4 `p4_test1`, plus extracting
     `STARTUP` peak `wire_budget_mbps` / `offered_mbps` and `native_accel_active`.
  4. `test3` (Direction ①): Pure C `hysteria_udp dataplane-bench` on remote 8-core `10.0.0.219`
     (`30ms` RTT, `5.0M/80%` blocking, `55 Mbps`, `K=20, S=3, cap=3.95M, 15s, RS(12,4)`) at
     `--base-loss 0.05` and `--base-loss 0.10`.
  5. `test4` (Hygiene audit): Clean up remote/local test processes, verify real Sunshine is still
     `SUNSHINE_SERVER_FREE`, and confirm VPS `data_relay_bytes == 0` (< 10 KB/s).

Safety rules:
- Zero hardcoded passwords: reads `NODE_PW` (and optional `VPS_PW` if provided) strictly from `os.environ`.
- Never modifies `C:\\Program Files\\Sunshine\\config\\*` or Windows Firewall rules.
- Uses WSL2 `Ubuntu-24.04` `python3` + `pty.fork()` for SSH/SCP to `<NODE_USER>@10.0.0.219`.
- Uses native Windows `python` for local processes.
- Bypasses Windows WPAD proxy via `http.client.HTTPConnection` directly.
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
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
NATIVE_DIR = REPO_ROOT / "native"
RESULTS_DIR = REPO_ROOT / "results" / "p5"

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


def vps_sync_direct(sig_url: str, samples: int = 3) -> Tuple[float, float]:
    best_rtt = float("inf")
    best_offset = 0.0
    for _ in range(max(1, samples)):
        t1 = time.time() * 1000.0
        st, data = http_json(f"{sig_url.rstrip('/')}/sync", method="GET", timeout=8.0)
        t4 = time.time() * 1000.0
        if st == 200 and "server_ms" in data:
            rtt = max(0.0, t4 - t1)
            srv_ms = float(data["server_ms"])
            if rtt < best_rtt:
                best_rtt = rtt
                best_offset = srv_ms - ((t1 + t4) * 0.5)
    return best_offset, best_rtt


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
    for key in ("NODE_PW", "VPS_PW"):
        if os.environ.get(key) and key not in parts:
            parts.append(key)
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
        "pkill -f 'hysterianet\\.(sunshine_bridge|moonlight_consumer|zt_mesh|mock_sunshine|engine|nat4_punch)' 2>/dev/null || true; "
        "pkill -f 'native/build/hysteria_udp' 2>/dev/null || true; "
        "sleep 0.5; "
        "pkill -9 -f 'hysterianet\\.(sunshine_bridge|moonlight_consumer|zt_mesh|mock_sunshine|engine|nat4_punch)' 2>/dev/null || true; "
        "pkill -9 -f 'native/build/hysteria_udp' 2>/dev/null || true; "
        "echo CLEANUP_DONE"
    )
    _, out = ssh_run(cmd, timeout=20.0, host=host)
    return out


def _cleanup_local() -> str:
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/IM", "hysteria_udp.exe"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    return "LOCAL_CLEANUP_DONE"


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


def _extract_json_obj(text: str) -> Dict[str, Any]:
    s = text.find("{")
    e = text.rfind("}")
    if s >= 0 and e > s:
        try:
            return json.loads(text[s:e + 1])
        except Exception as exc:
            return {"error": f"json decode failed: {exc}", "raw": text[:600]}
    return {"error": "no json found", "raw": text[:600]}


# ---------------------------------------------------------------------------
# Step 1: Deploy & Native C11 Build on Remote 10.0.0.219
# ---------------------------------------------------------------------------

def deploy_remote(host: str = DEFAULT_REMOTE_HOST, remote_dir: str = DEFAULT_REMOTE_DIR) -> Dict[str, Any]:
    print(f"\n================ P5 DEPLOY: {host}:{remote_dir} ================", flush=True)
    rc, out = ssh_run(
        f"mkdir -p {remote_dir}/src/hysterianet {remote_dir}/native {remote_dir}/results/p5",
        timeout=30.0,
        host=host,
    )
    if rc != 0:
        raise RuntimeError(f"Remote mkdir failed: {out}")

    py_files = sorted((SRC_DIR / "hysterianet").glob("*.py"))
    print(f"[deploy] Uploading {len(py_files)} python modules...", flush=True)
    rc, out = scp_upload(py_files, f"{remote_dir}/src/hysterianet", timeout=90.0, host=host)
    if rc != 0:
        raise RuntimeError(f"SCP upload src/hysterianet failed (rc={rc}): {out}")

    native_files = [
        p for p in sorted(NATIVE_DIR.iterdir())
        if p.is_file() and p.suffix in (".c", ".h", ".py")
    ]
    print(f"[deploy] Uploading {len(native_files)} native files: {[f.name for f in native_files]}", flush=True)
    rc, out = scp_upload(native_files, f"{remote_dir}/native", timeout=90.0, host=host)
    if rc != 0:
        raise RuntimeError(f"SCP upload native/ failed (rc={rc}): {out}")

    print("[deploy] Compiling native C11 targets on remote (python3 native/build.py)...", flush=True)
    rc, build_out = ssh_run(
        f"cd {remote_dir} && gcc --version | head -n 1 && python3 native/build.py && ls -lh native/build/",
        timeout=90.0,
        host=host,
    )
    print(f"[deploy] Build output:\n{build_out}", flush=True)
    if rc != 0:
        raise RuntimeError(f"Remote native build failed (rc={rc}): {build_out}")

    rc, check_out = ssh_run(
        f"cd {remote_dir} && PYTHONPATH={remote_dir}/src python3 -c "
        "\"import json, sys; from hysterianet import native_accel, bandwidth_adapt, nat4_punch, fec, pacer; "
        "print(json.dumps({'python': sys.version.split()[0], 'native_available': native_accel.is_available(), "
        "'lib_path': native_accel.library_path(), 'udp_bin': native_accel.find_native_udp_binary()}))\"",
        timeout=30.0,
        host=host,
    )
    print(f"[deploy] Remote check: {check_out}", flush=True)
    if rc != 0:
        raise RuntimeError(f"Remote native_accel check failed: {check_out}")
    info = _extract_json_obj(check_out)
    if not info.get("native_available"):
        raise RuntimeError(f"Remote native_accel.is_available() is False: {info}")
    if not info.get("udp_bin"):
        raise RuntimeError(f"Remote hysteria_udp binary not found: {info}")
    return info


# ---------------------------------------------------------------------------
# Step 2: Test 1 — 12+ STUN CGNAT Forensics + Native C 192-Socket 1,000 pps Punch
# ---------------------------------------------------------------------------

def _pick_compact_ports(ports: List[int], limit: int) -> List[int]:
    out: List[int] = []
    seen: set[int] = set()
    for p in ports:
        pi = int(p)
        if 1024 <= pi <= 65535 and pi not in seen:
            seen.add(pi)
            out.append(pi)
            if len(out) >= limit:
                break
    return out


def _vps_register_compact(sig_url: str, room: str, peer_id: str, cgnat: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
    pub_ips = cgnat.get("pub_ips") or []
    pub_ip = str(pub_ips[0]) if pub_ips else ""
    mapped_all = [
        int(m["pub_port"])
        for m in (cgnat.get("seq_socket_mappings") or []) + (cgnat.get("same_socket_mappings") or [])
        if m.get("ok") and m.get("pub_port")
    ]
    mapped = _pick_compact_ports(mapped_all, 16)
    cands = _pick_compact_ports(cgnat.get("predicted_targets") or mapped, 48)
    body = {
        "room": room,
        "peer_id": peer_id,
        "nat_type": str(cgnat.get("allocation_pattern") or "UNKNOWN"),
        "pub_ip": pub_ip,
        "mapped_ports": mapped,
        "stride": int(cgnat.get("stride") or 0),
        "candidates": cands,
        "ts_ms": int(time.time() * 1000),
    }
    return http_json(f"{sig_url.rstrip('/')}/register", method="POST", body=body, timeout=10.0)


def _vps_punch_signal(sig_url: str, room: str, peer_id: str, rtt_ms: float, window: int = 64) -> Tuple[int, Dict[str, Any]]:
    return http_json(
        f"{sig_url.rstrip('/')}/punch",
        method="POST",
        body={
            "room": room,
            "peer_id": peer_id,
            "rtt_ms": round(rtt_ms, 2),
            "window": int(window),
            "mode": "p5_native_c_192",
        },
        timeout=10.0,
    )


def run_p5_test1(
    sig_url: str,
    remote_host: str,
    remote_dir: str,
    pool_size: int = 192,
    pps: int = 1000,
    duration_sec: float = 15.0,
) -> Dict[str, Any]:
    print(
        f"\n================ P5-TEST 1: 12+ STUN CGNAT Forensics + Native C Punch "
        f"(pool={pool_size}, pps={pps}, dur={duration_sec}s) ================",
        flush=True,
    )
    cleanup_remote(remote_host)
    _cleanup_local()

    # 1. Run classify_cgnat_allocation() concurrently on Windows and remote node
    rem_cgnat_out = f"{remote_dir}/results/p5/p5_t1_cgnat_node.json"
    rem_cgnat_cmd = (
        f"PYTHONPATH={remote_dir}/src python3 -c "
        "\"import json, pathlib; from hysterianet.nat4_punch import classify_cgnat_allocation; "
        "res = classify_cgnat_allocation(seq_sockets=8, timeout_sec=1.0); "
        f"pathlib.Path('{rem_cgnat_out}').write_text(json.dumps(res, ensure_ascii=False, indent=2)); "
        "print('CGNAT_NODE_DONE')\""
    )
    with tempfile.TemporaryDirectory() as td:
        local_cgnat_script = (
            "import json, pathlib; from hysterianet.nat4_punch import classify_cgnat_allocation; "
            "res = classify_cgnat_allocation(seq_sockets=8, timeout_sec=1.0); "
            f"pathlib.Path(r'{RESULTS_DIR / 'p5_t1_cgnat_win.json'}').write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding='utf-8'); "
            "print('CGNAT_WIN_DONE')"
        )
        p_rem_cgnat = ssh_popen(rem_cgnat_cmd, timeout=60.0, host=remote_host)
        p_win_cgnat = subprocess.Popen(
            [sys.executable, "-u", "-c", local_cgnat_script],
            env=_local_py_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        win_out, win_err = p_win_cgnat.communicate(timeout=45.0)
        rem_out, rem_err = p_rem_cgnat.communicate(timeout=60.0)
        print(f"[p5_t1] cgnat win rc={p_win_cgnat.returncode} {win_out.strip() or win_err.strip()}", flush=True)
        print(f"[p5_t1] cgnat node rc={p_rem_cgnat.returncode} {rem_out.strip()[-120:] or rem_err.strip()[-120:]}", flush=True)

        win_cgnat_path = RESULTS_DIR / "p5_t1_cgnat_win.json"
        cgnat_win = json.loads(win_cgnat_path.read_text(encoding="utf-8")) if win_cgnat_path.is_file() else {"error": "missing win cgnat"}
        cgnat_node = fetch_remote_json(rem_cgnat_out, host=remote_host)
        save_json(RESULTS_DIR / "p5_t1_cgnat_node.json", cgnat_node)

        print(
            f"[p5_t1] WIN CGNAT: pattern={cgnat_win.get('allocation_pattern')} buckets={cgnat_win.get('bucket_count')} "
            f"reachable={cgnat_win.get('reachable_stun_count')}/{cgnat_win.get('distinct_stun_ips')} "
            f"pub_ips={cgnat_win.get('pub_ips')} mode={cgnat_win.get('seq_allocation_mode')}",
            flush=True,
        )
        print(
            f"[p5_t1] NODE CGNAT: pattern={cgnat_node.get('allocation_pattern')} buckets={cgnat_node.get('bucket_count')} "
            f"reachable={cgnat_node.get('reachable_stun_count')}/{cgnat_node.get('distinct_stun_ips')} "
            f"pub_ips={cgnat_node.get('pub_ips')} mode={cgnat_node.get('seq_allocation_mode')}",
            flush=True,
        )

        # 2. Reset VPS stats & coordinate synchronized T_punch via VPS signaling
        vps_reset_stats(sig_url, keep_rooms=False)
        room = f"p5-nat4-{int(time.time())}"
        token_hex = f"{zlib.crc32(room.encode('utf-8')) & 0xFFFFFFFF:08x}"

        win_off_ms, win_vps_rtt = vps_sync_direct(sig_url, samples=3)
        rc_sync, rem_sync_txt = ssh_run(
            f"PYTHONPATH={remote_dir}/src python3 -c "
            f"\"import json; from hysterianet.nat4_punch import SignalingClient; "
            f"o, r = SignalingClient('{sig_url}').sync(samples=3); print(json.dumps({{'offset_ms': o, 'rtt_ms': r}}))\"",
            timeout=25.0,
            host=remote_host,
        )
        rem_sync = _extract_json_obj(rem_sync_txt) if rc_sync == 0 else {"offset_ms": 0.0, "rtt_ms": 50.0}
        node_off_ms = float(rem_sync.get("offset_ms", 0.0))
        node_vps_rtt = float(rem_sync.get("rtt_ms", 50.0))

        reg_w_st, reg_w = _vps_register_compact(sig_url, room, "win", cgnat_win)
        reg_n_st, reg_n = _vps_register_compact(sig_url, room, "node", cgnat_node)
        pun_w_st, pun_w = _vps_punch_signal(sig_url, room, "win", win_vps_rtt, window=64)
        pun_n_st, pun_n = _vps_punch_signal(sig_url, room, "node", node_vps_rtt, window=64)

        win_pub_ip = str((cgnat_win.get("pub_ips") or [""])[0])
        node_pub_ip = str((cgnat_node.get("pub_ips") or [""])[0])

        # Target lists built from peer's STUN-predicted interleaved clusters
        win_targets = _pick_compact_ports(cgnat_node.get("predicted_targets") or [], 192)
        node_targets = _pick_compact_ports(cgnat_win.get("predicted_targets") or [], 192)
        if not win_targets:
            win_targets = list(range(18000, 18064))
        if not node_targets:
            node_targets = list(range(50000, 50064))

        lead_ms = 5500
        server_start_ms = int(round(time.time() * 1000.0 + win_off_ms + lead_ms))
        win_start_ms = int(round(server_start_ms - win_off_ms))
        node_start_ms = int(round(server_start_ms - node_off_ms))

        # 3. Concurrently launch native C hysteria_udp punch on BOTH hosts
        from hysterianet.native_accel import find_native_udp_binary
        local_udp_bin = find_native_udp_binary()
        if not local_udp_bin:
            raise RuntimeError("Local native hysteria_udp binary not found. Run native/build.py first.")
        rem_udp_bin = f"{remote_dir}/native/build/hysteria_udp"
        rem_punch_out = f"{remote_dir}/results/p5/p5_t1_punch_node.json"
        win_punch_out = RESULTS_DIR / "p5_t1_punch_win.json"

        node_targets_csv = ",".join(str(p) for p in node_targets)
        win_targets_csv = ",".join(str(p) for p in win_targets)

        rem_punch_cmd = (
            f"rm -f {rem_punch_out}; "
            f"{rem_udp_bin} punch "
            f"--peer-ip {win_pub_ip} "
            f"--targets {node_targets_csv} "
            f"--pool-size {pool_size} "
            f"--pps {pps} "
            f"--duration-sec {duration_sec} "
            f"--start-at-ms {node_start_ms} "
            f"--token {token_hex} "
            f"--bind-ip 0.0.0.0 "
            f"--output {rem_punch_out}"
        )
        win_punch_cmd = [
            local_udp_bin,
            "punch",
            "--peer-ip", node_pub_ip,
            "--targets", win_targets_csv,
            "--pool-size", str(pool_size),
            "--pps", str(pps),
            "--duration-sec", str(duration_sec),
            "--start-at-ms", str(win_start_ms),
            "--token", token_hex,
            "--bind-ip", "0.0.0.0",
            "--output", str(win_punch_out),
        ]

        print(
            f"[p5_t1] Launching synchronized native C punch (room={room}, token={token_hex}, "
            f"lead={lead_ms}ms, win->{node_pub_ip} [{len(win_targets)} tgts], "
            f"node->{win_pub_ip} [{len(node_targets)} tgts])...",
            flush=True,
        )
        if not win_pub_ip or not node_pub_ip:
            raise RuntimeError(f"Missing public IP from STUN: win={win_pub_ip!r}, node={node_pub_ip!r}")

        proc_timeout = duration_sec + lead_ms / 1000.0 + 35.0
        p_rem = ssh_popen(rem_punch_cmd, timeout=proc_timeout, host=remote_host)
        p_win = subprocess.Popen(
            win_punch_cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        win_p_out, win_p_err = p_win.communicate(timeout=proc_timeout)
        rem_p_out, rem_p_err = p_rem.communicate(timeout=proc_timeout + 10.0)
        print(f"[p5_t1] win punch rc={p_win.returncode} | node punch rc={p_rem.returncode}", flush=True)

        punch_win = (
            json.loads(win_punch_out.read_text(encoding="utf-8"))
            if win_punch_out.is_file()
            else {"punched": False, "error": "missing win punch json", "stdout": win_p_out[-400:], "stderr": win_p_err[-400:]}
        )
        punch_node = fetch_remote_json(rem_punch_out, host=remote_host)
        if "error" in punch_node and rem_p_out:
            punch_node["ssh_tail"] = rem_p_out[-400:]
        save_json(RESULTS_DIR / "p5_t1_punch_node.json", punch_node)

        vps_stats = vps_get_stats(sig_url)
        vps_body = vps_stats.get("body") or {}
        save_json(RESULTS_DIR / "p5_t1_vps_stats.json", vps_stats)

        coord_meta = {
            "room": room,
            "token": token_hex,
            "server_start_ms": server_start_ms,
            "win_offset_ms": round(win_off_ms, 2),
            "node_offset_ms": round(node_off_ms, 2),
            "win_vps_rtt_ms": round(win_vps_rtt, 2),
            "node_vps_rtt_ms": round(node_vps_rtt, 2),
            "vps_reg_win_http": reg_w_st,
            "vps_reg_node_http": reg_n_st,
            "vps_punch_win_http": pun_w_st,
            "vps_punch_node_http": pun_n_st,
            "win_peer_ip": node_pub_ip,
            "node_peer_ip": win_pub_ip,
            "win_targets_count": len(win_targets),
            "node_targets_count": len(node_targets),
            "win_targets_preview": win_targets[:24],
            "node_targets_preview": node_targets[:24],
            "punched_either": bool(punch_win.get("punched") or punch_node.get("punched")),
            "vps_data_relay_bytes": vps_body.get("data_relay_bytes"),
            "vps_peak_1s_bps": vps_body.get("peak_1s_bps"),
        }
        save_json(RESULTS_DIR / "p5_t1_coord.json", coord_meta)

        print(
            f"[p5_t1] SUMMARY: win_punched={punch_win.get('punched')} (pps={punch_win.get('actual_pps')}, sent={punch_win.get('packets_sent')}, rtt={punch_win.get('rtt_ms')}ms) | "
            f"node_punched={punch_node.get('punched')} (pps={punch_node.get('actual_pps')}, sent={punch_node.get('packets_sent')}, rtt={punch_node.get('rtt_ms')}ms) | "
            f"vps_relay={vps_body.get('data_relay_bytes')} vps_peak={vps_body.get('peak_1s_bps')} B/s",
            flush=True,
        )
        return coord_meta


# ---------------------------------------------------------------------------
# Step 3: Test 2 — Cross-ZT 50M over ~20M (STARTUP cap + native ctypes accel)
# ---------------------------------------------------------------------------

def _summarize_startup_trace(trace: List[Dict[str, Any]]) -> Dict[str, Any]:
    startup_pts = [pt for pt in trace if str(pt.get("phase")) == "STARTUP"]
    return {
        "trace_total_points": len(trace),
        "startup_trace_points": len(startup_pts),
        "startup_peak_wire_budget_mbps": round(
            max((float(pt.get("wire_budget_mbps") or 0.0) for pt in startup_pts), default=0.0), 3
        ),
        "startup_peak_c_est_mbps": round(
            max((float(pt.get("c_est_mbps") or 0.0) for pt in startup_pts), default=0.0), 3
        ),
        "startup_peak_offered_mbps": round(
            max((float(pt.get("offered_mbps") or 0.0) for pt in startup_pts), default=0.0), 3
        ),
        "overall_peak_wire_budget_mbps": round(
            max((float(pt.get("wire_budget_mbps") or 0.0) for pt in trace), default=0.0), 3
        ),
        "overall_peak_offered_mbps": round(
            max((float(pt.get("offered_mbps") or 0.0) for pt in trace), default=0.0), 3
        ),
    }


def run_p5_test2(
    sig_url: str,
    remote_host: str,
    remote_dir: str,
    duration_sec: float = 45.0,
) -> Dict[str, Any]:
    print(
        f"\n================ P5-TEST 2: Cross-ZT 50M Request on ~20M Link "
        f"(STARTUP Cap + Native Accel, {duration_sec}s) ================",
        flush=True,
    )
    cleanup_remote(remote_host)
    vps_reset_stats(sig_url, keep_rooms=False)

    # Probe native_accel status on both sides
    from hysterianet import native_accel as _local_na
    local_na_info = {
        "available": _local_na.is_available(),
        "lib_path": _local_na.library_path(),
    }
    _, rem_na_txt = ssh_run(
        f"cd {remote_dir} && PYTHONPATH={remote_dir}/src python3 -c "
        "\"import json; from hysterianet import native_accel as na; "
        "print(json.dumps({'available': na.is_available(), 'lib_path': na.library_path()}))\"",
        timeout=20.0,
        host=remote_host,
    )
    remote_na_info = _extract_json_obj(rem_na_txt)
    print(f"[p5_t2] native_accel local={local_na_info} remote={remote_na_info}", flush=True)

    room = "zt-mesh-p5-test2"
    ms_http, ms_https, ms_rtsp = 49989, 49984, 49010
    ms_vid, ms_aud, ms_ctl = 49998, 50000, 49999
    cb_http, cb_https, cb_rtsp = 57989, 57984, 58010
    cb_vid, cb_aud, cb_ctl = 57998, 58000, 57999
    cons_vid, cons_aud, cons_ctl = 58998, 59000, 58999

    client_bridge_proc: Optional[subprocess.Popen] = None
    with tempfile.TemporaryDirectory() as td:
        cb_out = Path(td) / "p5_t2_client_bridge.json"
        cons_out = Path(td) / "p5_t2_consumer.json"
        try:
            rem_mock_out = f"{remote_dir}/results/p5/p5_t2_mock_sunshine.json"
            rem_host_out = f"{remote_dir}/results/p5/p5_t2_host_bridge.json"
            mock_dur = duration_sec + 35.0

            # 1. Start mock_sunshine requesting 50.0 Mbps
            rem_mock_cmd = (
                f"rm -f {rem_mock_out} /tmp/hn_p5_t2_mock.log; "
                f"PYTHONPATH={remote_dir}/src nohup python3 -u -m hysterianet.mock_sunshine "
                f"--bind-ip 127.0.0.1 --http-port {ms_http} --https-port {ms_https} --rtsp-port {ms_rtsp} "
                f"--video-port {ms_vid} --audio-port {ms_aud} --control-port {ms_ctl} "
                f"--auto-pin 1234 --bitrate-mbps 50.0 --fps 60 --packetsize 1200 --gop-frames 60 "
                f"--hostname MockSunshine-P5-ZT --duration-sec {mock_dur} "
                f"--output {rem_mock_out} > /tmp/hn_p5_t2_mock.log 2>&1 < /dev/null & echo $!"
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
                _, log = ssh_run("cat /tmp/hn_p5_t2_mock.log", timeout=10.0, host=remote_host)
                raise RuntimeError(f"Remote mock_sunshine failed:\n{log}")
            print("[p5_t2] Remote mock_sunshine ready @ 50.0 Mbps initial", flush=True)

            # 2. Start SunshineHostBridge (exact p4_test1 parameters, NO 20M hint)
            rem_host_cmd = (
                f"rm -f {rem_host_out} /tmp/hn_p5_t2_hb.log; "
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
                f"> /tmp/hn_p5_t2_hb.log 2>&1 < /dev/null & echo $!"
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
                _, log = ssh_run("cat /tmp/hn_p5_t2_hb.log", timeout=10.0, host=remote_host)
                raise RuntimeError(f"Remote SunshineHostBridge failed:\n{log}")
            print("[p5_t2] Remote SunshineHostBridge ready (initial=10M, max=1000M, NO 20M hint)", flush=True)

            # 3. Start local Windows MoonlightClientBridge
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
            print(f"[p5_t2] Local MoonlightClientBridge ready (auto-discovered {cb_st.get('host_zt_ip')})", flush=True)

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
                "--state-dir", str(Path(td) / "ml_state_p5_t2"),
                "--pin", "1234",
                "--bitrate-kbps", "50000",
                "--fps", "60",
                "--packet-size", "1200",
                "--duration", str(duration_sec),
                "--mesh-api-url", "http://127.0.0.1:35998",
                "--output", str(cons_out),
            ]
            print(f"[p5_t2] Running moonlight_consumer ({duration_sec}s, 50M requested over ZT)...", flush=True)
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
            print(f"[p5_t2] consumer rc={cons_proc.returncode}", flush=True)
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

            # 5. Graceful stop so client_bridge syncs host_stats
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

            trace = host_stats.get("bw_adapt_trace") or []
            startup_metrics = _summarize_startup_trace(trace)
            vm = cons_json.get("video_metrics") or {}
            dl = (host_stats.get("bw_adapt") or {}).get("downlink") or {}
            vps_body = vps_stats.get("body") or {}

            summary = {
                "ok": cons_json.get("ok"),
                "native_accel_active": bool(local_na_info.get("available") and remote_na_info.get("available")),
                "native_accel_local": local_na_info,
                "native_accel_remote": remote_na_info,
                "startup_metrics": startup_metrics,
                "video_bitrate_mbps": vm.get("video_bitrate_mbps"),
                "complete_frames": vm.get("complete_frames"),
                "frame_index_span": vm.get("frame_index_span"),
                "frame_completion_pct": vm.get("frame_completion_pct"),
                "idr_frames_complete": vm.get("idr_frames_complete"),
                "idr_frames_seen": vm.get("idr_frames_seen"),
                "idr_completion_pct": vm.get("idr_completion_pct"),
                "rtp_loss_pct": vm.get("rtp_loss_pct"),
                "c_est_mbps": dl.get("c_est_mbps"),
                "wire_budget_mbps": dl.get("wire_budget_mbps"),
                "mock_final_bitrate_mbps": mock_stats.get("bitrate_target_mbps"),
                "current_fec": host_stats.get("current_fec"),
                "fec_gated_events": host_stats.get("fec_gated_events"),
                "max_single_tuple_mbps": host_stats.get("max_single_tuple_mbps"),
                "trips": host_stats.get("trips"),
                "proactive_hops": host_stats.get("proactive_hops"),
                "failover_switches": host_stats.get("failover_switches"),
                "correlated_congestion_events": host_stats.get("correlated_congestion_events"),
                "suppressed_failovers": host_stats.get("suppressed_failovers"),
                "rtt_p50_ms": host_stats.get("rtt_p50_ms"),
                "rtt_p95_ms": host_stats.get("rtt_p95_ms"),
                "rtt_p99_ms": host_stats.get("rtt_p99_ms"),
                "client_host_stats_ok": client_stats.get("host_stats") is not None,
                "vps_data_relay_bytes": vps_body.get("data_relay_bytes"),
                "vps_peak_1s_bps": vps_body.get("peak_1s_bps"),
            }

            save_json(RESULTS_DIR / "p5_t2_consumer.json", cons_json)
            save_json(RESULTS_DIR / "p5_t2_host_bridge.json", host_stats)
            save_json(RESULTS_DIR / "p5_t2_client_bridge.json", client_stats)
            save_json(RESULTS_DIR / "p5_t2_mock_sunshine.json", mock_stats)
            save_json(RESULTS_DIR / "p5_t2_vps_stats.json", vps_stats)
            save_json(RESULTS_DIR / "p5_t2_summary.json", summary)

            print(
                f"[p5_t2] SUMMARY: ok={summary['ok']} native_accel={summary['native_accel_active']} "
                f"startup_peak_budget={startup_metrics['startup_peak_wire_budget_mbps']}M "
                f"startup_peak_offered={startup_metrics['startup_peak_offered_mbps']}M "
                f"bitrate={summary['video_bitrate_mbps']}M "
                f"frames={summary['complete_frames']}/{summary['frame_index_span']} ({summary['frame_completion_pct']}%) "
                f"IDR={summary['idr_frames_complete']}/{summary['idr_frames_seen']} ({summary['idr_completion_pct']}%) "
                f"rtp_loss={summary['rtp_loss_pct']}% "
                f"c_est={summary['c_est_mbps']}M trips={summary['trips']} "
                f"failovers={summary['failover_switches']} "
                f"rtt_p50={summary['rtt_p50_ms']}ms vps_relay={summary['vps_data_relay_bytes']}",
                flush=True,
            )
            return summary
        finally:
            try:
                http_json("http://127.0.0.1:39102/stop", method="POST", timeout=2.0)
            except Exception:
                pass
            _stop_proc(client_bridge_proc)
            _remote_curl_json(remote_host, 39101, "/stop", method="POST")
            cleanup_remote(remote_host)


# ---------------------------------------------------------------------------
# Step 4: Test 3 — Pure C `hysteria_udp dataplane-bench` (55 Mbps, 30ms RTT)
# ---------------------------------------------------------------------------

def _run_one_native_bench(
    remote_host: str,
    remote_dir: str,
    base_loss: float,
    out_name: str,
    duration_sec: float = 15.0,
) -> Dict[str, Any]:
    rem_bin = f"{remote_dir}/native/build/hysteria_udp"
    rem_out = f"{remote_dir}/results/p5/{out_name}"
    cmd = (
        f"rm -f {rem_out}; "
        f"{rem_bin} dataplane-bench --mode loopback "
        f"--target-mbps 55 --k-active 20 --s-warm 3 --per-tuple-cap 3.95 "
        f"--block-threshold-mbps 5.0 --blocked-drop-rate 0.80 "
        f"--base-loss {base_loss:.2f} --extra-owd-ms 15 "
        f"--duration-sec {duration_sec:.1f} --fec-k 12 --fec-m 4 "
        f"--output {rem_out}"
    )
    print(f"[p5_t3] Running {out_name} (base_loss={base_loss:.2f}, dur={duration_sec:.1f}s)...", flush=True)
    rc, out = ssh_run(cmd, timeout=duration_sec + 45.0, host=remote_host)
    if rc != 0:
        print(f"[p5_t3] WARNING rc={rc} out={out[-400:]}", flush=True)
    data = fetch_remote_json(rem_out, host=remote_host)
    save_json(RESULTS_DIR / out_name, data)
    print(
        f"[p5_t3] {out_name}: ok={data.get('ok')} goodput={data.get('net_goodput_mbps')}M "
        f"wire={data.get('wire_mbps')}M max_tuple={data.get('max_single_tuple_mbps')}M "
        f"trips={data.get('trips')} loss={data.get('pre_fec_loss_pct')}%->{data.get('post_fec_loss_pct')}% "
        f"rtt_p50/p95/p99={data.get('rtt_p50_ms')}/{data.get('rtt_p95_ms')}/{data.get('rtt_p99_ms')}ms",
        flush=True,
    )
    return data


def run_p5_test3(
    remote_host: str,
    remote_dir: str,
    duration_sec: float = 15.0,
) -> Dict[str, Any]:
    print(
        f"\n================ P5-TEST 3: Pure C `hysteria_udp dataplane-bench` on {remote_host} "
        f"(55M, 30ms RTT, 5M/80%, {duration_sec}s) ================",
        flush=True,
    )
    r5 = _run_one_native_bench(remote_host, remote_dir, 0.05, "p5_t3_native_50m_loss5.json", duration_sec=duration_sec)
    r10 = _run_one_native_bench(remote_host, remote_dir, 0.10, "p5_t3_native_50m_loss10.json", duration_sec=duration_sec)
    return {"loss5": r5, "loss10": r10}


# ---------------------------------------------------------------------------
# Step 5: Test 4 — Cleanup & Hygiene Audit
# ---------------------------------------------------------------------------

def run_p5_test4(sig_url: str, remote_host: str) -> Dict[str, Any]:
    print("\n================ P5-TEST 4: Cleanup & Hygiene Audit ================", flush=True)
    cleanup_out = cleanup_remote(remote_host)
    local_cleanup = _cleanup_local()
    _, rem_ps = ssh_run(
        "ps aux | grep -E 'hysterianet|hysteria_udp|moonlight_consumer|sunshine_bridge|zt_mesh|mock_sunshine|zerotier-one|hysteria' | grep -v grep || true",
        timeout=20.0,
        host=remote_host,
    )
    _, zt_info = ssh_run(
        "zerotier-cli info 2>&1 || true; zerotier-cli listnetworks 2>&1 || true",
        timeout=20.0,
        host=remote_host,
    )
    real_ss = _real_sunshine_state()
    vps_stats = vps_get_stats(sig_url)
    vps_body = vps_stats.get("body") or {}
    hygiene = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "remote_cleanup": cleanup_out,
        "local_cleanup": local_cleanup,
        "remote_ps": rem_ps,
        "remote_zerotier": zt_info,
        "real_sunshine_after": real_ss,
        "vps_stats_final": vps_stats,
        "real_sunshine_free": real_ss.get("state") == "SUNSHINE_SERVER_FREE" and real_ss.get("currentgame") == "0",
        "vps_zero_relay": vps_body.get("data_relay_bytes") == 0,
        "vps_under_10kbs": float(vps_body.get("peak_1s_bps") or 0.0) < 10240.0,
    }
    save_json(RESULTS_DIR / "p5_t4_hygiene.json", hygiene)
    print(
        f"[p5_t4] real_sunshine_free={hygiene['real_sunshine_free']} state={real_ss.get('state')} "
        f"vps_zero_relay={hygiene['vps_zero_relay']} vps_peak={vps_body.get('peak_1s_bps')} B/s",
        flush=True,
    )
    return hygiene


def main() -> int:
    p = argparse.ArgumentParser(description="Phase 5 native C11 + STARTUP cap + 12-STUN NAT4 benchmark runner")
    p.add_argument("--sig-url", default=DEFAULT_SIG_URL)
    p.add_argument("--remote-host", default=DEFAULT_REMOTE_HOST)
    p.add_argument("--remote-dir", default=DEFAULT_REMOTE_DIR)
    p.add_argument("--only", choices=("deploy", "test1", "test2", "test3", "test4", "all"), default="all")
    p.add_argument("--t1-pool", type=int, default=192)
    p.add_argument("--t1-pps", type=int, default=1000)
    p.add_argument("--dur-t1", type=float, default=15.0)
    p.add_argument("--dur-t2", type=float, default=45.0)
    p.add_argument("--dur-t3", type=float, default=15.0)
    args = p.parse_args()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    before_ss = _real_sunshine_state()
    print(f"[init] Real Sunshine before tests: {before_ss}", flush=True)

    if args.only in ("all", "deploy"):
        deploy_remote(args.remote_host, args.remote_dir)
        if args.only == "deploy":
            return 0

    if args.only in ("all", "test1"):
        run_p5_test1(
            args.sig_url,
            args.remote_host,
            args.remote_dir,
            pool_size=args.t1_pool,
            pps=args.t1_pps,
            duration_sec=args.dur_t1,
        )
        if args.only == "test1":
            return 0

    if args.only in ("all", "test2"):
        run_p5_test2(args.sig_url, args.remote_host, args.remote_dir, duration_sec=args.dur_t2)
        if args.only == "test2":
            return 0

    if args.only in ("all", "test3"):
        run_p5_test3(args.remote_host, args.remote_dir, duration_sec=args.dur_t3)
        if args.only == "test3":
            return 0

    if args.only in ("all", "test4"):
        run_p5_test4(args.sig_url, args.remote_host)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
