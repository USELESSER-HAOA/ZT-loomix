"""Phase 6 end-to-end benchmark orchestrator (pure C11 hysteria_bridge + anchored 256x2000pps NAT4 punch + VM readiness).

Tests executed (raw JSON saved to results/p6/):
  1. `deploy`: Upload latest `src/hysterianet/*.py` and `native/` to `<NODE_USER>@10.0.0.219:<USER_HOME>/hysterianet/`,
     run `python3 native/build.py` (gcc -O3 -std=c11 -Wall -Wextra -> libhysteria_native.so, hysteria_udp,
     hysteria_bridge), verify **0 compiler warnings**, and confirm all 3 artifacts + `native_accel.is_available()`.
  2. `test1`: Real cross-network NAT4 punch (<CLIENT_PUBLIC_IP> <-> <REMOTE_PUBLIC_IP>) with 12-STUN forensics,
     `build_wide_punch_targets(window_per_cluster=400)` via `--targets-file`, anchored `--pre-stun` on
     real punch sockets (`pool[0..7]`), `pool_size=256`, `pps=2000`, `duration=15s`, synchronized via VPS
     signaling (`data_relay_bytes == 0`, `< 10 KB/s`).
  3. `test2`: Pure C `hysteria_bridge` real cross-network ZeroTier `50M` request over `~20M` link
     (`10.0.0.219 -> 10.0.0.100`, `45s`, `initial=10M, max=1000M, 5.0M/80% + 10% base loss + t=12s 8s blackhole`)
     with automatic `POST /control/bitrate` feedback to `mock_sunshine` and `moonlight_consumer` receiver.
  4. `test3`: Pure C `hysteria_bridge` full Sunshine protocol (5-step PIN + mTLS + RTSP + 60fps RTP)
     `55 Mbps` loopback benchmark on remote 8-core `10.0.0.219` (`30ms` RTT, `5.0M/80%`, `K=20, S=3, cap=3.95M`)
     at `base_loss=0.05` and `base_loss=0.10`.
  5. `test4`: Hygiene cleanup (safe bracket `pkill` pattern so wrapper shell never self-kills), verify zero
     leftover processes on `10.0.0.219`, local real Sunshine `SUNSHINE_SERVER_FREE`, VPS `data_relay_bytes == 0`,
     and read-only check of target VM `http://10.0.0.220:47989/serverinfo` (`hostname=Elysia`) +
     `deploy/deploy_vm_sunshine.py --dry-run`.

Safety rules:
- Zero hardcoded passwords: reads `NODE_PW` (and optional `VPS_PW`) strictly from `os.environ`.
- Never modifies `C:\\Program Files\\Sunshine\\config\\*` or Windows Firewall rules.
- Uses WSL2 `Ubuntu-24.04` `python3` + `pty.fork()` for SSH/SCP to `<NODE_USER>@10.0.0.219`.
- Uses native Windows `python` and `native/build/*.exe` for local processes.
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
RESULTS_DIR = REPO_ROOT / "results" / "p6"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

DEFAULT_SIG_URL = "http://<VPS_PUBLIC_IP>/hysteria-sig"
DEFAULT_REMOTE_HOST = "<NODE_USER>@10.0.0.219"
DEFAULT_REMOTE_DIR = "<USER_HOME>/hysterianet"
DEFAULT_WSL_DISTRO = "Ubuntu-24.04"
WIN_ZT_IP = "10.0.0.100"
REMOTE_ZT_IP = "10.0.0.219"
TARGET_VM_ZT_IP = "10.0.0.220"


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


def find_local_bridge_binary() -> str:
    exe_name = "hysteria_bridge.exe" if sys.platform == "win32" else "hysteria_bridge"
    candidate = NATIVE_DIR / "build" / exe_name
    if candidate.is_file():
        return str(candidate)
    raise RuntimeError(f"Local native bridge binary not found: {candidate}. Run native/build.py first.")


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
    # Bracket trick prevents `pkill -f` from matching its own subshell command line.
    cmd = (
        "pkill -f '[h]ysterianet\\.(sunshine_bridge|moonlight_consumer|zt_mesh|mock_sunshine|engine|nat4_punch)' 2>/dev/null || true; "
        "pkill -f '[n]ative/build/hysteria_udp' 2>/dev/null || true; "
        "pkill -f '[n]ative/build/hysteria_bridge' 2>/dev/null || true; "
        "sleep 0.5; "
        "pkill -9 -f '[h]ysterianet\\.(sunshine_bridge|moonlight_consumer|zt_mesh|mock_sunshine|engine|nat4_punch)' 2>/dev/null || true; "
        "pkill -9 -f '[n]ative/build/hysteria_udp' 2>/dev/null || true; "
        "pkill -9 -f '[n]ative/build/hysteria_bridge' 2>/dev/null || true; "
        "echo CLEANUP_DONE"
    )
    _, out = ssh_run(cmd, timeout=20.0, host=host)
    return out


def _cleanup_local() -> str:
    if sys.platform == "win32":
        for img in ("hysteria_udp.exe", "hysteria_bridge.exe"):
            subprocess.run(
                ["taskkill", "/F", "/IM", img],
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
        time.sleep(0.35)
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


def _probe_serverinfo(ip: str, port: int = 47989, timeout: float = 4.0) -> Dict[str, Any]:
    try:
        st, text = http_get_text(ip, port, "/serverinfo", timeout=timeout)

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
            "LocalIP": _tag("LocalIP"),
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
# Step 1: Deploy & Native C11 Build (3 artifacts, 0 warnings) on 10.0.0.219
# ---------------------------------------------------------------------------

def deploy_remote(host: str = DEFAULT_REMOTE_HOST, remote_dir: str = DEFAULT_REMOTE_DIR) -> Dict[str, Any]:
    print(f"\n================ P6 DEPLOY: {host}:{remote_dir} ================", flush=True)
    rc, out = ssh_run(
        f"mkdir -p {remote_dir}/src/hysterianet {remote_dir}/native {remote_dir}/results/p6",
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

    print("[deploy] Compiling all 3 C11 artifacts on remote (python3 native/build.py)...", flush=True)
    rc, build_out = ssh_run(
        f"cd {remote_dir} && rm -rf native/build && gcc --version | head -n 1 && python3 native/build.py && ls -la native/build/",
        timeout=120.0,
        host=host,
    )
    print(f"[deploy] Build output:\n{build_out}", flush=True)
    if rc != 0:
        raise RuntimeError(f"Remote native build failed (rc={rc}): {build_out}")

    warning_lines = [
        ln.strip() for ln in build_out.splitlines()
        if re.search(r"\bwarning:", ln, re.IGNORECASE)
    ]

    rc, check_out = ssh_run(
        f"cd {remote_dir} && PYTHONPATH={remote_dir}/src python3 -c "
        "\"import json, os, sys; from hysterianet import native_accel; "
        "b = 'native/build'; "
        "arts = {n: (os.path.getsize(os.path.join(b, n)) if os.path.isfile(os.path.join(b, n)) else 0) "
        "for n in ('libhysteria_native.so', 'hysteria_udp', 'hysteria_bridge')}; "
        "print(json.dumps({'python': sys.version.split()[0], 'native_available': native_accel.is_available(), "
        "'lib_path': native_accel.library_path(), 'udp_bin': native_accel.find_native_udp_binary(), 'artifacts': arts}))\"",
        timeout=30.0,
        host=host,
    )
    print(f"[deploy] Remote check: {check_out}", flush=True)
    if rc != 0:
        raise RuntimeError(f"Remote native_accel check failed: {check_out}")
    info = _extract_json_obj(check_out)
    arts = info.get("artifacts") or {}
    for name in ("libhysteria_native.so", "hysteria_udp", "hysteria_bridge"):
        if int(arts.get(name) or 0) <= 0:
            raise RuntimeError(f"Missing remote artifact {name}: {arts}")
    if not info.get("native_available"):
        raise RuntimeError(f"Remote native_accel.is_available() is False: {info}")

    gcc_line = build_out.splitlines()[0].strip() if build_out.splitlines() else ""
    result = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "remote_host": host,
        "remote_dir": remote_dir,
        "gcc_version": gcc_line,
        "warning_count": len(warning_lines),
        "warnings": warning_lines,
        "zero_warnings": len(warning_lines) == 0,
        "check": info,
        "build_output": build_out,
    }
    save_json(RESULTS_DIR / "p6_deploy.json", result)
    print(f"[deploy] Artifacts OK, warning_count={len(warning_lines)} (zero_warnings={result['zero_warnings']})", flush=True)
    return result


# ---------------------------------------------------------------------------
# Step 2: Test 1 — Anchored --pre-stun + 256 Socket 2,000 pps Wide-Window Punch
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


def _vps_punch_signal(sig_url: str, room: str, peer_id: str, rtt_ms: float, window: int = 400) -> Tuple[int, Dict[str, Any]]:
    return http_json(
        f"{sig_url.rstrip('/')}/punch",
        method="POST",
        body={
            "room": room,
            "peer_id": peer_id,
            "rtt_ms": round(rtt_ms, 2),
            "window": int(window),
            "mode": "p6_anchored_c_256x2000",
        },
        timeout=10.0,
    )


def run_p6_test1(
    sig_url: str,
    remote_host: str,
    remote_dir: str,
    pool_size: int = 256,
    pps: int = 2000,
    window_per_cluster: int = 400,
    max_targets: int = 1024,
    duration_sec: float = 15.0,
) -> Dict[str, Any]:
    print(
        f"\n================ P6-TEST 1: Anchored --pre-stun + {pool_size}-Socket {pps} pps "
        f"Wide-Window ({window_per_cluster}/cluster) NAT4 Punch (dur={duration_sec}s) ================",
        flush=True,
    )
    cleanup_remote(remote_host)
    _cleanup_local()

    # 1. Run classify_cgnat_allocation() concurrently on both hosts
    rem_cgnat_out = f"{remote_dir}/results/p6/p6_t1_cgnat_node.json"
    rem_cgnat_cmd = (
        f"mkdir -p {remote_dir}/results/p6; "
        f"PYTHONPATH={remote_dir}/src python3 -c "
        "\"import json, pathlib; from hysterianet.nat4_punch import classify_cgnat_allocation; "
        "res = classify_cgnat_allocation(seq_sockets=8, timeout_sec=1.0); "
        f"pathlib.Path('{rem_cgnat_out}').write_text(json.dumps(res, ensure_ascii=False, indent=2)); "
        "print('CGNAT_NODE_DONE')\""
    )
    local_cgnat_out = RESULTS_DIR / "p6_t1_cgnat_win.json"
    local_cgnat_script = (
        "import json, pathlib; from hysterianet.nat4_punch import classify_cgnat_allocation; "
        "res = classify_cgnat_allocation(seq_sockets=8, timeout_sec=1.0); "
        f"pathlib.Path(r'{local_cgnat_out}').write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding='utf-8'); "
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
    print(f"[p6_t1] cgnat win rc={p_win_cgnat.returncode} {win_out.strip() or win_err.strip()}", flush=True)
    print(f"[p6_t1] cgnat node rc={p_rem_cgnat.returncode} {rem_out.strip()[-120:] or rem_err.strip()[-120:]}", flush=True)

    cgnat_win = json.loads(local_cgnat_out.read_text(encoding="utf-8")) if local_cgnat_out.is_file() else {"error": "missing win cgnat"}
    cgnat_node = fetch_remote_json(rem_cgnat_out, host=remote_host)
    save_json(RESULTS_DIR / "p6_t1_cgnat_node.json", cgnat_node)

    print(
        f"[p6_t1] WIN CGNAT: pattern={cgnat_win.get('allocation_pattern')} buckets={cgnat_win.get('bucket_count')} "
        f"reachable={cgnat_win.get('reachable_stun_count')}/{cgnat_win.get('distinct_stun_ips')} "
        f"pub_ips={cgnat_win.get('pub_ips')} mode={cgnat_win.get('seq_allocation_mode')}",
        flush=True,
    )
    print(
        f"[p6_t1] NODE CGNAT: pattern={cgnat_node.get('allocation_pattern')} buckets={cgnat_node.get('bucket_count')} "
        f"reachable={cgnat_node.get('reachable_stun_count')}/{cgnat_node.get('distinct_stun_ips')} "
        f"pub_ips={cgnat_node.get('pub_ips')} mode={cgnat_node.get('seq_allocation_mode')}",
        flush=True,
    )

    # 2. Build wide targets via build_wide_punch_targets(window_per_cluster=400) & write targets files
    from hysterianet.nat4_punch import (
        build_wide_punch_targets,
        collect_pre_stun_addrs,
        write_targets_file,
    )
    from hysterianet.native_accel import find_native_udp_binary

    win_targets = build_wide_punch_targets(
        cgnat_node, window_per_cluster=window_per_cluster, max_targets=max_targets, birthday_fill=True
    )
    node_targets = build_wide_punch_targets(
        cgnat_win, window_per_cluster=window_per_cluster, max_targets=max_targets, birthday_fill=True
    )
    if not win_targets:
        win_targets = list(range(18000, 18400))
    if not node_targets:
        node_targets = list(range(50000, 50400))

    win_targets_file = RESULTS_DIR / "p6_t1_targets_win.txt"
    node_targets_file = RESULTS_DIR / "p6_t1_targets_node.txt"
    write_targets_file(win_targets, str(win_targets_file))
    write_targets_file(node_targets, str(node_targets_file))

    rem_targets_dir = f"{remote_dir}/results/p6"
    rc_up, up_out = scp_upload([node_targets_file], rem_targets_dir, timeout=30.0, host=remote_host)
    if rc_up != 0:
        raise RuntimeError(f"Failed to upload node targets file: {up_out}")
    rem_targets_file = f"{rem_targets_dir}/{node_targets_file.name}"

    win_pre_stun = collect_pre_stun_addrs(cgnat_win.get("same_socket_mappings"), max_servers=4)
    node_pre_stun = collect_pre_stun_addrs(cgnat_node.get("same_socket_mappings"), max_servers=4)
    if not win_pre_stun:
        win_pre_stun = collect_pre_stun_addrs(None, max_servers=4)
    if not node_pre_stun:
        node_pre_stun = collect_pre_stun_addrs(None, max_servers=4)

    # 3. Reset VPS stats & coordinate synchronized T_punch via VPS signaling
    vps_reset_stats(sig_url, keep_rooms=False)
    room = f"p6-nat4-{int(time.time())}"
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

    reg_w_st, _ = _vps_register_compact(sig_url, room, "win", cgnat_win)
    reg_n_st, _ = _vps_register_compact(sig_url, room, "node", cgnat_node)
    pun_w_st, _ = _vps_punch_signal(sig_url, room, "win", win_vps_rtt, window=window_per_cluster)
    pun_n_st, _ = _vps_punch_signal(sig_url, room, "node", node_vps_rtt, window=window_per_cluster)

    win_pub_ip = str((cgnat_win.get("pub_ips") or [""])[0])
    node_pub_ip = str((cgnat_node.get("pub_ips") or [""])[0])
    if not win_pub_ip or not node_pub_ip:
        raise RuntimeError(f"Missing public IP from STUN: win={win_pub_ip!r}, node={node_pub_ip!r}")

    lead_ms = 6000
    server_start_ms = int(round(time.time() * 1000.0 + win_off_ms + lead_ms))
    win_start_ms = int(round(server_start_ms - win_off_ms))
    node_start_ms = int(round(server_start_ms - node_off_ms))

    # 4. Launch native C hysteria_udp punch concurrently on BOTH hosts with --pre-stun + --targets-file
    local_udp_bin = find_native_udp_binary()
    if not local_udp_bin:
        raise RuntimeError("Local native hysteria_udp binary not found. Run native/build.py first.")
    rem_udp_bin = f"{remote_dir}/native/build/hysteria_udp"
    rem_punch_out = f"{remote_dir}/results/p6/p6_t1_punch_node.json"
    win_punch_out = RESULTS_DIR / "p6_t1_punch_win.json"

    win_pre_stun_arg = ",".join(win_pre_stun)
    node_pre_stun_arg = ",".join(node_pre_stun)

    rem_punch_cmd = (
        f"rm -f {rem_punch_out}; "
        f"{rem_udp_bin} punch "
        f"--peer-ip {win_pub_ip} "
        f"--targets-file {rem_targets_file} "
        f"--pool-size {pool_size} "
        f"--pps {pps} "
        f"--pre-stun {node_pre_stun_arg} "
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
        "--targets-file", str(win_targets_file),
        "--pool-size", str(pool_size),
        "--pps", str(pps),
        "--pre-stun", win_pre_stun_arg,
        "--duration-sec", str(duration_sec),
        "--start-at-ms", str(win_start_ms),
        "--token", token_hex,
        "--bind-ip", "0.0.0.0",
        "--output", str(win_punch_out),
    ]

    print(
        f"[p6_t1] Launching anchored C punch (room={room}, token={token_hex}, pool={pool_size}, pps={pps}, "
        f"win->{node_pub_ip} [{len(win_targets)} tgts, pre_stun={len(win_pre_stun)}], "
        f"node->{win_pub_ip} [{len(node_targets)} tgts, pre_stun={len(node_pre_stun)}])...",
        flush=True,
    )
    proc_timeout = duration_sec + lead_ms / 1000.0 + 40.0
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
    rem_p_out, _ = p_rem.communicate(timeout=proc_timeout + 10.0)
    print(f"[p6_t1] win punch rc={p_win.returncode} | node punch rc={p_rem.returncode}", flush=True)

    punch_win = (
        json.loads(win_punch_out.read_text(encoding="utf-8"))
        if win_punch_out.is_file()
        else {"punched": False, "error": "missing win punch json", "stdout": win_p_out[-400:], "stderr": win_p_err[-400:]}
    )
    punch_node = fetch_remote_json(rem_punch_out, host=remote_host)
    if "error" in punch_node and rem_p_out:
        punch_node["ssh_tail"] = rem_p_out[-400:]
    save_json(RESULTS_DIR / "p6_t1_punch_node.json", punch_node)

    vps_stats = vps_get_stats(sig_url)
    vps_body = vps_stats.get("body") or {}
    save_json(RESULTS_DIR / "p6_t1_vps_stats.json", vps_stats)

    coord_meta = {
        "room": room,
        "token": token_hex,
        "pool_size": pool_size,
        "target_pps": pps,
        "window_per_cluster": window_per_cluster,
        "max_targets": max_targets,
        "duration_sec": duration_sec,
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
        "win_pre_stun": win_pre_stun,
        "node_pre_stun": node_pre_stun,
        "win_anchored_ports": punch_win.get("anchored_ports"),
        "node_anchored_ports": punch_node.get("anchored_ports"),
        "punched_either": bool(punch_win.get("punched") or punch_node.get("punched")),
        "vps_data_relay_bytes": vps_body.get("data_relay_bytes"),
        "vps_peak_1s_bps": vps_body.get("peak_1s_bps"),
        "vps_under_10kbs": float(vps_body.get("peak_1s_bps") or 0.0) < 10240.0,
    }
    save_json(RESULTS_DIR / "p6_t1_coord.json", coord_meta)

    print(
        f"[p6_t1] SUMMARY: win_punched={punch_win.get('punched')} (pps={punch_win.get('actual_pps')}, sent={punch_win.get('packets_sent')}, "
        f"pre_stun={punch_win.get('pre_stun_count')}, rtt={punch_win.get('rtt_ms')}ms) | "
        f"node_punched={punch_node.get('punched')} (pps={punch_node.get('actual_pps')}, sent={punch_node.get('packets_sent')}, "
        f"pre_stun={punch_node.get('pre_stun_count')}, rtt={punch_node.get('rtt_ms')}ms) | "
        f"vps_relay={vps_body.get('data_relay_bytes')} vps_peak={vps_body.get('peak_1s_bps')} B/s",
        flush=True,
    )
    return coord_meta


# ---------------------------------------------------------------------------
# Step 3: Test 2 — Pure C hysteria_bridge Cross-ZT 50M Request on ~20M Link
# ---------------------------------------------------------------------------

def run_p6_test2(
    sig_url: str,
    remote_host: str,
    remote_dir: str,
    duration_sec: float = 45.0,
) -> Dict[str, Any]:
    print(
        f"\n================ P6-TEST 2: Pure C hysteria_bridge Cross-ZT 50M Request on ~20M Link "
        f"({REMOTE_ZT_IP} -> {WIN_ZT_IP}, {duration_sec}s) ================",
        flush=True,
    )
    cleanup_remote(remote_host)
    _cleanup_local()
    vps_reset_stats(sig_url, keep_rooms=False)

    local_bridge_bin = find_local_bridge_binary()
    rem_bridge_bin = f"{remote_dir}/native/build/hysteria_bridge"

    ms_http, ms_https, ms_rtsp = 49989, 49984, 49010
    ms_vid, ms_aud, ms_ctl = 49998, 50000, 49999
    br_http, br_https, br_rtsp, br_ctrl = 37989, 37984, 38010, 36000
    cb_http, cb_https, cb_rtsp = 57989, 57984, 58010
    cb_vid, cb_aud, cb_ctl = 57998, 58000, 57999
    cons_vid, cons_aud, cons_ctl = 58998, 59000, 58999
    h_stats_port, c_stats_port = 39201, 39202

    client_bridge_proc: Optional[subprocess.Popen] = None
    with tempfile.TemporaryDirectory() as td:
        cb_out = Path(td) / "p6_t2_client_bridge.json"
        cons_out = Path(td) / "p6_t2_consumer.json"
        try:
            rem_mock_out = f"{remote_dir}/results/p6/p6_t2_mock_sunshine.json"
            rem_host_out = f"{remote_dir}/results/p6/p6_t2_host_bridge.json"
            mock_dur = duration_sec + 35.0

            # 1. Remote mock_sunshine requesting 50.0 Mbps
            rem_mock_cmd = (
                f"mkdir -p {remote_dir}/results/p6; "
                f"rm -f {rem_mock_out} /tmp/hn_p6_t2_mock.log; "
                f"PYTHONPATH={remote_dir}/src nohup python3 -u -m hysterianet.mock_sunshine "
                f"--bind-ip 127.0.0.1 --http-port {ms_http} --https-port {ms_https} --rtsp-port {ms_rtsp} "
                f"--video-port {ms_vid} --audio-port {ms_aud} --control-port {ms_ctl} "
                f"--auto-pin 1234 --bitrate-mbps 50.0 --fps 60 --packetsize 1200 --gop-frames 60 "
                f"--hostname MockSunshine-P6-ZT --duration-sec {mock_dur} "
                f"--output {rem_mock_out} > /tmp/hn_p6_t2_mock.log 2>&1 < /dev/null & echo $!"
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
                _, log = ssh_run("cat /tmp/hn_p6_t2_mock.log", timeout=10.0, host=remote_host)
                raise RuntimeError(f"Remote mock_sunshine failed:\n{log}")
            print("[p6_t2] Remote mock_sunshine ready @ 50.0 Mbps initial", flush=True)

            # 2. Remote pure C hysteria_bridge host
            rem_host_cmd = (
                f"rm -f {rem_host_out} /tmp/hn_p6_t2_hb.log; "
                f"nohup {rem_bridge_bin} host "
                f"--bind-ip {REMOTE_ZT_IP} --sunshine-host 127.0.0.1 "
                f"--sunshine-http-port {ms_http} --sunshine-https-port {ms_https} --sunshine-rtsp-port {ms_rtsp} "
                f"--bridge-http-port {br_http} --bridge-https-port {br_https} --bridge-rtsp-port {br_rtsp} "
                f"--ctrl-port {br_ctrl} --mode hysteria "
                f"--k-active 8 --s-warm 2 --per-tuple-cap 3.8 "
                f"--initial-mbps 10.0 --max-mbps 1000.0 --t-hop-sec 15.0 "
                f"--block-threshold-mbps 5.0 --blocked-drop-rate 0.80 "
                f"--base-loss 0.10 --extra-owd-ms 0.0 "
                f"--blackhole-at-sec 12.0 --blackhole-dur-sec 8.0 "
                f"--bitrate-control-url http://127.0.0.1:{ms_http}/control/bitrate "
                f"--stats-port {h_stats_port} --output {rem_host_out} "
                f"> /tmp/hn_p6_t2_hb.log 2>&1 < /dev/null & echo $!"
            )
            ssh_run(rem_host_cmd, timeout=20.0, host=remote_host)
            hb_ready = False
            deadline = time.monotonic() + 12.0
            while time.monotonic() < deadline:
                st_h = _remote_curl_json(remote_host, h_stats_port, "/stats")
                if "mode" in st_h:
                    hb_ready = True
                    break
                time.sleep(0.5)
            if not hb_ready:
                _, log = ssh_run("cat /tmp/hn_p6_t2_hb.log", timeout=10.0, host=remote_host)
                raise RuntimeError(f"Remote C hysteria_bridge host failed:\n{log}")
            print("[p6_t2] Remote pure C hysteria_bridge host ready (initial=10M, max=1000M, 5M/80%+10%loss+t=12s 8s blackhole)", flush=True)

            # 3. Local Windows pure C hysteria_bridge.exe client
            cb_cmd = [
                local_bridge_bin, "client",
                "--host-ip", REMOTE_ZT_IP,
                "--host-http-port", str(br_http),
                "--host-https-port", str(br_https),
                "--host-rtsp-port", str(br_rtsp),
                "--host-ctrl-port", str(br_ctrl),
                "--bind-ip", WIN_ZT_IP,
                "--local-bind-ip", "127.0.0.1",
                "--local-http-port", str(cb_http),
                "--local-https-port", str(cb_https),
                "--local-rtsp-port", str(cb_rtsp),
                "--local-video-port", str(cb_vid),
                "--local-audio-port", str(cb_aud),
                "--local-control-port", str(cb_ctl),
                "--data-port", "36100",
                "--mode", "hysteria",
                "--extra-owd-ms", "0.0",
                "--stats-port", str(c_stats_port),
                "--output", str(cb_out),
            ]
            client_bridge_proc = subprocess.Popen(
                cb_cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            cb_st = _poll_json(f"http://127.0.0.1:{c_stats_port}/stats", timeout=15.0)
            if not cb_st:
                raise RuntimeError("Local pure C hysteria_bridge client failed to start")
            print(f"[p6_t2] Local pure C hysteria_bridge.exe client ready (host={REMOTE_ZT_IP})", flush=True)

            time.sleep(1.5)

            # 4. Run moonlight_consumer (5-step PIN + mTLS + RTSP + 60fps RTP)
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
                "--state-dir", str(Path(td) / "ml_state_p6_t2"),
                "--pin", "1234",
                "--bitrate-kbps", "50000",
                "--fps", "60",
                "--packet-size", "1200",
                "--duration", str(duration_sec),
                "--output", str(cons_out),
            ]
            print(f"[p6_t2] Running moonlight_consumer ({duration_sec}s, 50M requested over ZT via pure C bridge)...", flush=True)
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
            print(f"[p6_t2] consumer rc={cons_proc.returncode}", flush=True)
            cons_json = json.loads(cons_out.read_text(encoding="utf-8")) if cons_out.is_file() else {
                "ok": False, "error": "missing consumer output", "stderr": cons_proc.stderr[-600:],
            }
            cons_json["topology"] = {
                "implementation": "pure-c11-hysteria-bridge",
                "sunshine_host_zt_ip": REMOTE_ZT_IP,
                "moonlight_client_zt_ip": WIN_ZT_IP,
                "direction": "10.0.0.219 (mock_sunshine 50M + C hysteria_bridge host) -> 10.0.0.100 (C hysteria_bridge client + consumer)",
                "requested_initial_bitrate_mbps": 50.0,
                "bw_initial_mbps": 10.0,
                "bw_max_mbps": 1000.0,
                "blackhole_at_sec": 12.0,
                "blackhole_dur_sec": 8.0,
                "base_loss": 0.10,
            }

            # 5. Graceful stop so both C bridges flush JSON outputs
            try:
                http_json(f"http://127.0.0.1:{c_stats_port}/stop", method="POST", timeout=4.0)
            except Exception:
                pass
            if client_bridge_proc:
                try:
                    client_bridge_proc.wait(timeout=8.0)
                except Exception:
                    _stop_proc(client_bridge_proc)
            client_stats = json.loads(cb_out.read_text(encoding="utf-8")) if cb_out.is_file() else {}

            _remote_curl_json(remote_host, h_stats_port, "/stop", method="POST")
            time.sleep(1.5)
            host_stats = fetch_remote_json(rem_host_out, host=remote_host)

            ssh_run("pkill -TERM -f '[h]ysterianet\\.mock_sunshine' 2>/dev/null || true", timeout=10.0, host=remote_host)
            time.sleep(1.0)
            mock_stats = fetch_remote_json(rem_mock_out, host=remote_host)
            vps_stats = vps_get_stats(sig_url)
            vps_body = vps_stats.get("body") or {}

            vm = cons_json.get("video_metrics") or {}
            summary = {
                "ok": cons_json.get("ok"),
                "impl": "pure-c11-hysteria-bridge",
                "startup_peak_wire_budget_mbps": host_stats.get("startup_peak_wire_budget_mbps"),
                "startup_peak_offered_mbps": host_stats.get("startup_peak_offered_mbps"),
                "video_bitrate_mbps": vm.get("video_bitrate_mbps"),
                "complete_frames": vm.get("complete_frames"),
                "frame_index_span": vm.get("frame_index_span"),
                "frame_completion_pct": vm.get("frame_completion_pct"),
                "idr_frames_complete": vm.get("idr_frames_complete"),
                "idr_frames_seen": vm.get("idr_frames_seen"),
                "idr_completion_pct": vm.get("idr_completion_pct"),
                "rtp_loss_pct": vm.get("rtp_loss_pct"),
                "bw_c_est_mbps": host_stats.get("bw_c_est_mbps"),
                "bw_wire_budget_mbps": host_stats.get("bw_wire_budget_mbps"),
                "mock_final_bitrate_mbps": mock_stats.get("bitrate_target_mbps"),
                "fec_level": host_stats.get("fec_level"),
                "fec_k": host_stats.get("fec_k"),
                "fec_m": host_stats.get("fec_m"),
                "pre_fec_loss_rate": client_stats.get("pre_fec_loss_rate", host_stats.get("pre_fec_loss_rate")),
                "post_fec_loss_rate": client_stats.get("post_fec_loss_rate", host_stats.get("post_fec_loss_rate")),
                "fec_recovered_packets": client_stats.get("fec_recovered_packets", host_stats.get("fec_recovered_packets")),
                "max_single_tuple_mbps": host_stats.get("max_single_tuple_mbps"),
                "trips": host_stats.get("trips"),
                "proactive_hops": host_stats.get("proactive_hops"),
                "failover_switches": host_stats.get("failover_switches"),
                "rtt_p50_ms": host_stats.get("rtt_p50_ms"),
                "rtt_p95_ms": host_stats.get("rtt_p95_ms"),
                "rtt_p99_ms": host_stats.get("rtt_p99_ms"),
                "vps_data_relay_bytes": vps_body.get("data_relay_bytes"),
                "vps_peak_1s_bps": vps_body.get("peak_1s_bps"),
            }

            save_json(RESULTS_DIR / "p6_t2_consumer.json", cons_json)
            save_json(RESULTS_DIR / "p6_t2_host_bridge.json", host_stats)
            save_json(RESULTS_DIR / "p6_t2_client_bridge.json", client_stats)
            save_json(RESULTS_DIR / "p6_t2_mock_sunshine.json", mock_stats)
            save_json(RESULTS_DIR / "p6_t2_vps_stats.json", vps_stats)
            save_json(RESULTS_DIR / "p6_t2_summary.json", summary)

            print(
                f"[p6_t2] SUMMARY: ok={summary['ok']} "
                f"startup_peak_wb={summary['startup_peak_wire_budget_mbps']}M "
                f"startup_peak_off={summary['startup_peak_offered_mbps']}M "
                f"bitrate={summary['video_bitrate_mbps']}M "
                f"frames={summary['complete_frames']}/{summary['frame_index_span']} ({summary['frame_completion_pct']}%) "
                f"IDR={summary['idr_frames_complete']}/{summary['idr_frames_seen']} ({summary['idr_completion_pct']}%) "
                f"rtp_loss={summary['rtp_loss_pct']}% c_est={summary['bw_c_est_mbps']}M "
                f"trips={summary['trips']} failovers={summary['failover_switches']} "
                f"rtt_p50/p95/p99={summary['rtt_p50_ms']}/{summary['rtt_p95_ms']}/{summary['rtt_p99_ms']}ms "
                f"vps_relay={summary['vps_data_relay_bytes']}",
                flush=True,
            )
            return summary
        finally:
            try:
                http_json(f"http://127.0.0.1:{c_stats_port}/stop", method="POST", timeout=2.0)
            except Exception:
                pass
            _stop_proc(client_bridge_proc)
            _remote_curl_json(remote_host, h_stats_port, "/stop", method="POST")
            cleanup_remote(remote_host)
            _cleanup_local()


# ---------------------------------------------------------------------------
# Step 4: Test 3 — Pure C hysteria_bridge Full Sunshine Protocol 55M Loopback
# ---------------------------------------------------------------------------

_REMOTE_T3_DRIVER = r"""
import http.client, json, pathlib, subprocess, sys, tempfile, time

def http_req(port, path, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        conn.request(method, path, headers={"Connection": "close"})
        r = conn.getresponse()
        body = r.read().decode("utf-8", "replace")
        return r.status, json.loads(body) if body.strip().startswith("{") else {"raw": body}
    finally:
        conn.close()

def wait_json(port, path="/stats", timeout=12.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            st, obj = http_req(port, path, "GET")
            if st == 200 and isinstance(obj, dict) and ("mode" in obj or "role" in obj):
                return obj
        except Exception:
            pass
        time.sleep(0.25)
    return None

def wait_mock(port, timeout=12.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
            conn.request("GET", "/serverinfo", headers={"Connection": "close"})
            r = conn.getresponse()
            txt = r.read().decode("utf-8", "replace")
            conn.close()
            if r.status == 200 and "MockSunshine" in txt:
                return True
        except Exception:
            pass
        time.sleep(0.25)
    return False

def stop_p(p):
    if p is None or p.poll() is not None:
        return
    try:
        p.terminate()
        p.wait(timeout=5.0)
    except Exception:
        try:
            p.kill()
            p.wait(timeout=2.0)
        except Exception:
            pass

remote_dir = sys.argv[1]
base_loss = float(sys.argv[2])
duration_sec = float(sys.argv[3])
out_path = pathlib.Path(sys.argv[4])
bitrate_mbps = float(sys.argv[5])

bridge_bin = f"{remote_dir}/native/build/hysteria_bridge"
env_py = {"PYTHONPATH": f"{remote_dir}/src", "PYTHONUNBUFFERED": "1", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}

ms_http, ms_https, ms_rtsp = 46989, 46984, 46010
ms_vid, ms_aud, ms_ctl = 46998, 47000, 46999
br_http, br_https, br_rtsp, br_ctrl = 47189, 47184, 47210, 46200
cb_http, cb_https, cb_rtsp = 47389, 47384, 47410
cb_vid, cb_aud, cb_ctl = 47398, 47400, 47399
cons_vid, cons_aud, cons_ctl = 47598, 47600, 47599
h_stats, c_stats = 49201, 49202

with tempfile.TemporaryDirectory() as td:
    td_p = pathlib.Path(td)
    ms_out = td_p / "ms.json"
    h_out = td_p / "host.json"
    c_out = td_p / "client.json"
    cons_out = td_p / "cons.json"

    p_ms = p_h = p_c = None
    try:
        p_ms = subprocess.Popen([
            sys.executable, "-u", "-m", "hysterianet.mock_sunshine",
            "--bind-ip", "127.0.0.1",
            "--http-port", str(ms_http), "--https-port", str(ms_https), "--rtsp-port", str(ms_rtsp),
            "--video-port", str(ms_vid), "--audio-port", str(ms_aud), "--control-port", str(ms_ctl),
            "--auto-pin", "1234", "--bitrate-mbps", f"{bitrate_mbps:.1f}",
            "--fps", "60", "--packetsize", "1200", "--gop-frames", "60",
            "--hostname", "MockSunshine-P6-55M",
            "--duration-sec", f"{duration_sec + 30.0:.1f}",
            "--output", str(ms_out),
        ], env=env_py, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_mock(ms_http):
            raise RuntimeError("mock_sunshine failed to start")

        p_h = subprocess.Popen([
            bridge_bin, "host",
            "--bind-ip", "127.0.0.1", "--sunshine-host", "127.0.0.1",
            "--sunshine-http-port", str(ms_http), "--sunshine-https-port", str(ms_https), "--sunshine-rtsp-port", str(ms_rtsp),
            "--bridge-http-port", str(br_http), "--bridge-https-port", str(br_https), "--bridge-rtsp-port", str(br_rtsp),
            "--ctrl-port", str(br_ctrl),
            "--mode", "hysteria",
            "--k-active", "20", "--s-warm", "3", "--per-tuple-cap", "3.95",
            "--initial-mbps", f"{bitrate_mbps:.1f}", "--max-mbps", "1000.0",
            "--t-hop-sec", "15.0",
            "--block-threshold-mbps", "5.0", "--blocked-drop-rate", "0.80",
            "--base-loss", f"{base_loss:.4f}", "--extra-owd-ms", "15.0",
            "--stats-port", str(h_stats),
            "--output", str(h_out),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_json(h_stats):
            raise RuntimeError("hysteria_bridge host failed to start")

        p_c = subprocess.Popen([
            bridge_bin, "client",
            "--host-ip", "127.0.0.1",
            "--host-http-port", str(br_http), "--host-https-port", str(br_https), "--host-rtsp-port", str(br_rtsp),
            "--host-ctrl-port", str(br_ctrl),
            "--bind-ip", "127.0.0.1", "--local-bind-ip", "127.0.0.1",
            "--local-http-port", str(cb_http), "--local-https-port", str(cb_https), "--local-rtsp-port", str(cb_rtsp),
            "--local-video-port", str(cb_vid), "--local-audio-port", str(cb_aud), "--local-control-port", str(cb_ctl),
            "--data-port", "46300",
            "--mode", "hysteria",
            "--extra-owd-ms", "15.0",
            "--stats-port", str(c_stats),
            "--output", str(c_out),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_json(c_stats):
            raise RuntimeError("hysteria_bridge client failed to start")

        time.sleep(0.5)
        cons_res = subprocess.run([
            sys.executable, "-u", "-m", "hysterianet.moonlight_consumer",
            "--host", "127.0.0.1", "--bind-ip", "127.0.0.1",
            "--http-port", str(cb_http), "--https-port", str(cb_https), "--rtsp-port", str(cb_rtsp),
            "--video-port", str(cons_vid), "--audio-port", str(cons_aud), "--control-port", str(cons_ctl),
            "--bridge-video-port", str(cb_vid), "--bridge-audio-port", str(cb_aud), "--bridge-control-port", str(cb_ctl),
            "--state-dir", str(td_p / "ml_state"),
            "--pin", "1234",
            "--bitrate-kbps", str(int(round(bitrate_mbps * 1000))),
            "--fps", "60", "--packet-size", "1200",
            "--duration", f"{duration_sec:.1f}",
            "--output", str(cons_out),
        ], env=env_py, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=duration_sec + 45.0)

        try:
            http_req(c_stats, "/stop", "POST")
        except Exception:
            pass
        try:
            p_c.wait(timeout=5.0)
        except Exception:
            stop_p(p_c)

        try:
            http_req(h_stats, "/stop", "POST")
        except Exception:
            pass
        try:
            p_h.wait(timeout=5.0)
        except Exception:
            stop_p(p_h)

        stop_p(p_ms)

        cons_json = json.loads(cons_out.read_text(encoding="utf-8")) if cons_out.is_file() else {"ok": False, "stderr": cons_res.stderr[-500:]}
        host_json = json.loads(h_out.read_text(encoding="utf-8")) if h_out.is_file() else {}
        cli_json = json.loads(c_out.read_text(encoding="utf-8")) if c_out.is_file() else {}
        ms_json = json.loads(ms_out.read_text(encoding="utf-8")) if ms_out.is_file() else {}

        vm = cons_json.get("video_metrics") or {}
        pre_l = cli_json.get("pre_fec_loss_rate", host_json.get("pre_fec_loss_rate"))
        post_l = cli_json.get("post_fec_loss_rate", host_json.get("post_fec_loss_rate"))
        combined = {
            "ok": bool(cons_json.get("ok")),
            "target_mbps": bitrate_mbps,
            "base_loss": base_loss,
            "duration_sec": duration_sec,
            "extra_owd_ms_each_way": 15.0,
            "nominal_rtt_ms": 30.0,
            "summary": {
                "video_bitrate_mbps": vm.get("video_bitrate_mbps"),
                "client_goodput_mbps": cli_json.get("goodput_mbps"),
                "host_in_video_mbps": host_json.get("in_video_mbps"),
                "complete_frames": vm.get("complete_frames"),
                "frame_index_span": vm.get("frame_index_span"),
                "frame_completion_pct": vm.get("frame_completion_pct"),
                "idr_frames_complete": vm.get("idr_frames_complete"),
                "idr_frames_seen": vm.get("idr_frames_seen"),
                "idr_completion_pct": vm.get("idr_completion_pct"),
                "rtp_loss_pct": vm.get("rtp_loss_pct"),
                "pre_fec_loss_pct": round(float(pre_l) * 100.0, 3) if pre_l is not None else None,
                "post_fec_loss_pct": round(float(post_l) * 100.0, 3) if post_l is not None else None,
                "fec_recovered_packets": cli_json.get("fec_recovered_packets", host_json.get("fec_recovered_packets")),
                "fec_level": host_json.get("fec_level"),
                "fec_k": host_json.get("fec_k"),
                "fec_m": host_json.get("fec_m"),
                "active_subflows": host_json.get("active_subflows"),
                "max_single_tuple_mbps": host_json.get("max_single_tuple_mbps"),
                "trips": host_json.get("trips"),
                "proactive_hops": host_json.get("proactive_hops"),
                "failover_switches": host_json.get("failover_switches"),
                "rtt_p50_ms": host_json.get("rtt_p50_ms"),
                "rtt_p95_ms": host_json.get("rtt_p95_ms"),
                "rtt_p99_ms": host_json.get("rtt_p99_ms"),
                "consumer_rc": cons_res.returncode,
            },
            "consumer": cons_json,
            "host_bridge": host_json,
            "client_bridge": cli_json,
            "mock_sunshine": ms_json,
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(combined, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("T3_CASE_DONE")
    finally:
        stop_p(p_c)
        stop_p(p_h)
        stop_p(p_ms)
"""


def _run_one_t3_case(
    remote_host: str,
    remote_dir: str,
    base_loss: float,
    out_name: str,
    duration_sec: float = 15.0,
    bitrate_mbps: float = 55.0,
) -> Dict[str, Any]:
    rem_driver = f"{remote_dir}/results/p6/p6_t3_driver.py"
    rem_out = f"{remote_dir}/results/p6/{out_name}"
    cmd = (
        f"rm -f {rem_out}; "
        f"python3 -u {rem_driver} {remote_dir} {base_loss:.4f} {duration_sec:.1f} {rem_out} {bitrate_mbps:.1f}"
    )
    print(f"[p6_t3] Running {out_name} (full Sunshine protocol, {bitrate_mbps}M, base_loss={base_loss:.2f}, dur={duration_sec:.1f}s)...", flush=True)
    rc, out = ssh_run(cmd, timeout=duration_sec + 75.0, host=remote_host)
    if rc != 0:
        print(f"[p6_t3] WARNING rc={rc} out={out[-500:]}", flush=True)
    data = fetch_remote_json(rem_out, host=remote_host)
    save_json(RESULTS_DIR / out_name, data)
    sm = data.get("summary") or {}
    print(
        f"[p6_t3] {out_name}: ok={data.get('ok')} vid={sm.get('video_bitrate_mbps')}M "
        f"goodput={sm.get('client_goodput_mbps')}M frames={sm.get('complete_frames')}/{sm.get('frame_index_span')} ({sm.get('frame_completion_pct')}%) "
        f"rtp_loss={sm.get('rtp_loss_pct')}% fec={sm.get('pre_fec_loss_pct')}%->{sm.get('post_fec_loss_pct')}% "
        f"max_tuple={sm.get('max_single_tuple_mbps')}M trips={sm.get('trips')} "
        f"rtt_p50/p95/p99={sm.get('rtt_p50_ms')}/{sm.get('rtt_p95_ms')}/{sm.get('rtt_p99_ms')}ms",
        flush=True,
    )
    return data


def run_p6_test3(
    remote_host: str,
    remote_dir: str,
    duration_sec: float = 15.0,
    bitrate_mbps: float = 55.0,
) -> Dict[str, Any]:
    print(
        f"\n================ P6-TEST 3: Pure C hysteria_bridge Full Sunshine Protocol "
        f"({bitrate_mbps}M, 30ms RTT, 5M/80%, {duration_sec}s) on {remote_host} ================",
        flush=True,
    )
    cleanup_remote(remote_host)
    ssh_run(f"mkdir -p {remote_dir}/results/p6", timeout=20.0, host=remote_host)

    with tempfile.TemporaryDirectory() as td:
        drv_local = Path(td) / "p6_t3_driver.py"
        drv_local.write_text(_REMOTE_T3_DRIVER, encoding="utf-8")
        rc, out = scp_upload([drv_local], f"{remote_dir}/results/p6", timeout=30.0, host=remote_host)
        if rc != 0:
            raise RuntimeError(f"Failed to upload p6_t3_driver.py: {out}")

    r5 = _run_one_t3_case(remote_host, remote_dir, 0.05, "p6_t3_55m_loss5.json", duration_sec=duration_sec, bitrate_mbps=bitrate_mbps)
    r10 = _run_one_t3_case(remote_host, remote_dir, 0.10, "p6_t3_55m_loss10.json", duration_sec=duration_sec, bitrate_mbps=bitrate_mbps)
    summary = {"loss5": r5.get("summary"), "loss10": r10.get("summary")}
    save_json(RESULTS_DIR / "p6_t3_summary.json", summary)
    return summary


# ---------------------------------------------------------------------------
# Step 5: Test 4 — Hygiene Cleanup + Target VM 10.0.0.220 Read-Only Check
# ---------------------------------------------------------------------------

def run_p6_test4(sig_url: str, remote_host: str) -> Dict[str, Any]:
    print("\n================ P6-TEST 4: Hygiene Cleanup & Target VM 10.0.0.220 Readiness ================", flush=True)
    cleanup_out = cleanup_remote(remote_host)
    local_cleanup = _cleanup_local()
    _, rem_ps = ssh_run(
        "ps aux | grep -E 'hysterianet|hysteria_udp|hysteria_bridge|moonlight_consumer|sunshine_bridge|zt_mesh|mock_sunshine|zerotier-one|hysteria' | grep -v grep || true",
        timeout=20.0,
        host=remote_host,
    )
    _, zt_info = ssh_run(
        "zerotier-cli info 2>&1 || true; zerotier-cli listnetworks 2>&1 || true",
        timeout=20.0,
        host=remote_host,
    )
    real_ss = _probe_serverinfo("127.0.0.1", 47989, timeout=4.0)
    target_vm_ss = _probe_serverinfo(TARGET_VM_ZT_IP, 47989, timeout=5.0)
    vps_stats = vps_get_stats(sig_url)
    vps_body = vps_stats.get("body") or {}

    dry_run_info: Dict[str, Any]
    try:
        dr = subprocess.run(
            [sys.executable, str(REPO_ROOT / "deploy" / "deploy_vm_sunshine.py"), "--dry-run"],
            cwd=str(REPO_ROOT),
            env=_local_py_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30.0,
        )
        dry_run_info = {
            "returncode": dr.returncode,
            "ok": dr.returncode == 0,
            "stdout_tail": (dr.stdout or "").strip()[-1200:],
            "stderr_tail": (dr.stderr or "").strip()[-600:],
        }
    except Exception as exc:
        dry_run_info = {"returncode": -1, "ok": False, "error": str(exc)}

    hygiene = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "remote_cleanup": cleanup_out,
        "local_cleanup": local_cleanup,
        "remote_ps": rem_ps,
        "remote_zerotier": zt_info,
        "real_sunshine_after": real_ss,
        "real_sunshine_free": real_ss.get("state") == "SUNSHINE_SERVER_FREE" and real_ss.get("currentgame") == "0",
        "vps_stats_final": vps_stats,
        "vps_zero_relay": vps_body.get("data_relay_bytes") == 0,
        "vps_under_10kbs": float(vps_body.get("peak_1s_bps") or 0.0) < 10240.0,
        "target_vm_ip": TARGET_VM_ZT_IP,
        "target_vm_serverinfo": target_vm_ss,
        "target_vm_hostname_is_elysia": target_vm_ss.get("hostname") == "Elysia",
        "deploy_vm_dry_run": dry_run_info,
    }
    save_json(RESULTS_DIR / "p6_t4_hygiene.json", hygiene)
    print(
        f"[p6_t4] remote_cleanup={cleanup_out!r} real_sunshine_free={hygiene['real_sunshine_free']} "
        f"vps_zero_relay={hygiene['vps_zero_relay']} vps_peak={vps_body.get('peak_1s_bps')} B/s | "
        f"target_vm={target_vm_ss.get('hostname')} ({target_vm_ss.get('state')}) | "
        f"dry_run_ok={dry_run_info.get('ok')}",
        flush=True,
    )
    return hygiene


def main() -> int:
    p = argparse.ArgumentParser(description="Phase 6 pure C11 hysteria_bridge + anchored 256x2000pps NAT4 + VM readiness runner")
    p.add_argument("--sig-url", default=DEFAULT_SIG_URL)
    p.add_argument("--remote-host", default=DEFAULT_REMOTE_HOST)
    p.add_argument("--remote-dir", default=DEFAULT_REMOTE_DIR)
    p.add_argument("--only", choices=("deploy", "test1", "test2", "test3", "test4", "all"), default="all")
    p.add_argument("--t1-pool", type=int, default=256)
    p.add_argument("--t1-pps", type=int, default=2000)
    p.add_argument("--t1-window", type=int, default=400)
    p.add_argument("--t1-max-targets", type=int, default=1024)
    p.add_argument("--dur-t1", type=float, default=15.0)
    p.add_argument("--dur-t2", type=float, default=45.0)
    p.add_argument("--dur-t3", type=float, default=15.0)
    p.add_argument("--t3-mbps", type=float, default=55.0)
    args = p.parse_args()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    before_ss = _probe_serverinfo("127.0.0.1", 47989, timeout=4.0)
    print(f"[init] Real Sunshine before tests: {before_ss}", flush=True)

    if args.only in ("all", "deploy"):
        deploy_remote(args.remote_host, args.remote_dir)
        if args.only == "deploy":
            return 0

    if args.only in ("all", "test1"):
        run_p6_test1(
            args.sig_url,
            args.remote_host,
            args.remote_dir,
            pool_size=args.t1_pool,
            pps=args.t1_pps,
            window_per_cluster=args.t1_window,
            max_targets=args.t1_max_targets,
            duration_sec=args.dur_t1,
        )
        if args.only == "test1":
            return 0

    if args.only in ("all", "test2"):
        run_p6_test2(args.sig_url, args.remote_host, args.remote_dir, duration_sec=args.dur_t2)
        if args.only == "test2":
            return 0

    if args.only in ("all", "test3"):
        run_p6_test3(args.remote_host, args.remote_dir, duration_sec=args.dur_t3, bitrate_mbps=args.t3_mbps)
        if args.only == "test3":
            return 0

    if args.only in ("all", "test4"):
        run_p6_test4(args.sig_url, args.remote_host)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
