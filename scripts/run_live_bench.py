"""Live benchmark orchestrator for HysteriaNet Phase 2.

Safety rules:
- Zero hardcoded passwords: reads NODE_PW (and optional VPS_PW) strictly from env.
- Connects to remote Ubuntu node <NODE_USER>@10.0.0.219 via WSL2 Ubuntu-24.04 python3 + pty.fork().
- Runs the local peer directly under native Windows python to bypass WSL2 Hyper-V double NAT.
- Never touches remote zerotier-one / ztv5ask6kc, existing hysteria client, VPS myztplanet, or <EXISTING_SITE_DOMAIN>.
- Cleans up remote hysterianet.engine processes after every scenario.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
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
RESULTS_DIR = REPO_ROOT / "results" / "p2"
DEFAULT_SIG_URL = "http://<VPS_PUBLIC_IP>/hysteria-sig"
DEFAULT_REMOTE_HOST = "<NODE_USER>@10.0.0.219"
DEFAULT_REMOTE_DIR = "/tmp/hysterianet-bench"
DEFAULT_WSL_DISTRO = "Ubuntu-24.04"


def _http_json(
    url: str,
    method: str = "GET",
    body: Optional[Dict[str, Any]] = None,
    timeout: float = 10.0,
) -> Tuple[int, Dict[str, Any]]:
    """Direct HTTP JSON request bypassing Windows WPAD/system proxy delays."""
    p = urlparse(url)
    host = p.hostname or "127.0.0.1"
    port = p.port or (443 if p.scheme == "https" else 80)
    path = p.path or "/"
    if p.query:
        path = f"{path}?{p.query}"
    conn_cls = http.client.HTTPSConnection if p.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout)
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


def vps_reset_stats(sig_url: str, keep_rooms: bool = False) -> Dict[str, Any]:
    q = "?keep_rooms=1" if keep_rooms else ""
    code, obj = _http_json(f"{sig_url.rstrip('/')}/reset_stats{q}", method="POST", body={})
    return {"http_status": code, "body": obj}


def vps_get_stats(sig_url: str) -> Dict[str, Any]:
    code, obj = _http_json(f"{sig_url.rstrip('/')}/stats", method="GET")
    return {"http_status": code, "body": obj}


def vps_sync(sig_url: str) -> Dict[str, Any]:
    t0 = time.perf_counter()
    code, obj = _http_json(f"{sig_url.rstrip('/')}/sync", method="GET")
    rtt_ms = (time.perf_counter() - t0) * 1000.0
    return {"http_status": code, "rtt_ms": round(rtt_ms, 2), "body": obj}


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
stdin_path = sys.argv[4] if len(sys.argv) > 4 else ""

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
sent_data = False
deadline = time.time() + timeout_s

def _maybe_send_stdin():
    global sent_data
    if sent_data or not stdin_path:
        return
    with open(stdin_path, "rb") as f:
        blob = f.read()
    view = memoryview(blob)
    off = 0
    while off < len(view):
        n = os.write(fd, view[off:off + 16384])
        off += n
    sent_data = True

while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.25)
    if fd in r:
        try:
            chunk = os.read(fd, 8192)
        except OSError:
            break
        if not chunk:
            break
        out.extend(chunk)
        low = bytes(out[-256:]).lower()
        if not sent_pw and (b"password:" in low or b"passphrase" in low):
            os.write(fd, (pw + "\n").encode("utf-8"))
            sent_pw = True
            if stdin_path:
                time.sleep(0.3)
    else:
        wpid, _ = os.waitpid(pid, os.WNOHANG)
        if wpid:
            break
    if sent_pw and stdin_path and not sent_data:
        if b"__READY_STDIN__" in out:
            _maybe_send_stdin()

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

# Strip password prompt noise before printing
text = out.decode("utf-8", "replace")
sys.stdout.write(text)
sys.stdout.flush()
sys.exit(rc)
"""


def _win_to_wsl_path(p: Path) -> str:
    s = str(p.resolve())
    if len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        rest = s[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    return s.replace("\\", "/")


def ssh_popen(
    remote_cmd: str,
    timeout: float = 120.0,
    host: str = DEFAULT_REMOTE_HOST,
    distro: str = DEFAULT_WSL_DISTRO,
) -> subprocess.Popen:
    env = _wsl_env()
    cmd = ["wsl", "-d", distro, "python3", "-c", _PTY_SSH_SCRIPT, str(timeout), host, remote_cmd]
    return subprocess.Popen(
        cmd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def ssh_run(
    remote_cmd: str,
    timeout: float = 120.0,
    host: str = DEFAULT_REMOTE_HOST,
    distro: str = DEFAULT_WSL_DISTRO,
) -> subprocess.CompletedProcess:
    p = ssh_popen(remote_cmd, timeout=timeout, host=host, distro=distro)
    out, err = p.communicate(timeout=timeout + 20)
    return subprocess.CompletedProcess(p.args, p.returncode, out, err)


def _strip_ssh_banner(text: str) -> str:
    lines = text.splitlines()
    out: List[str] = []
    for line in lines:
        low = line.lower()
        if "password:" in low and "@" in low:
            continue
        if low.startswith("warning: permanently added"):
            continue
        if "wsl :" in low or ".wslconfig" in low:
            continue
        out.append(line)
    return "\n".join(out).strip()


def upload_engine(host: str = DEFAULT_REMOTE_HOST, remote_dir: str = DEFAULT_REMOTE_DIR) -> None:
    """Tar src/hysterianet and stream via base64 over SSH pty (100% reliable, no scp quirks)."""
    import base64
    import io
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        pkg_dir = SRC_DIR / "hysterianet"
        for py in sorted(pkg_dir.glob("*.py")):
            tf.add(py, arcname=f"src/hysterianet/{py.name}")
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    # Prepare directory and reset staging file
    r = ssh_run(f"rm -rf {remote_dir} && mkdir -p {remote_dir}/results/p2 && : > {remote_dir}/pkg.b64", timeout=30, host=host)
    if r.returncode != 0:
        raise RuntimeError(f"Failed to prepare remote dir: {r.stdout}\n{r.stderr}")

    # Upload in chunks to stay far below command line limits
    chunk_size = 24000
    for off in range(0, len(b64), chunk_size):
        chunk = b64[off:off + chunk_size]
        r = ssh_run(f"printf '%s' '{chunk}' >> {remote_dir}/pkg.b64", timeout=30, host=host)
        if r.returncode != 0:
            raise RuntimeError(f"Upload chunk failed at {off}: {r.stdout}\n{r.stderr}")

    r = ssh_run(
        f"base64 -d {remote_dir}/pkg.b64 | tar -xzf - -C {remote_dir} && rm -f {remote_dir}/pkg.b64 && ls -la {remote_dir}/src/hysterianet",
        timeout=30,
        host=host,
    )
    if r.returncode != 0:
        raise RuntimeError(f"Extract failed: {r.stdout}\n{r.stderr}")
    print("[upload] OK:", _strip_ssh_banner(r.stdout))


def cleanup_remote(host: str = DEFAULT_REMOTE_HOST) -> str:
    r = ssh_run(
        "pkill -f 'hysterianet[.]engine' 2>/dev/null || true; sleep 0.3; "
        "ps -ef | grep -E 'hysterianet[.]engine' | grep -v grep || echo 'CLEAN_NO_HYSTERIANET_PROCS'",
        timeout=20,
        host=host,
    )
    return _strip_ssh_banner(r.stdout)


def fetch_remote_json(remote_path: str, local_path: Path, host: str = DEFAULT_REMOTE_HOST) -> Dict[str, Any]:
    r = ssh_run(f"cat {remote_path}", timeout=30, host=host)
    txt = _strip_ssh_banner(r.stdout)
    # Find outermost JSON object
    start = txt.find("{")
    end = txt.rfind("}")
    if start < 0 or end <= start:
        raise RuntimeError(f"No JSON found in {remote_path}: {txt[:400]}")
    obj = json.loads(txt[start:end + 1])
    local_path.parent.mkdir(parents=True, exist_ok=True)
    local_path.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")
    return obj


def _local_env() -> Dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC_DIR) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONUNBUFFERED"] = "1"
    return env


def run_env_probe(sig_url: str, host: str = DEFAULT_REMOTE_HOST) -> Dict[str, Any]:
    print("\n=== Environment Probe ===")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    win_ping_zt = subprocess.run(["ping", "-n", "10", "10.0.0.219"], capture_output=True, text=True, timeout=30)
    win_ping_vps = subprocess.run(["ping", "-n", "6", "<VPS_PUBLIC_IP>"], capture_output=True, text=True, timeout=20)
    rem = ssh_run(
        "uname -a; nproc; free -h | head -n 2; python3 --version; "
        "ip -4 -brief addr show; "
        "ps -ef | grep -E 'zerotier-one|hysteria client' | grep -v grep",
        timeout=30,
        host=host,
    )
    info = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "windows_python": sys.version,
        "vps_sync": vps_sync(sig_url),
        "vps_stats_initial": vps_get_stats(sig_url),
        "win_ping_10_0_0_219": win_ping_zt.stdout.strip(),
        "win_ping_8_134_144_173": win_ping_vps.stdout.strip(),
        "remote_probe": _strip_ssh_banner(rem.stdout),
    }
    out = RESULTS_DIR / "env_info.json"
    out.write_text(json.dumps(info, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[env] saved {out}")
    print(f"[env] vps_sync: {info['vps_sync']}")
    return info


def run_scenario_1(sig_url: str, host: str = DEFAULT_REMOTE_HOST, remote_dir: str = DEFAULT_REMOTE_DIR) -> Dict[str, Any]:
    print("\n=== Scenario 1: Real Cross-ISP NAT4-to-NAT4 UDP Hole Punching ===")
    cleanup_remote(host)
    vps_reset_stats(sig_url, keep_rooms=False)
    room = f"hn-live-s1-{int(time.time())}"

    node_out_remote = f"{remote_dir}/results/p2/s1_punch_node.json"
    node_out_local = RESULTS_DIR / "s1_punch_node.json"
    win_out_local = RESULTS_DIR / "s1_punch_win.json"

    rem_cmd = (
        f"cd {remote_dir} && PYTHONPATH=src python3 -m hysterianet.engine punch-only "
        f"--sig-url {sig_url} --room {room} --peer-id node "
        f"--k-active 8 --s-warm 2 --pool-size 96 --max-pps 500 "
        f"--phase1-timeout 15 --phase2-timeout 10 --wait-peer-timeout 30 "
        f"--output {node_out_remote}; echo __EXIT:$?"
    )
    print(f"[s1 {time.strftime('%H:%M:%S')}] launching remote node peer (room={room})...")
    rem_proc = ssh_popen(rem_cmd, timeout=90, host=host)
    time.sleep(0.5)

    win_cmd = [
        sys.executable, "-m", "hysterianet.engine", "punch-only",
        "--sig-url", sig_url,
        "--room", room,
        "--peer-id", "win",
        "--k-active", "8",
        "--s-warm", "2",
        "--pool-size", "96",
        "--max-pps", "500",
        "--phase1-timeout", "15",
        "--phase2-timeout", "10",
        "--wait-peer-timeout", "30",
        "--output", str(win_out_local),
    ]
    print(f"[s1 {time.strftime('%H:%M:%S')}] launching native Windows peer...")
    win_proc = subprocess.Popen(
        win_cmd,
        env=_local_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    win_out, win_err = win_proc.communicate(timeout=90)
    print(f"[s1 {time.strftime('%H:%M:%S')}] native Windows peer done rc={win_proc.returncode}")
    rem_out, rem_err = rem_proc.communicate(timeout=90)
    print(f"[s1 {time.strftime('%H:%M:%S')}] remote node peer done rc={rem_proc.returncode}")

    stats = vps_get_stats(sig_url)
    (RESULTS_DIR / "s1_vps_stats.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8")

    try:
        node_obj = fetch_remote_json(node_out_remote, node_out_local, host=host)
    except Exception as exc:
        node_obj = {"ok": False, "fetch_error": str(exc), "remote_stdout": _strip_ssh_banner(rem_out)}
        node_out_local.write_text(json.dumps(node_obj, indent=2, ensure_ascii=False), encoding="utf-8")

    win_obj = json.loads(win_out_local.read_text(encoding="utf-8")) if win_out_local.exists() else {"ok": False, "rc": win_proc.returncode, "stderr": win_err}
    print(f"[s1] win ok={win_obj.get('ok')} ch={win_obj.get('channels_established')} rtt={win_obj.get('primary_rtt_ms')}ms mode={win_obj.get('mode')}")
    print(f"[s1] node ok={node_obj.get('ok')} ch={node_obj.get('channels_established')} rtt={node_obj.get('primary_rtt_ms')}ms mode={node_obj.get('mode')}")
    print(f"[s1] vps stats: {stats['body']}")
    cleanup_remote(host)
    return {"room": room, "win": win_obj, "node": node_obj, "vps_stats": stats}


def run_scenario_2(
    link_ip: str = "10.0.0.219",
    sig_url: str = DEFAULT_SIG_URL,
    host: str = DEFAULT_REMOTE_HOST,
    remote_dir: str = DEFAULT_REMOTE_DIR,
    duration: float = 30.0,
    target_mbps: float = 15.0,
    seed: int = 20261220,
) -> Dict[str, Any]:
    print(f"\n=== Scenario 2: Baseline Single-5-Tuple {target_mbps} Mbps vs 5.0M/80% QoS ({link_ip}, {duration}s) ===")
    cleanup_remote(host)
    vps_reset_stats(sig_url, keep_rooms=False)

    srv_remote = f"{remote_dir}/results/p2/s2_baseline_server.json"
    srv_local = RESULTS_DIR / "s2_baseline_server.json"
    cli_local = RESULTS_DIR / "s2_baseline_client.json"

    rem_cmd = (
        f"cd {remote_dir} && PYTHONPATH=src python3 -m hysterianet.engine baseline-server "
        f"--bind-ip 0.0.0.0 --port 38000 --idle-timeout 15 --max-duration {duration + 25:.0f} "
        f"--output {srv_remote}; echo __EXIT:$?"
    )
    rem_proc = ssh_popen(rem_cmd, timeout=duration + 45, host=host)
    time.sleep(3.5)

    cli_cmd = [
        sys.executable, "-m", "hysterianet.engine", "baseline-client",
        "--peer", f"{link_ip}:38000",
        "--local-ip", "0.0.0.0",
        "--local-port", "38100",
        "--target-mbps", str(target_mbps),
        "--duration", str(duration),
        "--block-threshold-mbps", "5.0",
        "--blocked-drop-rate", "0.80",
        "--cooldown-sec", "60.0",
        "--seed", str(seed),
        "--output", str(cli_local),
    ]
    print(f"[s2 {time.strftime('%H:%M:%S')}] running baseline-client -> {link_ip}:38000 ...")
    cli_proc = subprocess.Popen(
        cli_cmd,
        env=_local_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    cli_out, cli_err = cli_proc.communicate(timeout=int(duration) + 45)
    rem_proc.communicate(timeout=duration + 45)
    if cli_proc.returncode != 0:
        raise RuntimeError(f"s2 baseline-client failed: {cli_err or cli_out}")

    stats = vps_get_stats(sig_url)
    (RESULTS_DIR / "s2_vps_stats.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8")
    cli_obj = json.loads(cli_local.read_text(encoding="utf-8"))
    try:
        srv_obj = fetch_remote_json(srv_remote, srv_local, host=host)
    except Exception as exc:
        srv_obj = {"ok": False, "fetch_error": str(exc)}
    print(
        f"[s2] goodput={cli_obj.get('goodput_mbps')} Mbps loss={cli_obj.get('loss_rate')} "
        f"rtt_p50={cli_obj.get('rtt_p50_ms')}ms trips={cli_obj.get('qos_report', {}).get('summary', {}).get('total_trips')} "
        f"max_tuple={cli_obj.get('qos_report', {}).get('summary', {}).get('max_single_tuple_mbps')} Mbps"
    )
    cleanup_remote(host)
    return {"client": cli_obj, "server": srv_obj, "vps_stats": stats}


def run_scenario_3(
    link_ip: str = "10.0.0.219",
    sig_url: str = DEFAULT_SIG_URL,
    host: str = DEFAULT_REMOTE_HOST,
    remote_dir: str = DEFAULT_REMOTE_DIR,
    duration: float = 45.0,
    target_mbps: float = 15.0,
    k_active: int = 8,
    s_warm: int = 2,
    extra_spare: int = 8,
    t_hop_sec: float = 15.0,
    base_loss_rate: float = 0.10,
    burst_prob: float = 0.02,
    burst_len: float = 3.0,
    blackhole_at_sec: float = 18.0,
    blackhole_dur_sec: float = 8.0,
    per_subflow_cap_mbps: float = 3.8,
    seed: int = 20261221,
) -> Dict[str, Any]:
    print(
        f"\n=== Scenario 3: HysteriaNet K={k_active}+S={s_warm} {target_mbps} Mbps vs 5.0M/80% QoS "
        f"+ {base_loss_rate*100:.0f}% loss + forced blackhole ({link_ip}, {duration}s) ==="
    )
    cleanup_remote(host)
    vps_reset_stats(sig_url, keep_rooms=False)

    total_ports = k_active + s_warm + extra_spare
    srv_remote = f"{remote_dir}/results/p2/s3_hysteria_server.json"
    srv_local = RESULTS_DIR / "s3_hysteria_server.json"
    cli_local = RESULTS_DIR / "s3_hysteria_client.json"

    rem_cmd = (
        f"cd {remote_dir} && PYTHONPATH=src python3 -m hysterianet.engine hysteria-server "
        f"--bind-ip 0.0.0.0 --port-base 39000 --total-ports {total_ports} "
        f"--idle-timeout 15 --max-duration {duration + 25:.0f} "
        f"--output {srv_remote}; echo __EXIT:$?"
    )
    rem_proc = ssh_popen(rem_cmd, timeout=duration + 45, host=host)
    time.sleep(3.5)

    cli_cmd = [
        sys.executable, "-m", "hysterianet.engine", "hysteria-client",
        "--direct-peer", f"{link_ip}:39000",
        "--local-ip", "0.0.0.0",
        "--local-port-base", "39100",
        "--k-active", str(k_active),
        "--s-warm", str(s_warm),
        "--extra-spare-ports", str(extra_spare),
        "--target-mbps", str(target_mbps),
        "--per-subflow-cap-mbps", str(per_subflow_cap_mbps),
        "--duration", str(duration),
        "--t-hop-sec", str(t_hop_sec),
        "--block-threshold-mbps", "5.0",
        "--blocked-drop-rate", "0.80",
        "--cooldown-sec", "60.0",
        "--base-loss-rate", str(base_loss_rate),
        "--burst-prob", str(burst_prob),
        "--burst-len", str(burst_len),
        "--blackhole-at-sec", str(blackhole_at_sec),
        "--blackhole-dur-sec", str(blackhole_dur_sec),
        "--max-fec-level", "3",
        "--seed", str(seed),
        "--output", str(cli_local),
    ]
    print(f"[s3 {time.strftime('%H:%M:%S')}] running hysteria-client -> {link_ip}:39000..{39000 + total_ports - 1} ...")
    cli_proc = subprocess.Popen(
        cli_cmd,
        env=_local_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    cli_out, cli_err = cli_proc.communicate(timeout=int(duration) + 60)
    rem_proc.communicate(timeout=duration + 45)
    if cli_proc.returncode != 0:
        raise RuntimeError(f"s3 hysteria-client failed: {cli_err or cli_out}")

    stats = vps_get_stats(sig_url)
    (RESULTS_DIR / "s3_vps_stats.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8")
    cli_obj = json.loads(cli_local.read_text(encoding="utf-8"))
    try:
        srv_obj = fetch_remote_json(srv_remote, srv_local, host=host)
    except Exception as exc:
        srv_obj = {"ok": False, "fetch_error": str(exc)}
    print(
        f"[s3] net_goodput={cli_obj.get('net_goodput_mbps')} Mbps wire={cli_obj.get('wire_sent_mbps')} Mbps "
        f"pre_loss={cli_obj.get('pre_fec_loss_rate')} post_loss={cli_obj.get('post_fec_loss_rate')} "
        f"max_tuple={cli_obj.get('max_single_tuple_mbps')} Mbps "
        f"trips={cli_obj.get('qos_report', {}).get('summary', {}).get('total_trips')} "
        f"hops={cli_obj.get('proactive_hops')} failovers={cli_obj.get('failover_switches')} "
        f"rtt_p50={cli_obj.get('rtt_p50_ms')}ms ({cli_obj.get('rtt_ratio_pct')}%)"
    )
    cleanup_remote(host)
    return {"client": cli_obj, "server": srv_obj, "vps_stats": stats}


def run_scenario_4(
    host: str = DEFAULT_REMOTE_HOST,
    remote_dir: str = DEFAULT_REMOTE_DIR,
    duration: float = 20.0,
    target_mbps: float = 52.0,
    k_active: int = 20,
    s_warm: int = 3,
    extra_spare: int = 8,
    base_loss_rate: float = 0.10,
    burst_prob: float = 0.0,
    burst_len: float = 1.0,
    blackhole_at_sec: float = 6.0,
    blackhole_dur_sec: float = 6.0,
    per_subflow_cap_mbps: float = 3.95,
    tag: str = "s4_stress_50m",
    seed: int = 20261222,
) -> Dict[str, Any]:
    print(
        f"\n=== Scenario 4 ({tag}): 50+ Mbps Dual-Process Loopback Stress on {host} "
        f"(K={k_active}, S={s_warm}, base_loss={base_loss_rate*100:.0f}%, 30ms RTT, {duration}s) ==="
    )
    cleanup_remote(host)
    cli_remote = f"{remote_dir}/results/p2/{tag}.json"
    srv_remote = f"{remote_dir}/results/p2/{tag}.server.json"
    cli_local = RESULTS_DIR / f"{tag}.json"
    srv_local = RESULTS_DIR / f"{tag}.server.json"

    rem_cmd = (
        f"cd {remote_dir} && PYTHONPATH=src python3 -m hysterianet.engine stress-50m "
        f"--port-base 40000 --k-active {k_active} --s-warm {s_warm} --extra-spare-ports {extra_spare} "
        f"--target-mbps {target_mbps} --per-subflow-cap-mbps {per_subflow_cap_mbps} "
        f"--duration {duration} --extra-owd-ms 15.0 "
        f"--block-threshold-mbps 5.0 --blocked-drop-rate 0.80 --cooldown-sec 60.0 "
        f"--base-loss-rate {base_loss_rate} --burst-prob {burst_prob} --burst-len {burst_len} "
        f"--blackhole-at-sec {blackhole_at_sec} --blackhole-dur-sec {blackhole_dur_sec} "
        f"--max-fec-level 2 --seed {seed} "
        f"--output {cli_remote} --server-output {srv_remote}; echo __EXIT:$?"
    )
    r = ssh_run(rem_cmd, timeout=duration + 60, host=host)
    cli_obj = fetch_remote_json(cli_remote, cli_local, host=host)
    try:
        srv_obj = fetch_remote_json(srv_remote, srv_local, host=host)
    except Exception as exc:
        srv_obj = {"ok": False, "fetch_error": str(exc)}
    print(
        f"[{tag}] net_goodput={cli_obj.get('net_goodput_mbps')} Mbps offered={cli_obj.get('offered_mbps')} Mbps "
        f"pre_loss={cli_obj.get('pre_fec_loss_rate')} post_loss={cli_obj.get('post_fec_loss_rate')} "
        f"max_tuple={cli_obj.get('max_single_tuple_mbps')} Mbps "
        f"trips={cli_obj.get('qos_report', {}).get('summary', {}).get('total_trips')} "
        f"rtt_p50={cli_obj.get('rtt_p50_ms')}ms ({cli_obj.get('rtt_ratio_pct')}%) "
        f"50m={cli_obj.get('target_achieved_50m')} below5m={cli_obj.get('all_tuples_below_5m')}"
    )
    cleanup_remote(host)
    return {"client": cli_obj, "server": srv_obj, "remote_rc": r.returncode}


def main() -> int:
    ap = argparse.ArgumentParser(description="HysteriaNet Phase 2 live benchmark runner")
    ap.add_argument("--steps", default="upload,env,s1,s2,s3,s4", help="comma-separated steps")
    ap.add_argument("--sig-url", default=DEFAULT_SIG_URL)
    ap.add_argument("--host", default=DEFAULT_REMOTE_HOST)
    ap.add_argument("--link-ip", default="10.0.0.219")
    ap.add_argument("--s2-duration", type=float, default=30.0)
    ap.add_argument("--s3-duration", type=float, default=45.0)
    ap.add_argument("--s4-duration", type=float, default=20.0)
    ap.add_argument("--s3-target-mbps", type=float, default=15.0)
    ap.add_argument("--s4-target-mbps", type=float, default=52.0)
    args = ap.parse_args()

    steps = [s.strip().lower() for s in args.steps.split(",") if s.strip()]
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    try:
        if "upload" in steps:
            upload_engine(host=args.host)
        if "env" in steps:
            run_env_probe(args.sig_url, host=args.host)
        if "s1" in steps:
            run_scenario_1(args.sig_url, host=args.host)
        if "s2" in steps:
            run_scenario_2(link_ip=args.link_ip, sig_url=args.sig_url, host=args.host, duration=args.s2_duration)
        if "s3" in steps:
            run_scenario_3(
                link_ip=args.link_ip,
                sig_url=args.sig_url,
                host=args.host,
                duration=args.s3_duration,
                target_mbps=args.s3_target_mbps,
            )
        if "s4" in steps:
            run_scenario_4(host=args.host, duration=args.s4_duration, target_mbps=args.s4_target_mbps)
        if "cleanup" in steps:
            print("[cleanup]", cleanup_remote(host=args.host))
    finally:
        if any(s in steps for s in ("s1", "s2", "s3", "s4")):
            print("[final cleanup]", cleanup_remote(host=args.host))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
