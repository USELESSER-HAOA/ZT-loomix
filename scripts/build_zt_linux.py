"""Reproducible Linux x86_64 builder and isolated verifier for patched ZeroTierOne 1.16.2 + HysteriaNet.

Builds on remote `<NODE_USER>@10.0.0.219` (Ubuntu 24.04 x86_64, gcc/g++ 13.3.0) via WSL2
`Ubuntu-24.04` `python3` + `pty.fork()`, pulls back `dist/linux-x86_64/zerotier-one`,
and runs isolated selftest + A/B QoS benchmarks + dual-daemon planet/signaling verification.

Outputs (in `results/p7/`):
  - `linux_x64_meta.json`
  - `linux_x64_planet.json`
  - `linux_x64_selftest_55m_loss5.json`
  - `linux_x64_selftest_55m_loss10.json`
  - `linux_x64_selftest_20m_loss5.json`
  - `linux_x64_dual_daemon.json`

Security & isolation rules:
  - Zero hardcoded passwords: reads `NODE_PW` strictly from `os.environ`.
  - Zero hardcoded VPS public IPs: signaling URL is extracted dynamically from `planet`.
  - Never modifies or signals system `zerotier-one` (port 9993) or `hysteria` client processes.
  - All test daemons run under `/tmp/zt-p7-test*` on ports 19994 / 19995 without joining networks.
  - Temporary remote directories `/tmp/zt-p7-test*` and `/tmp/zt-hysteria-build` are always cleaned up.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from env_config import load_default_envs  # type: ignore

REPO_ROOT = Path(__file__).resolve().parent.parent
load_default_envs(REPO_ROOT, ("configs/build.env",))

ZT_SRC_DIR = Path(os.environ.get("LOOMIX_ZT_SRC_DIR", str(REPO_ROOT / "third_party" / "ZeroTierOne")))
if not ZT_SRC_DIR.is_absolute():
    ZT_SRC_DIR = REPO_ROOT / ZT_SRC_DIR
DIST_BIN = REPO_ROOT / "dist" / "linux-x86_64" / "zerotier-one"
RESULTS_DIR = REPO_ROOT / "results" / "p7"
LOCAL_PLANET_FALLBACK = Path(os.environ.get("LOOMIX_PLANET_PATH", r"C:\ProgramData\ZeroTier\One\planet"))

DEFAULT_REMOTE_HOST = os.environ.get("LOOMIX_LINUX_BUILD_HOST", "")
DEFAULT_WSL_DISTRO = os.environ.get("LOOMIX_WSL_DISTRO", "Ubuntu-24.04")
REMOTE_BUILD_DIR = "/tmp/zt-hysteria-build"
REMOTE_TEST_DIR = "/tmp/zt-p7-test"
DAEMON_A_PORT = 19994
DAEMON_B_PORT = 19995

EXPECTED_ZT_VERSION_DISPLAY = "1.16.2+loomix"
UNEXPECTED_LIB_TOKENS = ("libzeroidc", "libpq", "libcurl", "libprotobuf", "libgrpc")

TAR_EXCLUDE_DIR_NAMES = {
    ".git",
    "__pycache__",
}
TAR_EXCLUDE_REL_PREFIXES = (
    "windows/Build",
    "rustybits/target",
)
TAR_EXCLUDE_SUFFIXES = (
    ".o",
    ".obj",
    ".a",
    ".lib",
    ".exe",
    ".dll",
    ".pdb",
    ".ilk",
    ".idb",
    ".pyc",
)

JSON_BEGIN = "__ZT_P7_JSON_BEGIN__"
JSON_END = "__ZT_P7_JSON_END__"


# ---------------------------------------------------------------------------
# Helpers: path conversion, hashing, WSL2 pty.fork() SSH/SCP
# ---------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def win_to_wsl_path(path: Path) -> str:
    p = path.resolve()
    s = str(p)
    if sys.platform != "win32":
        return s
    drive = p.drive
    if drive and len(drive) >= 2 and drive[1] == ":":
        rest = s[2:].replace("\\", "/").lstrip("/")
        return f"/mnt/{drive[0].lower()}/{rest}"
    return s.replace("\\", "/")


def _wsl_env() -> Dict[str, str]:
    if not os.environ.get("NODE_PW"):
        raise RuntimeError(
            "NODE_PW environment variable is required (never hardcode passwords)."
        )
    env = os.environ.copy()
    existing = env.get("WSLENV", "")
    parts = [x for x in existing.split(":") if x]
    if "NODE_PW" not in parts:
        parts.append("NODE_PW")
    env["WSLENV"] = ":".join(parts)
    return env


_PTY_SSH_SCRIPT = r"""
import os, pty, select, signal, sys, time

pw = os.environ["NODE_PW"]
timeout_s = float(sys.argv[1])
host = sys.argv[2]
remote_cmd = sys.argv[3]

cmd = [
    "ssh",
    "-o", "KexAlgorithms=curve25519-sha256",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=15",
    "-o", "ServerAliveInterval=15",
    "-o", "ServerAliveCountMax=4",
    host,
    remote_cmd,
]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("ssh", cmd)

out = bytearray()
sent_pw = False
timed_out = False
deadline = time.time() + timeout_s
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.25)
    if fd in r:
        try:
            chunk = os.read(fd, 65536)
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
        wpid, status = os.waitpid(pid, os.WNOHANG)
        if wpid:
            try:
                os.close(fd)
            except OSError:
                pass
            rc = os.waitstatus_to_exitcode(status)
            sys.stdout.write(out.decode("utf-8", "replace"))
            sys.stdout.flush()
            sys.exit(rc)
else:
    timed_out = True
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass

try:
    os.close(fd)
except OSError:
    pass
rc = 124 if timed_out else 0
try:
    _, status = os.waitpid(pid, 0)
    if not timed_out:
        rc = os.waitstatus_to_exitcode(status)
except ChildProcessError:
    pass

sys.stdout.write(out.decode("utf-8", "replace"))
sys.stdout.flush()
sys.exit(rc)
"""

_PTY_SCP_SCRIPT = r"""
import os, pty, select, signal, sys, time

pw = os.environ["NODE_PW"]
timeout_s = float(sys.argv[1])
src = sys.argv[2]
dst = sys.argv[3]

cmd = [
    "scp",
    "-p",
    "-o", "KexAlgorithms=curve25519-sha256",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=15",
    src,
    dst,
]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("scp", cmd)

out = bytearray()
sent_pw = False
timed_out = False
deadline = time.time() + timeout_s
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.25)
    if fd in r:
        try:
            chunk = os.read(fd, 65536)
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
        wpid, status = os.waitpid(pid, os.WNOHANG)
        if wpid:
            try:
                os.close(fd)
            except OSError:
                pass
            rc = os.waitstatus_to_exitcode(status)
            sys.stdout.write(out.decode("utf-8", "replace"))
            sys.stdout.flush()
            sys.exit(rc)
else:
    timed_out = True
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass

try:
    os.close(fd)
except OSError:
    pass
rc = 124 if timed_out else 0
try:
    _, status = os.waitpid(pid, 0)
    if not timed_out:
        rc = os.waitstatus_to_exitcode(status)
except ChildProcessError:
    pass

sys.stdout.write(out.decode("utf-8", "replace"))
sys.stdout.flush()
sys.exit(rc)
"""


def _strip_pty_noise(text: str) -> str:
    # Remove echoed password prompt lines and carriage returns
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = []
    for line in cleaned.splitlines():
        low = line.lower()
        if "password:" in low and len(line.strip()) < 80:
            continue
        lines.append(line)
    return "\n".join(lines)


def _extract_marked_json(text: str) -> Dict[str, Any]:
    s = text.replace("\r\n", "\n").replace("\r", "\n")
    i = s.rfind(JSON_BEGIN)
    j = s.rfind(JSON_END)
    if i == -1 or j == -1 or j <= i:
        raise RuntimeError(f"Could not find JSON markers in remote output:\n{s[-2000:]}")
    raw = s[i + len(JSON_BEGIN):j].strip()
    return json.loads(raw)


def ssh_run(
    host: str,
    remote_cmd: str,
    wsl_distro: str = DEFAULT_WSL_DISTRO,
    timeout_s: float = 300.0,
    check: bool = True,
) -> Tuple[int, str]:
    env = _wsl_env()
    if sys.platform == "win32":
        cmd = [
            "wsl", "-d", wsl_distro, "--",
            "python3", "-c", _PTY_SSH_SCRIPT,
            str(timeout_s), host, remote_cmd,
        ]
    else:
        cmd = [
            "python3", "-c", _PTY_SSH_SCRIPT,
            str(timeout_s), host, remote_cmd,
        ]
    proc = subprocess.run(
        cmd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout_s + 30.0,
    )
    out = proc.stdout.decode("utf-8", "replace")
    out = _strip_pty_noise(out)
    if check and proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace")
        raise RuntimeError(
            f"SSH command failed (rc={proc.returncode}): {remote_cmd[:160]}\n"
            f"STDOUT:\n{out[-3000:]}\nSTDERR:\n{err[-1000:]}"
        )
    return proc.returncode, out


def scp_upload(
    local_path: Path,
    remote_path: str,
    host: str,
    wsl_distro: str = DEFAULT_WSL_DISTRO,
    timeout_s: float = 180.0,
) -> None:
    env = _wsl_env()
    src = win_to_wsl_path(local_path)
    dst = f"{host}:{remote_path}"
    if sys.platform == "win32":
        cmd = ["wsl", "-d", wsl_distro, "--", "python3", "-c", _PTY_SCP_SCRIPT, str(timeout_s), src, dst]
    else:
        cmd = ["python3", "-c", _PTY_SCP_SCRIPT, str(timeout_s), src, dst]
    proc = subprocess.run(
        cmd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout_s + 30.0,
    )
    if proc.returncode != 0:
        out = _strip_pty_noise(proc.stdout.decode("utf-8", "replace"))
        err = proc.stderr.decode("utf-8", "replace")
        raise RuntimeError(f"SCP upload failed (rc={proc.returncode}): {local_path} -> {dst}\n{out}\n{err}")


def scp_download(
    remote_path: str,
    local_path: Path,
    host: str,
    wsl_distro: str = DEFAULT_WSL_DISTRO,
    timeout_s: float = 180.0,
) -> None:
    env = _wsl_env()
    local_path.parent.mkdir(parents=True, exist_ok=True)
    src = f"{host}:{remote_path}"
    dst = win_to_wsl_path(local_path)
    if sys.platform == "win32":
        cmd = ["wsl", "-d", wsl_distro, "--", "python3", "-c", _PTY_SCP_SCRIPT, str(timeout_s), src, dst]
    else:
        cmd = ["python3", "-c", _PTY_SCP_SCRIPT, str(timeout_s), src, dst]
    proc = subprocess.run(
        cmd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout_s + 30.0,
    )
    if proc.returncode != 0:
        out = _strip_pty_noise(proc.stdout.decode("utf-8", "replace"))
        err = proc.stderr.decode("utf-8", "replace")
        raise RuntimeError(f"SCP download failed (rc={proc.returncode}): {src} -> {local_path}\n{out}\n{err}")


# ---------------------------------------------------------------------------
# Source tarball creation
# ---------------------------------------------------------------------------

def _tar_filter(tarinfo: tarfile.TarInfo) -> Optional[tarfile.TarInfo]:
    rel = tarinfo.name.replace("\\", "/").lstrip("./")
    if not rel:
        return tarinfo
    parts = rel.split("/")
    if any(p in TAR_EXCLUDE_DIR_NAMES for p in parts):
        return None
    for prefix in TAR_EXCLUDE_REL_PREFIXES:
        if rel == prefix or rel.startswith(prefix + "/"):
            return None
    if tarinfo.isfile():
        low = rel.lower()
        if any(low.endswith(suf) for suf in TAR_EXCLUDE_SUFFIXES):
            return None
    return tarinfo


def create_source_tarball(src_dir: Path, out_path: Path) -> Dict[str, Any]:
    if not src_dir.is_dir():
        raise RuntimeError(f"ZeroTierOne source directory not found: {src_dir}")
    file_count = 0
    with tarfile.open(out_path, "w:gz", format=tarfile.GNU_FORMAT) as tf:
        for root, dirs, files in os.walk(src_dir):
            root_path = Path(root)
            rel_root = root_path.relative_to(src_dir).as_posix()
            # Prune excluded directories early
            pruned_dirs = []
            for d in sorted(dirs):
                if d in TAR_EXCLUDE_DIR_NAMES:
                    continue
                rel_d = d if rel_root == "." else f"{rel_root}/{d}"
                if any(rel_d == p or rel_d.startswith(p + "/") for p in TAR_EXCLUDE_REL_PREFIXES):
                    continue
                pruned_dirs.append(d)
            dirs[:] = pruned_dirs
            for fn in sorted(files):
                low = fn.lower()
                if any(low.endswith(suf) for suf in TAR_EXCLUDE_SUFFIXES):
                    continue
                fp = root_path / fn
                arc = fn if rel_root == "." else f"{rel_root}/{fn}"
                tf.add(fp, arcname=arc, recursive=False, filter=_tar_filter)
                file_count += 1
    return {
        "tar_path": str(out_path),
        "file_count": file_count,
        "size_bytes": out_path.stat().st_size,
        "sha256": sha256_file(out_path),
    }


# ---------------------------------------------------------------------------
# Remote verification helper (uploaded into /tmp/zt-p7-test/verify_runner.py)
# ---------------------------------------------------------------------------

_REMOTE_VERIFY_PY = r'''
import http.client
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

JSON_BEGIN = "__ZT_P7_JSON_BEGIN__"
JSON_END = "__ZT_P7_JSON_END__"


def emit(obj):
    print(JSON_BEGIN)
    print(json.dumps(obj, ensure_ascii=False))
    print(JSON_END)
    sys.stdout.flush()


def http_req(url, method="GET", headers=None, timeout=5.0):
    p = urlparse(url)
    host = p.hostname or "127.0.0.1"
    port = p.port or (443 if p.scheme == "https" else 80)
    path = p.path or "/"
    if p.query:
        path = f"{path}?{p.query}"
    cls = http.client.HTTPSConnection if p.scheme == "https" else http.client.HTTPConnection
    conn = cls(host, port, timeout=timeout)
    try:
        hdrs = {"Connection": "close"}
        if headers:
            hdrs.update(headers)
        conn.request(method, path, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw": raw}
        return resp.status, body
    finally:
        conn.close()


def read_token(node_dir: Path) -> str:
    tok = node_dir / "authtoken.secret"
    if not tok.is_file():
        return ""
    return tok.read_text(encoding="utf-8", errors="replace").strip()


def run_dual_daemon(bin_path: str, planet_path: str, test_root: str, port_a: int, port_b: int, run_sec: float):
    root = Path(test_root)
    node_a = root / "nodeA"
    node_b = root / "nodeB"
    for nd in (node_a, node_b):
        if nd.exists():
            shutil.rmtree(nd, ignore_errors=True)
        nd.mkdir(parents=True, exist_ok=True)
        shutil.copy2(planet_path, nd / "planet")

    # Dynamically extract signaling URL from the planet binary via the patched binary itself
    planet_proc = subprocess.run(
        [bin_path, "--loomix-selftest", "--planet", planet_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=15,
    )
    if planet_proc.returncode != 0:
        raise RuntimeError(f"--planet failed: {planet_proc.stderr.decode('utf-8', 'replace')}")
    planet_info = json.loads(planet_proc.stdout.decode("utf-8", "replace"))
    sig_urls = planet_info.get("signaling_urls") or []
    sig_url = sig_urls[0] if sig_urls else ""

    # Ephemeral room so smoke test never pollutes any production room
    ephemeral_room = f"lmxt-p8-linux-smoke-{int(time.time())}"
    for nd, port in ((node_a, port_a), (node_b, port_b)):
        local_conf = {
            "settings": {
                "primaryPort": port,
                "allowTcpFallbackRelay": False,
                "loomix": {
                    "enabled": True,
                    "kActive": 4,
                    "sWarm": 1,
                    "signalingEnabled": True,
                    "signalingIntervalSec": 5,
                    "signalingRoom": ephemeral_room,
                },
            }
        }
        (nd / "local.conf").write_text(json.dumps(local_conf, indent=2) + "\n", encoding="utf-8")

    # Snapshot signaling /stats before
    sig_stats_before = {}
    if sig_url:
        try:
            st, body = http_req(f"{sig_url.rstrip('/')}/stats", timeout=6.0)
            sig_stats_before = {"url": f"{sig_url.rstrip('/')}/stats", "http_status": st, "body": body}
        except Exception as e:
            sig_stats_before = {"url": f"{sig_url.rstrip('/')}/stats", "error": str(e)}

    log_a = (root / "nodeA.log").open("wb")
    log_b = (root / "nodeB.log").open("wb")
    proc_a = None
    proc_b = None
    result = {
        "planet_world_id": planet_info.get("world_id"),
        "planet_signaling_urls": sig_urls,
        "ephemeral_room": ephemeral_room,
        "port_a": port_a,
        "port_b": port_b,
        "run_sec": run_sec,
        "signaling_stats_before": sig_stats_before,
        "nodeA": {},
        "nodeB": {},
        "signaling_stats_after": {},
        "checks": {},
    }
    try:
        proc_a = subprocess.Popen(
            [bin_path, "-U", f"-p{port_a}", str(node_a)],
            stdout=log_a,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        proc_b = subprocess.Popen(
            [bin_path, "-U", f"-p{port_b}", str(node_b)],
            stdout=log_b,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        result["nodeA"]["pid"] = proc_a.pid
        result["nodeB"]["pid"] = proc_b.pid

        t0 = time.time()
        deadline = t0 + run_sec
        snapshots = {"A": {}, "B": {}}
        while time.time() < deadline:
            time.sleep(2.0)
            for label, nd, port in (("A", node_a, port_a), ("B", node_b, port_b)):
                tok = read_token(nd)
                if not tok:
                    continue
                hdrs = {"X-ZT1-Auth": tok}
                try:
                    st_s, body_s = http_req(f"http://127.0.0.1:{port}/status", headers=hdrs, timeout=4.0)
                    st_h, body_h = http_req(f"http://127.0.0.1:{port}/hysteria", headers=hdrs, timeout=4.0)
                    snapshots[label] = {
                        "elapsed_sec": round(time.time() - t0, 2),
                        "status_http": st_s,
                        "status": body_s,
                        "loomix_http": st_h,
                        "loomix": body_h,
                    }
                except Exception as e:
                    snapshots[label]["last_error"] = str(e)

        result["nodeA"].update(snapshots["A"])
        result["nodeB"].update(snapshots["B"])
        result["nodeA"]["alive_at_end"] = (proc_a.poll() is None)
        result["nodeB"]["alive_at_end"] = (proc_b.poll() is None)

        # Snapshot signaling /stats after
        if sig_url:
            try:
                st, body = http_req(f"{sig_url.rstrip('/')}/stats", timeout=6.0)
                sig_stats_after = {"url": f"{sig_url.rstrip('/')}/stats", "http_status": st, "body": body}
            except Exception as e:
                sig_stats_after = {"url": f"{sig_url.rstrip('/')}/stats", "error": str(e)}
            result["signaling_stats_after"] = sig_stats_after

        # Evaluate checks
        sa = result["nodeA"].get("status") or {}
        sb = result["nodeB"].get("status") or {}
        ha = result["nodeA"].get("loomix") or {}
        hb = result["nodeB"].get("loomix") or {}

        relay_before = ((sig_stats_before.get("body") or {}).get("data_relay_bytes"))
        relay_after = ((result["signaling_stats_after"].get("body") or {}).get("data_relay_bytes"))

        checks = {
            "version_a_is_1_16_2": sa.get("version") == "1.16.2",
            "version_b_is_1_16_2": sb.get("version") == "1.16.2",
            "online_a": bool(sa.get("online")),
            "online_b": bool(sb.get("online")),
            "loomix_running_a": bool(ha.get("running")),
            "loomix_running_b": bool(hb.get("running")),
            "sig_urls_discovered_a": bool(ha.get("signalingUrls")),
            "sig_urls_discovered_b": bool(hb.get("signalingUrls")),
            "sig_registered_a": int(ha.get("signalingSuccess") or 0) > 0,
            "sig_registered_b": int(hb.get("signalingSuccess") or 0) > 0,
            "peers_discovered_a": int(ha.get("signalingPeersDiscovered") or 0) > 0,
            "peers_discovered_b": int(hb.get("signalingPeersDiscovered") or 0) > 0,
            "cap_hellos_a": int(ha.get("capHellosSent") or 0),
            "cap_hellos_b": int(hb.get("capHellosSent") or 0),
            "cap_acks_a": int(ha.get("capAcksSent") or 0),
            "cap_acks_b": int(hb.get("capAcksSent") or 0),
            "active_hyzt_peers_a": int(ha.get("activeLoomixPeers") or 0),
            "active_hyzt_peers_b": int(hb.get("activeLoomixPeers") or 0),
            "data_relay_bytes_before": relay_before,
            "data_relay_bytes_after": relay_after,
            "zero_data_relay": (relay_after == 0),
        }
        result["checks"] = checks
    finally:
        for p in (proc_a, proc_b):
            if p is not None and p.poll() is None:
                try:
                    os.killpg(os.getpgid(p.pid), signal.SIGTERM)
                except Exception:
                    try:
                        p.terminate()
                    except Exception:
                        pass
        deadline_kill = time.time() + 5.0
        for p in (proc_a, proc_b):
            if p is not None:
                while p.poll() is None and time.time() < deadline_kill:
                    time.sleep(0.1)
                if p.poll() is None:
                    try:
                        os.killpg(os.getpgid(p.pid), signal.SIGKILL)
                    except Exception:
                        try:
                            p.kill()
                        except Exception:
                            pass
                    p.wait(timeout=3.0)
        log_a.close()
        log_b.close()
        for label, lp in (("log_tail_a", root / "nodeA.log"), ("log_tail_b", root / "nodeB.log")):
            try:
                txt = lp.read_text(encoding="utf-8", errors="replace")
                result[label] = txt[-2000:]
            except Exception:
                result[label] = ""

    emit(result)


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "dual":
        run_dual_daemon(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), int(sys.argv[6]), float(sys.argv[7]))
    else:
        raise SystemExit(f"Unknown mode: {mode}")
'''


# ---------------------------------------------------------------------------
# Build, verify, cleanup stages
# ---------------------------------------------------------------------------

_REMOTE_SYSINFO_PY = r"""
import json, subprocess

JSON_BEGIN = "__ZT_P7_JSON_BEGIN__"
JSON_END = "__ZT_P7_JSON_END__"
out = {}
for k, pat in (("zerotier", "zerotier-one"), ("loomix", "loomix")):
    r = subprocess.run(["pgrep", "-af", pat], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    lines = [ln for ln in r.stdout.decode("utf-8", "replace").splitlines() if ln.strip()]
    out[k] = lines
print(JSON_BEGIN)
print(json.dumps(out))
print(JSON_END)
"""

_REMOTE_INSPECT_PY = r"""
import hashlib, json, os, stat, subprocess, sys

JSON_BEGIN = "__ZT_P7_JSON_BEGIN__"
JSON_END = "__ZT_P7_JSON_END__"
bp = sys.argv[1]
st = os.stat(bp)
h = hashlib.sha256()
with open(bp, "rb") as f:
    for c in iter(lambda: f.read(1048576), b""):
        h.update(c)

def run(cmd):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return r.returncode, r.stdout.decode("utf-8", "replace").strip()

fc, file_out = run(["file", bp])
lc, ldd_out = run(["ldd", bp])
vc, ver_out = run([bp, "-v"])
cc, compat_out = run([bp, "--loomix-selftest", "--compat-test"])
print(JSON_BEGIN)
print(json.dumps({
    "size_bytes": st.st_size,
    "mode_octal": oct(stat.S_IMODE(st.st_mode)),
    "sha256": h.hexdigest(),
    "file": file_out,
    "ldd": ldd_out,
    "version_rc": vc,
    "version_output": ver_out,
    "compat_rc": cc,
    "compat_output": compat_out,
}))
print(JSON_END)
"""

_REMOTE_CLEANUP_PY = r"""
import json, os, shutil, signal, subprocess, sys, time

JSON_BEGIN = "__ZT_P7_JSON_BEGIN__"
JSON_END = "__ZT_P7_JSON_END__"
keep = (sys.argv[1] == "1")
tdir = sys.argv[2]
bdir = sys.argv[3]

r = subprocess.run(["pgrep", "-af", tdir], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
killed = []
for ln in r.stdout.decode("utf-8", "replace").splitlines():
    parts = ln.strip().split(None, 1)
    if not parts or not parts[0].isdigit():
        continue
    pid = int(parts[0])
    if pid == os.getpid() or "python3" in ln or "pgrep" in ln:
        continue
    try:
        os.kill(pid, signal.SIGTERM)
        killed.append(pid)
    except OSError:
        pass

if killed:
    time.sleep(1.0)
for pid in killed:
    try:
        os.kill(pid, 0)
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass

if not keep:
    for p in (tdir, bdir):
        if os.path.exists(p):
            shutil.rmtree(p, ignore_errors=True)

leftover = []
r2 = subprocess.run(["pgrep", "-af", tdir], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
for ln in r2.stdout.decode("utf-8", "replace").splitlines():
    if "python3" in ln or "pgrep" in ln:
        continue
    leftover.append(ln)

sys_procs = {}
for k, pat in (("zerotier", "zerotier-one"), ("loomix", "loomix")):
    rs = subprocess.run(["pgrep", "-af", pat], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    sys_procs[k] = [ln for ln in rs.stdout.decode("utf-8", "replace").splitlines() if ln.strip()]

print(JSON_BEGIN)
print(json.dumps({
    "killed_pids": killed,
    "leftover_test_procs": leftover,
    "removed_dirs": (not keep),
    "system_procs_after": sys_procs,
}))
print(JSON_END)
"""


def _run_remote_b64_py(
    host: str,
    wsl_distro: str,
    py_code: str,
    argv: List[str],
    timeout_s: float = 60.0,
) -> Dict[str, Any]:
    import shlex
    b64 = base64.b64encode(py_code.encode("utf-8")).decode("ascii")
    arg_str = " ".join(shlex.quote(a) for a in argv)
    cmd = f"python3 -c \"import base64, sys; sys.argv=[sys.argv[0]]+sys.argv[1:]; exec(base64.b64decode('{b64}'))\" {arg_str}"
    _, out = ssh_run(host, cmd, wsl_distro=wsl_distro, timeout_s=timeout_s)
    return _extract_marked_json(out)


def snapshot_system_pids(host: str, wsl_distro: str) -> Dict[str, Any]:
    return _run_remote_b64_py(host, wsl_distro, _REMOTE_SYSINFO_PY, [], timeout_s=30.0)


def parse_build_warnings(build_log: str) -> Dict[str, Any]:
    lines = build_log.splitlines()
    warn_lines = [ln for ln in lines if ": warning:" in ln]
    hyzt_warns = [ln for ln in warn_lines if "ext/loomix" in ln or "loomix_fec_pacer" in ln or "LoomixTransport" in ln]
    return {
        "total_warnings": len(warn_lines),
        "loomix_warnings": len(hyzt_warns),
        "loomix_warning_lines": hyzt_warns[:50],
        "sample_warnings": warn_lines[:30],
    }


def parse_ldd(ldd_text: str) -> Dict[str, Any]:
    libs: List[str] = []
    unexpected: List[str] = []
    for ln in ldd_text.splitlines():
        s = ln.strip()
        if not s:
            continue
        libs.append(s)
        low = s.lower()
        for tok in UNEXPECTED_LIB_TOKENS:
            if tok in low:
                unexpected.append(s)
    return {
        "raw": ldd_text.strip(),
        "libs": libs,
        "unexpected_libs": unexpected,
        "clean_stdlib_only": len(unexpected) == 0,
    }


def stage_build(host: str, wsl_distro: str) -> Dict[str, Any]:
    print("[build] Preparing source tarball...")
    with tempfile.TemporaryDirectory(prefix="zt_p7_tar_") as tmpd:
        tar_path = Path(tmpd) / "zerotier_hysteria.tar.gz"
        tar_info = create_source_tarball(ZT_SRC_DIR, tar_path)
        print(f"[build] Packed {tar_info['file_count']} files ({tar_info['size_bytes']:,} bytes)")

        ssh_run(host, f"rm -rf {REMOTE_BUILD_DIR} && mkdir -p {REMOTE_BUILD_DIR}", wsl_distro=wsl_distro, timeout_s=60.0)
        print(f"[build] Uploading tarball to {host}:{REMOTE_BUILD_DIR}/src.tar.gz ...")
        scp_upload(tar_path, f"{REMOTE_BUILD_DIR}/src.tar.gz", host, wsl_distro=wsl_distro, timeout_s=240.0)

    print("[build] Extracting and compiling with make-linux.mk (ZT_DISABLE_SSO=1 ZT_NONFREE=0)...")
    build_cmd = (
        f"set -e; "
        f"cd {REMOTE_BUILD_DIR}; "
        f"tar -xzf src.tar.gz; "
        f"rm -f src.tar.gz; "
        f"echo '__GCC_VER__' && gcc --version | head -n 1; "
        f"echo '__GXX_VER__' && g++ --version | head -n 1; "
        f"echo '__UNAME__' && uname -srm; "
        f"echo '__NPROC__' && nproc; "
        f"echo '__BUILD_START__'; "
        f"set +e; "
        f"make -f make-linux.mk -j$(nproc) ZT_DISABLE_SSO=1 ZT_NONFREE=0 MINIUPNPC_IS_NEW_ENOUGH=0 CC=gcc CXX=g++ zerotier-one > build.log 2>&1; "
        f"MRC=$?; "
        f"set -e; "
        f"echo '__BUILD_RC__' $MRC; "
        f"echo '__BUILD_LOG_BEGIN__'; "
        f"cat build.log; "
        f"echo '__BUILD_LOG_END__'; "
        f"exit $MRC"
    )
    t0 = time.time()
    rc, out = ssh_run(host, build_cmd, wsl_distro=wsl_distro, timeout_s=600.0, check=False)
    elapsed_sec = round(time.time() - t0, 2)

    if rc != 0:
        print(f"[build] FAILED (rc={rc}, elapsed={elapsed_sec}s). Last 120 lines:")
        tail = "\n".join(out.splitlines()[-120:])
        print(tail)
        raise RuntimeError(f"Remote Linux build failed with rc={rc}")

    def _section(tag: str) -> str:
        m = re.search(rf"{re.escape(tag)}\n([^\n]+)", out)
        return m.group(1).strip() if m else ""

    build_log = ""
    if "__BUILD_LOG_BEGIN__" in out and "__BUILD_LOG_END__" in out:
        build_log = out.split("__BUILD_LOG_BEGIN__", 1)[1].split("__BUILD_LOG_END__", 1)[0]
    warnings = parse_build_warnings(build_log)
    print(
        f"[build] SUCCESS in {elapsed_sec}s | total_warnings={warnings['total_warnings']} "
        f"| loomix_warnings={warnings['loomix_warnings']}"
    )

    return {
        "build_elapsed_sec": elapsed_sec,
        "gcc_version": _section("__GCC_VER__"),
        "gxx_version": _section("__GXX_VER__"),
        "uname": _section("__UNAME__"),
        "nproc": _section("__NPROC__"),
        "tar_info": tar_info,
        "warnings": warnings,
    }


def stage_inspect_and_pull(
    host: str,
    wsl_distro: str,
    remote_bin: str,
    build_meta: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    print(f"[meta] Inspecting {remote_bin} ...")
    raw = _run_remote_b64_py(host, wsl_distro, _REMOTE_INSPECT_PY, [remote_bin], timeout_s=120.0)

    ldd_info = parse_ldd(raw.get("ldd", ""))
    try:
        compat_json = json.loads(raw.get("compat_output", ""))
    except Exception:
        compat_json = {"raw": raw.get("compat_output", "")}

    # Pull binary back to dist/linux-x86_64/zerotier-one if built on remote
    local_sha = ""
    local_size = 0
    if remote_bin.startswith(REMOTE_BUILD_DIR):
        print(f"[meta] Pulling binary to {DIST_BIN} ...")
        scp_download(remote_bin, DIST_BIN, host, wsl_distro=wsl_distro, timeout_s=180.0)
    if DIST_BIN.is_file():
        local_sha = sha256_file(DIST_BIN)
        local_size = DIST_BIN.stat().st_size

    file_out = raw.get("file", "")
    arch_ok = ("ELF 64-bit LSB" in file_out) and ("x86-64" in file_out)
    ver_ok = (raw.get("version_rc") == 0) and (EXPECTED_ZT_VERSION_DISPLAY in raw.get("version_output", ""))
    compat_ok = (raw.get("compat_rc") == 0) and bool(compat_json.get("ok"))
    sha_match = (not local_sha) or (local_sha == raw.get("sha256"))

    meta = {
        "target": "linux-x86_64",
        "remote_host": host,
        "artifact_path": str(DIST_BIN),
        "remote_bin_path": remote_bin,
        "size_bytes": raw.get("size_bytes"),
        "local_size_bytes": local_size,
        "mode_octal": raw.get("mode_octal"),
        "sha256": raw.get("sha256"),
        "local_sha256": local_sha,
        "sha256_match": sha_match,
        "file": file_out,
        "ldd": ldd_info,
        "version_output": raw.get("version_output"),
        "version_rc": raw.get("version_rc"),
        "compat_rc": raw.get("compat_rc"),
        "compat_test": compat_json,
        "build": build_meta,
        "checks": {
            "elf_x86_64_ok": arch_ok,
            "ldd_clean_ok": ldd_info["clean_stdlib_only"],
            "version_ok": ver_ok,
            "compat_ok": compat_ok,
            "sha256_match": sha_match,
        },
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    save_json(RESULTS_DIR / "linux_x64_meta.json", meta)
    print(
        f"[meta] size={meta['size_bytes']} B | sha256={meta['sha256']} | "
        f"version={meta['version_output']} | checks={meta['checks']}"
    )
    return meta


def stage_prepare_test_dir(host: str, wsl_distro: str, remote_bin: str) -> str:
    ssh_run(
        host,
        f"rm -rf {REMOTE_TEST_DIR} && mkdir -p {REMOTE_TEST_DIR} && "
        f"cp -f {remote_bin} {REMOTE_TEST_DIR}/zerotier-one && chmod 755 {REMOTE_TEST_DIR}/zerotier-one",
        wsl_distro=wsl_distro,
        timeout_s=60.0,
    )
    # Try read-only copy of remote /var/lib/zerotier-one/planet first
    rc, _ = ssh_run(
        host,
        f"cp /var/lib/zerotier-one/planet {REMOTE_TEST_DIR}/planet && chmod 644 {REMOTE_TEST_DIR}/planet",
        wsl_distro=wsl_distro,
        timeout_s=30.0,
        check=False,
    )
    if rc != 0:
        if not LOCAL_PLANET_FALLBACK.is_file():
            raise RuntimeError(
                f"Cannot read /var/lib/zerotier-one/planet on remote and local fallback missing: {LOCAL_PLANET_FALLBACK}"
            )
        print(f"[verify] Remote planet unreadable, uploading read-only copy from {LOCAL_PLANET_FALLBACK} ...")
        scp_upload(LOCAL_PLANET_FALLBACK, f"{REMOTE_TEST_DIR}/planet", host, wsl_distro=wsl_distro, timeout_s=60.0)
    return f"{REMOTE_TEST_DIR}/zerotier-one"


def stage_selftests(host: str, wsl_distro: str, test_bin: str) -> Dict[str, Any]:
    results: Dict[str, Any] = {}

    # 1. Planet extraction
    print("[verify] Running --loomix-selftest --planet ...")
    rc, out = ssh_run(
        host,
        f"{test_bin} --loomix-selftest --planet {REMOTE_TEST_DIR}/planet",
        wsl_distro=wsl_distro,
        timeout_s=30.0,
        check=False,
    )
    try:
        planet_json = json.loads(out[out.find("{"):out.rfind("}") + 1])
    except Exception:
        planet_json = {"valid": False, "rc": rc, "raw": out}
    planet_json["rc"] = rc
    save_json(RESULTS_DIR / "linux_x64_planet.json", planet_json)
    results["planet"] = planet_json
    print(f"[verify] planet valid={planet_json.get('valid')} roots={len(planet_json.get('roots') or [])} sig_urls={planet_json.get('signaling_urls')}")

    # 2. A/B QoS benchmarks
    cases = [
        ("linux_x64_selftest_55m_loss5.json", 55, 8, 30, 0.05, 5.0, 0.80),
        ("linux_x64_selftest_55m_loss10.json", 55, 8, 30, 0.10, 5.0, 0.80),
        ("linux_x64_selftest_20m_loss5.json", 20, 8, 30, 0.05, 5.0, 0.80),
    ]
    for fname, rate, dur, rtt, loss, blk_mbps, blk_drop in cases:
        print(f"[verify] Running bench {fname} (rate={rate}M, dur={dur}s, rtt={rtt}ms, loss={loss}) ...")
        cmd = (
            f"{test_bin} --loomix-selftest --bench "
            f"--rate-mbps {rate} --duration {dur} --rtt-ms {rtt} "
            f"--loss {loss} --block-mbps {blk_mbps} --block-drop {blk_drop} --mode both"
        )
        rc, out = ssh_run(host, cmd, wsl_distro=wsl_distro, timeout_s=120.0, check=False)
        try:
            bj = json.loads(out[out.find("{"):out.rfind("}") + 1])
        except Exception:
            bj = {"error": f"parse failed (rc={rc})", "raw": out[-2000:]}
        bj["rc"] = rc
        save_json(RESULTS_DIR / fname, bj)
        results[fname] = bj
        b = bj.get("baseline") or {}
        h = bj.get("loomix") or {}
        print(
            f"[verify] {fname}: "
            f"base=({b.get('goodput_mbps')}M, loss={b.get('loss_rate')}, trips={b.get('trips')}) | "
            f"hyzt=({h.get('goodput_mbps')}M, pre={h.get('loss_rate')}, post={h.get('post_fec_loss')}, "
            f"trips={h.get('trips')}, max_tuple={h.get('max_tuple_mbps')}M, p95={h.get('rtt_p95_ms')}ms)"
        )

    return results


def stage_dual_daemon(host: str, wsl_distro: str, test_bin: str, run_sec: float = 20.0) -> Dict[str, Any]:
    print(f"[dual] Uploading remote verify_runner.py and launching nodeA:{DAEMON_A_PORT} + nodeB:{DAEMON_B_PORT} ({run_sec}s) ...")
    with tempfile.TemporaryDirectory(prefix="zt_p7_vpy_") as tmpd:
        vpy = Path(tmpd) / "verify_runner.py"
        vpy.write_text(_REMOTE_VERIFY_PY, encoding="utf-8")
        scp_upload(vpy, f"{REMOTE_TEST_DIR}/verify_runner.py", host, wsl_distro=wsl_distro, timeout_s=60.0)

    cmd = (
        f"python3 {REMOTE_TEST_DIR}/verify_runner.py dual "
        f"{test_bin} {REMOTE_TEST_DIR}/planet {REMOTE_TEST_DIR} {DAEMON_A_PORT} {DAEMON_B_PORT} {run_sec}"
    )
    _, out = ssh_run(host, cmd, wsl_distro=wsl_distro, timeout_s=run_sec + 90.0)
    data = _extract_marked_json(out)
    save_json(RESULTS_DIR / "linux_x64_dual_daemon.json", data)
    print(f"[dual] checks={data.get('checks')}")
    return data


def stage_cleanup(host: str, wsl_distro: str, keep_remote: bool, baseline_pids: Dict[str, Any]) -> Dict[str, Any]:
    print("[cleanup] Terminating any leftover /tmp/zt-p7-test processes and checking system daemons ...")
    info = _run_remote_b64_py(
        host,
        wsl_distro,
        _REMOTE_CLEANUP_PY,
        ["1" if keep_remote else "0", REMOTE_TEST_DIR, REMOTE_BUILD_DIR],
        timeout_s=60.0,
    )
    info["system_procs_before"] = baseline_pids
    print(f"[cleanup] leftover={info['leftover_test_procs']} removed_dirs={info['removed_dirs']}")
    return info


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="Build and verify patched ZeroTierOne 1.16.2+loomix on Linux x86_64.")
    ap.add_argument("--remote-host", default=DEFAULT_REMOTE_HOST, help="Remote SSH target (default: <NODE_USER>@10.0.0.219)")
    ap.add_argument("--wsl-distro", default=DEFAULT_WSL_DISTRO, help="WSL distro name (default: Ubuntu-24.04)")
    ap.add_argument("--skip-build", action="store_true", help="Skip upload & compile; use existing remote build binary")
    ap.add_argument("--verify-only", action="store_true", help="Upload local dist/linux-x86_64/zerotier-one and run verification only")
    ap.add_argument("--build-only", action="store_true", help="Compile, inspect, pull binary, and skip selftest/dual-daemon")
    ap.add_argument("--dual-duration", type=float, default=20.0, help="Dual-daemon soak duration in seconds (default: 20)")
    ap.add_argument("--keep-remote", action="store_true", help="Keep remote /tmp directories for debugging")
    args = ap.parse_args()

    if not os.environ.get("NODE_PW"):
        print("ERROR: NODE_PW environment variable is not set (never hardcode passwords).", file=sys.stderr)
        return 2

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    baseline_pids = snapshot_system_pids(args.remote_host, args.wsl_distro)
    print(f"[init] Baseline system PIDs snapshot: {baseline_pids}")

    build_meta: Optional[Dict[str, Any]] = None
    remote_bin = f"{REMOTE_BUILD_DIR}/zerotier-one"

    try:
        if args.verify_only:
            if not DIST_BIN.is_file():
                raise RuntimeError(f"--verify-only requires existing local binary: {DIST_BIN}")
            ssh_run(args.remote_host, f"rm -rf {REMOTE_TEST_DIR} && mkdir -p {REMOTE_TEST_DIR}", wsl_distro=args.wsl_distro)
            remote_bin = f"{REMOTE_TEST_DIR}/zerotier-one"
            print(f"[verify-only] Uploading {DIST_BIN} -> {remote_bin} ...")
            scp_upload(DIST_BIN, remote_bin, args.remote_host, wsl_distro=args.wsl_distro)
            ssh_run(args.remote_host, f"chmod 755 {remote_bin}", wsl_distro=args.wsl_distro)
        elif not args.skip_build:
            build_meta = stage_build(args.remote_host, args.wsl_distro)

        meta = stage_inspect_and_pull(args.remote_host, args.wsl_distro, remote_bin, build_meta)

        if not args.build_only:
            test_bin = stage_prepare_test_dir(args.remote_host, args.wsl_distro, remote_bin)
            stage_selftests(args.remote_host, args.wsl_distro, test_bin)
            stage_dual_daemon(args.remote_host, args.wsl_distro, test_bin, run_sec=args.dual_duration)
    finally:
        cleanup_info = stage_cleanup(args.remote_host, args.wsl_distro, args.keep_remote, baseline_pids)
        # Attach cleanup audit to dual daemon JSON if present
        dd_path = RESULTS_DIR / "linux_x64_dual_daemon.json"
        if dd_path.is_file():
            try:
                dd = json.loads(dd_path.read_text(encoding="utf-8"))
                dd["cleanup"] = cleanup_info
                save_json(dd_path, dd)
            except Exception:
                pass

    print("[done] All requested stages completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
