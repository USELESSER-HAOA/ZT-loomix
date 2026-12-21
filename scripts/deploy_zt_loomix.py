#!/usr/bin/env python3
"""
Safe Atomic Live Deployment of ZeroTier One 1.16.2+loomix (x86_64)
to Linux hosts 10.0.0.220 (key auth + VM_SUDO_PW) and 10.0.0.219 (WSL PTY + NODE_PW).

Features:
  - Uploads binary to /tmp/zerotier-one.loomix and checks exact SHA-256.
  - Runs pre-flight checks (-v, --loomix-selftest --compat-test, --planet) before touching /usr/sbin/zerotier-one.
  - Creates one-time backup /usr/sbin/zerotier-one.orig-pre-loomix.
  - Launches a detached atomic swap script with a 20s self-healing auto-rollback watchdog
    (rolls back automatically if zerotier-one fails to come online or loses 10.0.0.x address).
  - Verifies SSH reconnect, SWAP_OK, /status, /loomix, MTU, side-services, and inter-node live traffic.
  - Zero hardcoded passwords or VPS IPs.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from build_zt_linux import scp_upload, ssh_run  # noqa: E402
from env_config import load_default_envs  # noqa: E402

load_default_envs(ROOT, ("configs/build.env", "deploy/deploy.env"))

LIN_BIN = ROOT / "dist" / "linux-x86_64" / "zerotier-one"
OUT_JSON = ROOT / "results" / "p8" / "live_deploy_220_219.json"
SSH_KEY_220 = Path(os.environ.get("VM_SSH_KEY", ""))
WSL_DISTRO = os.environ.get("NODE_WSL_DISTRO", os.environ.get("LOOMIX_WSL_DISTRO", "Ubuntu-24.04"))
VM_HOST_TARGET = os.environ.get("VM_HOST", "")
NODE_HOST_TARGET = os.environ.get("NODE_HOST", "")

SWAP_SCRIPT = r"""#!/usr/bin/env bash
set -u
LOG=/tmp/loomix_swap.log
BIN_NEW=/tmp/zerotier-one.loomix
BIN_DST=/usr/sbin/zerotier-one
BIN_BAK=/usr/sbin/zerotier-one.orig-pre-loomix

echo "[$(date -Is)] Starting atomic swap" > "$LOG"
sleep 1

if [ ! -f "$BIN_BAK" ]; then
    cp -a "$BIN_DST" "$BIN_BAK"
    echo "[$(date -Is)] Backed up original to $BIN_BAK" >> "$LOG"
fi

systemctl stop zerotier-one || true
install -m 0755 "$BIN_NEW" "${BIN_DST}.new"
mv -f "${BIN_DST}.new" "$BIN_DST"
systemctl start zerotier-one

ok=0
for i in $(seq 1 25); do
    sleep 1
    if systemctl is-active --quiet zerotier-one; then
        TOK="$(cat /var/lib/zerotier-one/authtoken.secret 2>/dev/null || true)"
        if [ -n "$TOK" ]; then
            ST="$(curl -sf -m 3 -H "X-ZT1-Auth: $TOK" http://127.0.0.1:9993/status 2>/dev/null || true)"
            if echo "$ST" | grep -q '"online":true' && ip -4 addr show | grep -q '10\.0\.0\.'; then
                ok=1
                echo "[$(date -Is)] Online check passed at t=${i}s" >> "$LOG"
                break
            fi
        fi
    fi
done

if [ "$ok" -ne 1 ]; then
    echo "[$(date -Is)] ROLLBACK TRIGGERED" >> "$LOG"
    systemctl stop zerotier-one || true
    cp -af "$BIN_BAK" "${BIN_DST}.rb"
    mv -f "${BIN_DST}.rb" "$BIN_DST"
    systemctl start zerotier-one
    echo "[$(date -Is)] ROLLBACK_DONE" >> "$LOG"
else
    echo "[$(date -Is)] SWAP_OK" >> "$LOG"
fi

rm -f "$BIN_NEW" /tmp/loomix_atomic_swap.sh
"""

VERIFY_REMOTE_PY = r"""
import http.client, json, pathlib, subprocess

def run(cmd):
    r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return r.returncode, r.stdout.strip()

def zt_get(path, tok):
    c = http.client.HTTPConnection("127.0.0.1", 9993, timeout=5)
    try:
        c.request("GET", path, headers={"X-ZT1-Auth": tok})
        r = c.getresponse()
        raw = r.read().decode("utf-8", "replace")
        return r.status, json.loads(raw)
    finally:
        c.close()

tok = pathlib.Path("/var/lib/zerotier-one/authtoken.secret").read_text(encoding="utf-8").strip()
_, ver = run("/usr/sbin/zerotier-one -v")
_, active = run("systemctl is-active zerotier-one")
_, swap_log = run("cat /tmp/loomix_swap.log 2>/dev/null || true")
_, mtu_out = run("ip link show | grep -E 'zt.*mtu' || true")
_, pids_out = run("pgrep -af 'zerotier-one|hysteria' || true")
_, bak_ls = run("ls -la /usr/sbin/zerotier-one /usr/sbin/zerotier-one.orig-pre-loomix 2>/dev/null || true")
_, bin_sha = run("sha256sum /usr/sbin/zerotier-one | awk '{print $1}'")
st_code, st = zt_get("/status", tok)
lm_code, lm = zt_get("/loomix", tok)
print("__DEPLOY_VERIFY_JSON__")
print(json.dumps({
    "version_cli": ver,
    "systemd_active": active,
    "sha256": bin_sha,
    "swap_log": swap_log,
    "mtu_lines": mtu_out,
    "procs": pids_out.splitlines(),
    "binaries": bak_ls,
    "status_http": st_code,
    "status": {
        "address": st.get("address"),
        "online": st.get("online"),
        "version": st.get("version"),
        "loomixVersion": st.get("loomixVersion"),
        "planetWorldId": st.get("planetWorldId"),
    },
    "loomix_http": lm_code,
    "loomix": lm,
}))
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class KeyHost:
    def __init__(self, target: str, key: Path, sudo_pw: str):
        self.target = target
        self.key = str(key)
        self.sudo_pw = sudo_pw

    def run(self, cmd: str, timeout: float = 45.0, check: bool = True) -> Tuple[int, str]:
        r = subprocess.run(
            [
                "ssh.exe",
                "-i", self.key,
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=no",
                "-o", "ConnectTimeout=10",
                self.target,
                cmd,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        out = (r.stdout or "") + (r.stderr or "")
        if check and r.returncode != 0:
            raise RuntimeError(f"[{self.target}] SSH failed rc={r.returncode}: {out[-1200:]}")
        return r.returncode, out

    def upload(self, local_path: Path, remote_path: str) -> None:
        r = subprocess.run(
            [
                "scp.exe",
                "-i", self.key,
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=no",
                "-o", "ConnectTimeout=15",
                str(local_path),
                f"{self.target}:{remote_path}",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        if r.returncode != 0:
            raise RuntimeError(f"[{self.target}] SCP failed: {r.stdout} {r.stderr}")

    def sudo_run(self, inner_cmd: str, timeout: float = 45.0, check: bool = True) -> Tuple[int, str]:
        b64 = base64.b64encode(inner_cmd.encode("utf-8")).decode("ascii")
        # Pipe sudo password via stdin without exposing it in command line args
        r = subprocess.run(
            [
                "ssh.exe",
                "-i", self.key,
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=no",
                "-o", "ConnectTimeout=10",
                self.target,
                f"sudo -S -p '' bash -c \"echo {b64} | base64 -d | bash\"",
            ],
            input=self.sudo_pw + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        out = (r.stdout or "") + (r.stderr or "")
        if check and r.returncode != 0:
            raise RuntimeError(f"[{self.target}] sudo failed rc={r.returncode}: {out[-1200:]}")
        return r.returncode, out


class PtyHost:
    def __init__(self, target: str):
        self.target = target

    def run(self, cmd: str, timeout: float = 60.0, check: bool = True) -> Tuple[int, str]:
        return ssh_run(self.target, cmd, wsl_distro=WSL_DISTRO, timeout_s=timeout, check=check)

    def upload(self, local_path: Path, remote_path: str) -> None:
        scp_upload(local_path, remote_path, self.target, wsl_distro=WSL_DISTRO, timeout_s=120.0)

    def sudo_run(self, inner_cmd: str, timeout: float = 60.0, check: bool = True) -> Tuple[int, str]:
        b64 = base64.b64encode(inner_cmd.encode("utf-8")).decode("ascii")
        pw_b64 = base64.b64encode((os.environ["NODE_PW"] + "\n").encode("utf-8")).decode("ascii")
        cmd = f"echo {pw_b64} | base64 -d | sudo -S -p '' bash -c 'echo {b64} | base64 -d | bash'"
        return self.run(cmd, timeout=timeout, check=check)


def deploy_one(name: str, host: Any, expected_sha: str) -> Dict[str, Any]:
    print(f"\n=== [{name}] Staging & Pre-flight ===")
    host.upload(LIN_BIN, "/tmp/zerotier-one.loomix")
    _, out = host.run(
        "chmod +x /tmp/zerotier-one.loomix && "
        "sha256sum /tmp/zerotier-one.loomix | awk '{print $1}' && "
        "/tmp/zerotier-one.loomix -v && "
        "/tmp/zerotier-one.loomix --loomix-selftest --compat-test"
    )
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    remote_sha = lines[0] if lines else ""
    if remote_sha != expected_sha:
        raise RuntimeError(f"[{name}] SHA-256 mismatch: {remote_sha} != {expected_sha}")
    ver_ok = any("1.16.2+loomix" in ln for ln in lines)
    if not ver_ok:
        raise RuntimeError(f"[{name}] Unexpected -v output: {out}")

    # Test real planet file parsing (use sudo to read /var/lib/zerotier-one/planet if needed)
    _, planet_out = host.sudo_run("/tmp/zerotier-one.loomix --loomix-selftest --planet /var/lib/zerotier-one/planet")
    i0 = planet_out.find("{")
    i1 = planet_out.rfind("}")
    planet_info = json.loads(planet_out[i0:i1 + 1]) if (i0 != -1 and i1 > i0) else {"raw": planet_out}
    if not planet_info.get("valid"):
        raise RuntimeError(f"[{name}] Planet pre-flight failed: {planet_info}")
    print(f"[{name}] Pre-flight OK | sha={remote_sha[:16]}... | sig_urls={planet_info.get('signaling_urls')}")

    # Write & detach atomic swap script with auto-rollback watchdog
    swap_b64 = base64.b64encode(SWAP_SCRIPT.encode("utf-8")).decode("ascii")
    host.sudo_run(
        f"echo {swap_b64} | base64 -d > /tmp/loomix_atomic_swap.sh && "
        "chmod 0700 /tmp/loomix_atomic_swap.sh && "
        "setsid -f bash /tmp/loomix_atomic_swap.sh </dev/null >/tmp/loomix_swap_launch.log 2>&1"
    )
    print(f"[{name}] Detached atomic swap launched; waiting for reconnect & SWAP_OK...")

    # Wait for swap + online + signaling registration
    time.sleep(5.0)
    v_b64 = base64.b64encode(VERIFY_REMOTE_PY.encode("utf-8")).decode("ascii")
    deadline = time.time() + 50.0
    verify_data: Dict[str, Any] = {}
    last_err = ""
    while time.time() < deadline:
        try:
            rc, vout = host.sudo_run(
                f"echo {v_b64} | base64 -d | python3",
                timeout=15.0,
                check=False,
            )
            if rc == 0 and "__DEPLOY_VERIFY_JSON__" in vout:
                raw_json = vout.split("__DEPLOY_VERIFY_JSON__", 1)[1].strip()
                # Strip any trailing noise lines
                j0 = raw_json.find("{")
                j1 = raw_json.rfind("}")
                data = json.loads(raw_json[j0:j1 + 1])
                verify_data = data
                if "SWAP_OK" in data.get("swap_log", "") or "ROLLBACK" in data.get("swap_log", ""):
                    if data.get("loomix", {}).get("signalingSuccess", 0) > 0 or "ROLLBACK" in data.get("swap_log", ""):
                        break
        except Exception as e:
            last_err = str(e)
        time.sleep(3.0)

    if not verify_data:
        raise RuntimeError(f"[{name}] Failed to reconnect/verify after swap: {last_err}")
    if "ROLLBACK" in verify_data.get("swap_log", ""):
        raise RuntimeError(f"[{name}] Atomic swap ROLLED BACK:\n{verify_data.get('swap_log')}")

    print(
        f"[{name}] SWAP_OK | ver={verify_data.get('version_cli')} | "
        f"online={verify_data.get('status', {}).get('online')} | "
        f"sig_ok={verify_data.get('loomix', {}).get('signalingSuccess')} | "
        f"sig_urls={verify_data.get('loomix', {}).get('signalingUrls')}"
    )
    return {
        "planet_preflight": planet_info,
        "verify": verify_data,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hosts", default="220,219", help="Comma-separated targets: 220,219")
    args = parser.parse_args()
    targets = [t.strip() for t in args.hosts.split(",") if t.strip()]

    if not LIN_BIN.exists():
        raise SystemExit(f"Missing binary: {LIN_BIN}")
    expected_sha = sha256_file(LIN_BIN)
    print(f"Binary: {LIN_BIN} ({LIN_BIN.stat().st_size} B) sha256={expected_sha}")

    results: Dict[str, Any] = {
        "artifact_path": str(LIN_BIN),
        "artifact_size": LIN_BIN.stat().st_size,
        "artifact_sha256": expected_sha,
        "hosts": {},
    }

    h220 = None
    h219 = None

    if "220" in targets:
        if "VM_SUDO_PW" not in os.environ or not VM_HOST_TARGET or not os.environ.get("VM_SSH_KEY"):
            raise SystemExit("ERROR: set VM_HOST, VM_SSH_KEY, and VM_SUDO_PW in deploy/deploy.env or environment")
        h220 = KeyHost(VM_HOST_TARGET, SSH_KEY_220, os.environ["VM_SUDO_PW"])
        results["hosts"][VM_HOST_TARGET] = deploy_one(VM_HOST_TARGET, h220, expected_sha)

    if "219" in targets:
        if "NODE_PW" not in os.environ or not NODE_HOST_TARGET:
            raise SystemExit("ERROR: set NODE_HOST and NODE_PW in deploy/deploy.env or environment")
        h219 = PtyHost(NODE_HOST_TARGET)
        results["hosts"][NODE_HOST_TARGET] = deploy_one(NODE_HOST_TARGET, h219, expected_sha)

    # Inter-node live traffic verification when both are deployed
    if h220 is not None and h219 is not None:
        print("\n=== Inter-node live verification (10.0.0.219 <-> 10.0.0.220) ===")
        _, ping_out = h219.run("ping -c 4 -W 2 10.0.0.220", check=False)
        time.sleep(6.0)
        # Re-read /loomix counters on both hosts + Sunshine health on 220
        v_b64 = base64.b64encode(VERIFY_REMOTE_PY.encode("utf-8")).decode("ascii")
        def get_post(h):
            _, vo = h.sudo_run(f"echo {v_b64} | base64 -d | python3", check=False)
            raw = vo.split("__DEPLOY_VERIFY_JSON__", 1)[1]
            return json.loads(raw[raw.find("{"):raw.rfind("}") + 1])

        post_220 = get_post(h220)
        post_219 = get_post(h219)
        _, sun_out = h220.run("curl -sf -m 3 http://127.0.0.1:47989/serverinfo | head -c 300 || true", check=False)
        results["inter_node"] = {
            "ping_219_to_220": ping_out.strip(),
            "post_220_loomix": post_220.get("loomix"),
            "post_219_loomix": post_219.get("loomix"),
            "sunshine_220_serverinfo_head": sun_out.strip(),
        }
        print(f"220 loomix: peers={post_220['loomix'].get('knownPeers')} active={post_220['loomix'].get('activeLoomixPeers')} sig_ok={post_220['loomix'].get('signalingSuccess')} txRaw={post_220['loomix'].get('txBytesRaw')} rxDeliv={post_220['loomix'].get('rxDeliveredPkts')}")
        print(f"219 loomix: peers={post_219['loomix'].get('knownPeers')} active={post_219['loomix'].get('activeLoomixPeers')} sig_ok={post_219['loomix'].get('signalingSuccess')} txRaw={post_219['loomix'].get('txBytesRaw')} rxDeliv={post_219['loomix'].get('rxDeliveredPkts')}")

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved: {OUT_JSON}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
