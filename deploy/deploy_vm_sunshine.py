#!/usr/bin/env python3
"""One-click deployment suite for HysteriaNet Pure-C Bridge + ZT Mesh on an Ubuntu Sunshine VM.

Target default: ``<VM_USER>@10.0.0.220`` (real Sunshine host, ``hostname=Elysia``).

Security guarantees:
  - ZERO hardcoded passwords anywhere in this script.
  - When ``--auth password`` is used, credentials are read strictly from
    ``os.environ["VM_PW"]`` and ``os.environ["VM_SUDO_PW"]`` (falling back to
    ``VM_PW`` for sudo if ``VM_SUDO_PW`` is unset), and are redacted from logs.
  - When ``--auth key`` is used, native ``ssh`` (``ssh.exe`` on Windows) runs
    with ``-i <path> -o BatchMode=yes``; ``sudo -S`` reads strictly from
    ``os.environ["VM_SUDO_PW"]`` (if unset, uses passwordless ``sudo -n``).
  - Never attempts to bypass SSH access controls.
  - Safely tunes ``/home/h2so4/.config/sunshine/sunshine.conf`` by creating a
    timestamped backup ``sunshine.conf.bak.hysterianet.<ts>``, ONLY setting
    ``fec_percentage = 0`` and ensuring ``nvenc_vbv_increase = 0`` (never
    touching ``sunshine_state.json``, ``credentials/``, or paired clients).
    Only restarts user systemd ``sunshine.service`` (with ``XDG_RUNTIME_DIR``)
    if ``/serverinfo`` reports ``SUNSHINE_SERVER_FREE``.

Usage:
    python deploy/deploy_vm_sunshine.py --dry-run
    python deploy/deploy_vm_sunshine.py --host <VM_USER>@10.0.0.220 --auth key --identity-file ~/.ssh/id_ed25519
    VM_PW=... VM_SUDO_PW=... python3 deploy/deploy_vm_sunshine.py --host <VM_USER>@10.0.0.220 --auth password
"""

from __future__ import annotations

import argparse
import base64
import io
import ipaddress
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import time
from typing import Dict, List, Optional, Tuple

try:
    import pty
    import select
except ImportError:
    pty = None  # type: ignore[assignment]
    select = None  # type: ignore[assignment]


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_HOST = os.environ.get("VM_HOST", "<VM_USER>@<VM_ZT_IP>")
DEFAULT_REMOTE_DIR = "/opt/hysterianet"
DEFAULT_SIG_URL = os.environ.get("LOOMIX_SIG_URL", "http://<VPS_PUBLIC_IP>/loomix-sig")
DEFAULT_ROOM = os.environ.get("LOOMIX_MESH_ROOM", "zt-mesh-<ZT_NETWORK_ID>")
DEFAULT_EXPECTED_HOSTNAME = os.environ.get("VM_EXPECTED_HOSTNAME", "<VM_HOSTNAME>")

UPLOAD_PATHS = (
    "src/hysterianet",
    "native",
    "configs",
    "deploy/systemd",
)

EXPECTED_NATIVE_ARTIFACTS = (
    "native/build/libhysteria_native.so",
    "native/build/hysteria_udp",
    "native/build/hysteria_bridge",
)

UFW_RULES_ZT_ONLY = (
    ("35999/udp", "HysteriaNet ZT mesh discovery UDP"),
    ("36000:36255/udp", "HysteriaNet pure-C bridge multi-tuple UDP pool"),
    ("37984/tcp", "HysteriaNet bridge Sunshine HTTPS mTLS passthrough"),
    ("37989/tcp", "HysteriaNet bridge Sunshine HTTP passthrough"),
    ("38010/tcp", "HysteriaNet bridge Sunshine RTSP passthrough"),
)

SYSTEMD_UNITS = (
    "hysteria-zt-mesh.service",
    "hysteria-bridge-host.service",
)


def _split_user_host(spec: str) -> Tuple[str, str]:
    text = spec.strip()
    if "@" in text:
        user, host = text.rsplit("@", 1)
        return user.strip(), host.strip()
    return "h2so4", text


def _infer_zt_ip(host: str, override: str) -> str:
    if override:
        return override.strip()
    try:
        ipaddress.IPv4Address(host)
        return host
    except ValueError:
        return "10.0.0.220"


def _should_exclude_relpath(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if "__pycache__" in parts:
        return True
    if rel_posix.endswith((".pyc", ".pyo")):
        return True
    # Never upload Windows-built binaries into Linux remote build directory
    if rel_posix.startswith("native/build/") or rel_posix == "native/build":
        return True
    return False


def collect_upload_files(repo_root: pathlib.Path = REPO_ROOT) -> List[Tuple[pathlib.Path, str]]:
    """Collect (local_path, archive_rel_posix) pairs for deployment upload."""
    items: List[Tuple[pathlib.Path, str]] = []
    for rel_dir in UPLOAD_PATHS:
        base = repo_root / rel_dir
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel_posix = p.relative_to(repo_root).as_posix()
            if _should_exclude_relpath(rel_posix):
                continue
            items.append((p, rel_posix))
    return items


def build_tar_gz_bytes(files: List[Tuple[pathlib.Path, str]]) -> bytes:
    """Create a deterministic gzipped tar archive in memory."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for local_path, arcname in files:
            info = tf.gettarinfo(str(local_path), arcname=arcname)
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            with local_path.open("rb") as fh:
                tf.addfile(info, fh)
    return buf.getvalue()


def _redact(text: str, secrets: Tuple[str, ...]) -> str:
    out = text
    for sec in secrets:
        if sec:
            out = out.replace(sec, "[REDACTED]")
    return out


class RemoteExecutor:
    """Minimal SSH wrapper supporting key auth (subprocess) and password auth (POSIX pty)."""

    def __init__(
        self,
        *,
        user: str,
        host: str,
        port: int,
        auth: str,
        identity_file: str = "",
        password: str = "",
        sudo_password: str = "",
    ) -> None:
        self.user = user
        self.host = host
        self.port = int(port)
        self.auth = auth
        self.identity_file = identity_file
        self.password = password
        self.sudo_password = sudo_password
        self._ssh_bin = shutil.which("ssh") or "ssh"

    def _base_ssh_args(self) -> List[str]:
        args = [
            self._ssh_bin,
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "ConnectTimeout=10",
            "-p",
            str(self.port),
        ]
        if self.auth == "key":
            args.extend(["-o", "BatchMode=yes"])
            if self.identity_file:
                args.extend(["-i", self.identity_file])
        else:
            args.extend(["-o", "NumberOfPasswordPrompts=1"])
        args.append(f"{self.user}@{self.host}")
        return args

    def run(
        self,
        remote_cmd: str,
        *,
        stdin_bytes: Optional[bytes] = None,
        timeout_sec: float = 120.0,
    ) -> Tuple[int, str]:
        if self.auth == "key":
            cmd = self._base_ssh_args() + [remote_cmd]
            proc = subprocess.run(
                cmd,
                input=stdin_bytes,
                capture_output=True,
                timeout=timeout_sec,
                check=False,
            )
            combined = (proc.stdout or b"") + (proc.stderr or b"")
            return proc.returncode, _redact(
                combined.decode("utf-8", errors="replace"),
                (self.password, self.sudo_password),
            )

        if pty is None or select is None:
            raise RuntimeError(
                "--auth password requires POSIX pty (run inside WSL2/Linux python3), "
                "or switch to --auth key"
            )
        if stdin_bytes is not None:
            raise RuntimeError("stdin_bytes is unsupported in pty password mode; use chunked base64 upload")

        ssh_cmd = self._base_ssh_args() + [remote_cmd]
        pid, fd = pty.fork()
        if pid == 0:
            os.execvp("ssh", ssh_cmd)

        buf = bytearray()
        sent_pw = False
        sent_sudo = False
        deadline = time.time() + timeout_sec
        exit_status = -1

        while time.time() < deadline:
            rlist, _, _ = select.select([fd], [], [], 0.25)
            if rlist:
                try:
                    chunk = os.read(fd, 8192)
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
                low = bytes(buf).lower()
                if not sent_pw and (b"password:" in low or b"passphrase" in low):
                    os.write(fd, (self.password + "\n").encode("utf-8"))
                    sent_pw = True
                elif sent_pw and not sent_sudo and b"[sudo] password" in low:
                    os.write(fd, (self.sudo_password + "\n").encode("utf-8"))
                    sent_sudo = True
            else:
                wpid, status = os.waitpid(pid, os.WNOHANG)
                if wpid != 0:
                    exit_status = os.waitstatus_to_exitcode(status)
                    while True:
                        r2, _, _ = select.select([fd], [], [], 0.05)
                        if not r2:
                            break
                        try:
                            chunk = os.read(fd, 8192)
                        except OSError:
                            break
                        if not chunk:
                            break
                        buf.extend(chunk)
                    break

        if exit_status == -1:
            try:
                _, status = os.waitpid(pid, 0)
                exit_status = os.waitstatus_to_exitcode(status)
            except ChildProcessError:
                pass

        try:
            os.close(fd)
        except OSError:
            pass

        text = bytes(buf).decode("utf-8", errors="replace")
        return exit_status, _redact(text, (self.password, self.sudo_password))

    def sudo_prefix(self) -> str:
        if self.user == "root":
            return ""
        if self.sudo_password:
            return "sudo -S -p '' "
        return "sudo -n "

    def run_sudo(
        self,
        remote_cmd: str,
        *,
        timeout_sec: float = 120.0,
    ) -> Tuple[int, str]:
        """Run a privileged command via sudo without colliding with payload stdin."""
        if self.user == "root":
            return self.run(remote_cmd, timeout_sec=timeout_sec)
        full_cmd = f"{self.sudo_prefix()}{remote_cmd}"
        if self.auth == "key" and self.sudo_password:
            return self.run(
                full_cmd,
                stdin_bytes=(self.sudo_password + "\n").encode("utf-8"),
                timeout_sec=timeout_sec,
            )
        return self.run(full_cmd, timeout_sec=timeout_sec)

    def run_sudo_script(
        self,
        script_text: str,
        *,
        timeout_sec: float = 120.0,
    ) -> Tuple[int, str]:
        """Upload a bash script to a temp file and execute it cleanly with sudo."""
        b64 = base64.b64encode(script_text.encode("utf-8")).decode("ascii")
        remote_sh = f"/tmp/hn_deploy_{int(time.time() * 1000)}.sh"
        rc, out = self.run(
            f"echo {shlex.quote(b64)} | base64 -d > {shlex.quote(remote_sh)} && chmod 700 {shlex.quote(remote_sh)}",
            timeout_sec=30.0,
        )
        if rc != 0:
            return rc, out
        try:
            return self.run_sudo(f"bash {shlex.quote(remote_sh)}", timeout_sec=timeout_sec)
        finally:
            self.run(f"rm -f {shlex.quote(remote_sh)}", timeout_sec=15.0)


def _build_remote_network_script(remote_dir: str) -> str:
    ufw_lines = []
    for port_spec, comment in UFW_RULES_ZT_ONLY:
        ufw_lines.append(
            f'    ufw allow in on "$zt_if" to any port {shlex.quote(port_spec.split("/")[0])} '
            f'proto {shlex.quote(port_spec.split("/")[1])} comment {shlex.quote(comment)}'
        )
    ufw_block = "\n".join(ufw_lines)
    return f"""set -euo pipefail
# 1) Idempotently lock ZeroTier zt* (e.g. ztv5ask6kc) MTU = 1280 without touching existing zt-mtu.service
if systemctl list-unit-files zt-mtu.service >/dev/null 2>&1; then
  echo "[mtu] detected existing zt-mtu.service (leaving untouched)"
fi

ZT_IFS=$(ip -o link show | awk -F': ' '/: zt/{{print $2}}' | cut -d'@' -f1 || true)
for zt_if in $ZT_IFS; do
  CUR_MTU=$(cat "/sys/class/net/$zt_if/mtu" 2>/dev/null || echo 0)
  if [ "$CUR_MTU" != "1280" ]; then
    ip link set dev "$zt_if" mtu 1280
    echo "[mtu] updated $zt_if mtu $CUR_MTU -> 1280"
  else
    echo "[mtu] $zt_if already mtu=1280"
  fi
done

mkdir -p /etc/systemd/network /etc/udev/rules.d
cat >/etc/systemd/network/99-hysteria-zt-mtu.link <<'EOF'
[Match]
OriginalName=zt*

[Link]
MTUBytes=1280
EOF

cat >/etc/udev/rules.d/99-hysteria-zt-mtu.rules <<'EOF'
ACTION=="add|change", SUBSYSTEM=="net", KERNEL=="zt*", RUN+="/sbin/ip link set dev $name mtu 1280"
EOF
udevadm control --reload-rules || true

# Helper script + oneshot ordered AFTER zt-mtu.service so 1280 persists even if zt-mtu.service sets 1300 on boot
cat >/usr/local/sbin/hysteria-zt-mtu-1280.sh <<'EOF'
#!/bin/sh
set -eu
for i in $(ip -o link show | awk -F': ' '/: zt/{{print $2}}' | cut -d'@' -f1); do
  cur=$(cat "/sys/class/net/$i/mtu" 2>/dev/null || echo 0)
  if [ "$cur" != "1280" ]; then
    ip link set dev "$i" mtu 1280
  fi
done
EOF
chmod 0755 /usr/local/sbin/hysteria-zt-mtu-1280.sh

cat >/etc/systemd/system/hysteria-zt-mtu-1280.service <<'EOF'
[Unit]
Description=HysteriaNet Idempotent ZeroTier MTU=1280 Enforcement
After=zerotier-one.service zt-mtu.service
Wants=zerotier-one.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/hysteria-zt-mtu-1280.sh

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now hysteria-zt-mtu-1280.service

# 2) Apply sysctl pacing tuning (configs/sysctl-pacing.conf)
install -m 0644 {shlex.quote(remote_dir)}/configs/sysctl-pacing.conf /etc/sysctl.d/99-hysterianet-pacing.conf
sysctl -e -p /etc/sysctl.d/99-hysterianet-pacing.conf

# 3) Restrictive UFW rules ONLY on zt* interfaces (if ufw is active)
if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi "Status: active"; then
  for zt_if in $ZT_IFS; do
    echo "[ufw] applying zt-only rules on $zt_if"
{ufw_block}
  done
  ufw status numbered
else
  echo "[ufw] inactive or not installed; skipping UFW changes"
fi
"""


def _build_remote_sunshine_conf_script(target_user: str, zt_ip: str) -> str:
    """Safely ensure ONLY ``fec_percentage = 0`` and ``nvenc_vbv_increase = 0`` in sunshine.conf."""
    py_code = f"""
import datetime, os, pathlib, pwd, re, shutil, subprocess, sys, urllib.request

user_home = pathlib.Path.home()
candidates = [
    pathlib.Path("/home/{target_user}/.config/sunshine/sunshine.conf"),
    user_home / ".config" / "sunshine" / "sunshine.conf",
    pathlib.Path("/etc/sunshine/sunshine.conf"),
]
seen = set()
conf_path = None
for c in candidates:
    cs = str(c)
    if cs in seen:
        continue
    seen.add(cs)
    if c.is_file():
        conf_path = c
        break

if conf_path is None:
    print("[sunshine] WARN: sunshine.conf not found in standard paths; skipping edit")
    sys.exit(0)

ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
backup = conf_path.with_name(f"{{conf_path.name}}.bak.hysterianet.{{ts}}")
shutil.copy2(conf_path, backup)
print(f"[sunshine] backup={{backup}}")

orig = conf_path.read_text(encoding="utf-8", errors="replace")
lines = orig.splitlines()
desired = {{
    "fec_percentage": "0",
    "nvenc_vbv_increase": "0",
}}
found = set()
changed = False
new_lines = []
pat = re.compile(r"^\\s*(fec_percentage|nvenc_vbv_increase)\\s*=\\s*(\\S*)\\s*$")
for ln in lines:
    m = pat.match(ln)
    if m:
        key, val = m.group(1), m.group(2)
        found.add(key)
        target_val = desired[key]
        if val != target_val:
            new_lines.append(f"{{key}} = {{target_val}}")
            changed = True
            print(f"[sunshine] set {{key}}: {{val}} -> {{target_val}}")
        else:
            new_lines.append(ln)
    else:
        new_lines.append(ln)

missing = [k for k in ("fec_percentage", "nvenc_vbv_increase") if k not in found]
if missing:
    if new_lines and new_lines[-1].strip():
        new_lines.append("")
    for key in missing:
        new_lines.append(f"{{key}} = {{desired[key]}}")
        print(f"[sunshine] added {{key}} = {{desired[key]}}")
    changed = True

if not changed:
    print("[sunshine] fec_percentage=0 and nvenc_vbv_increase=0 already set; no rewrite or restart needed")
    sys.exit(0)

new_text = "\\n".join(new_lines) + "\\n"
conf_path.write_text(new_text, encoding="utf-8")
print(f"[sunshine] updated ONLY fec_percentage=0 and nvenc_vbv_increase=0 in {{conf_path}} (sunshine_state.json, credentials/, and all paired clients untouched)")

# Check live Sunshine state before restarting — NEVER kick an active session!
state = "UNKNOWN"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))
for url in ("http://127.0.0.1:47989/serverinfo", "http://{zt_ip}:47989/serverinfo"):
    try:
        with opener.open(url, timeout=3.0) as resp:
            xml = resp.read(16384).decode("utf-8", errors="replace")
            m = re.search(r"<state>([^<]+)</state>", xml)
            if m:
                state = m.group(1).strip()
                break
    except Exception:
        continue

print(f"[sunshine] live_state={{state}}")
if state == "SUNSHINE_SERVER_FREE":
    uid = pwd.getpwnam("{target_user}").pw_uid
    env = dict(os.environ)
    env["XDG_RUNTIME_DIR"] = f"/run/user/{{uid}}"
    env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path=/run/user/{{uid}}/bus")
    print(f"[sunshine] server is FREE -> restarting user systemd sunshine.service (XDG_RUNTIME_DIR={{env['XDG_RUNTIME_DIR']}})")
    rc = subprocess.run(["systemctl", "--user", "restart", "sunshine.service"], env=env, check=False).returncode
    if rc != 0:
        print("[sunshine] WARN: systemctl --user restart sunshine.service failed; 配置将在下次重启/空闲时生效")
    else:
        print("[sunshine] user sunshine.service restarted successfully")
elif state == "SUNSHINE_SERVER_BUSY":
    print("[sunshine] NOTICE: Sunshine is BUSY (active stream). Keeping running to avoid kicking current session. 配置将在下次重启/空闲时生效。")
else:
    print(f"[sunshine] NOTICE: Sunshine state={{state}}; skipping automatic restart for safety. 配置将在下次重启/空闲时生效。")
"""
    return f"python3 -c {shlex.quote(py_code)}"


def _render_systemd_unit(unit_path: pathlib.Path, zt_ip: str, sig_url: str, room: str) -> str:
    text = unit_path.read_text(encoding="utf-8")
    if zt_ip != "10.0.0.220":
        text = text.replace("10.0.0.220", zt_ip)
    if sig_url != DEFAULT_SIG_URL:
        text = text.replace(DEFAULT_SIG_URL, sig_url)
    if room != DEFAULT_ROOM:
        text = text.replace(DEFAULT_ROOM, room)
    return text


def _build_remote_systemd_script(remote_dir: str, zt_ip: str, sig_url: str, room: str) -> str:
    parts = ["set -euo pipefail"]
    for unit_name in SYSTEMD_UNITS:
        local_unit = REPO_ROOT / "deploy" / "systemd" / unit_name
        content = _render_systemd_unit(local_unit, zt_ip=zt_ip, sig_url=sig_url, room=room)
        b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
        parts.append(
            f"echo {shlex.quote(b64)} | base64 -d > /etc/systemd/system/{shlex.quote(unit_name)}"
        )
    parts.append("chmod 0644 /etc/systemd/system/hysteria-zt-mesh.service /etc/systemd/system/hysteria-bridge-host.service")
    parts.append("systemctl daemon-reload")
    parts.append("systemctl enable hysteria-zt-mesh.service hysteria-bridge-host.service")
    parts.append("systemctl restart hysteria-zt-mesh.service hysteria-bridge-host.service")
    parts.append("sleep 2")
    parts.append("systemctl is-active hysteria-zt-mesh.service hysteria-bridge-host.service")
    return "\n".join(parts) + "\n"


def _build_remote_verify_script(zt_ip: str, expected_hostname: str) -> str:
    return f"""set -euo pipefail
echo "[verify] systemd status:"
systemctl is-active hysteria-zt-mesh.service
systemctl is-active hysteria-bridge-host.service

echo "[verify] bridge passthrough http://{zt_ip}:37989/serverinfo:"
INFO=$(curl -fsS --max-time 5 http://{zt_ip}:37989/serverinfo)
echo "$INFO" | grep -o "<hostname>[^<]*</hostname>" || true
echo "$INFO" | grep -o "<state>[^<]*</state>" || true
echo "$INFO" | grep -q "<hostname>{expected_hostname}</hostname>"

echo "[verify] mesh hosts http://127.0.0.1:35998/mesh/hosts:"
HOSTS=$(curl -fsS --max-time 5 http://127.0.0.1:35998/mesh/hosts)
echo "$HOSTS"
echo "$HOSTS" | grep -q "sunshine-host"
echo "[verify] ALL CHECKS PASSED"
"""


def _validate_local_bundle(repo_root: pathlib.Path = REPO_ROOT) -> Tuple[List[Tuple[pathlib.Path, str]], List[str]]:
    errors: List[str] = []
    files = collect_upload_files(repo_root)
    rel_set = {arc for _, arc in files}

    for req in (
        "src/hysterianet/zt_mesh.py",
        "native/build.py",
        "native/hysteria_fec_pacer.c",
        "native/hysteria_udp_engine.c",
        "configs/sysctl-pacing.conf",
        "deploy/systemd/hysteria-zt-mesh.service",
        "deploy/systemd/hysteria-bridge-host.service",
    ):
        if req not in rel_set:
            errors.append(f"missing required file: {req}")

    # Warn only if native/hysteria_bridge.c is not yet present (created by c-bridge)
    if "native/hysteria_bridge.c" not in rel_set:
        errors.append("warning: native/hysteria_bridge.c not present yet (required before live VM build)")

    for unit_name in SYSTEMD_UNITS:
        upath = repo_root / "deploy" / "systemd" / unit_name
        if upath.is_file():
            utext = upath.read_text(encoding="utf-8")
            for needle in ("[Unit]", "[Service]", "[Install]", "ExecStart=", "Restart=always"):
                if needle not in utext:
                    errors.append(f"{unit_name}: missing directive {needle}")
            if "VM_PW=" in utext or "Password=" in utext:
                errors.append(f"{unit_name}: contains forbidden password directive")

    return files, errors


def _upload_bundle(executor: RemoteExecutor, remote_dir: str, tar_bytes: bytes) -> Tuple[int, str]:
    mkdir_cmd = (
        f"mkdir -p {shlex.quote(remote_dir)} && "
        f"chown -R {shlex.quote(executor.user)}:{shlex.quote(executor.user)} {shlex.quote(remote_dir)}"
    )
    rc, out = executor.run_sudo_script(f"set -euo pipefail\n{mkdir_cmd}\n", timeout_sec=30.0)
    if rc != 0:
        return rc, out
    if executor.auth == "key":
        # Directory is now owned by SSH user -> tar stdin does not collide with sudo -S
        return executor.run(
            f"tar -xzf - -C {shlex.quote(remote_dir)}",
            stdin_bytes=tar_bytes,
            timeout_sec=120.0,
        )

    # POSIX pty password mode: upload via base64 chunks into /tmp then extract
    remote_tmp = f"/tmp/hysterianet_bundle_{int(time.time())}.tar.gz"
    b64_data = base64.b64encode(tar_bytes).decode("ascii")
    chunk_size = 24000
    rc, out = executor.run(f": > {shlex.quote(remote_tmp)}.b64", timeout_sec=20.0)
    if rc != 0:
        return rc, out
    for i in range(0, len(b64_data), chunk_size):
        chunk = b64_data[i : i + chunk_size]
        rc, out = executor.run(
            f"printf '%s' {shlex.quote(chunk)} >> {shlex.quote(remote_tmp)}.b64",
            timeout_sec=30.0,
        )
        if rc != 0:
            return rc, out
    extract_cmd = (
        f"base64 -d {shlex.quote(remote_tmp)}.b64 > {shlex.quote(remote_tmp)} && "
        f"tar -xzf {shlex.quote(remote_tmp)} -C {shlex.quote(remote_dir)} && "
        f"rm -f {shlex.quote(remote_tmp)} {shlex.quote(remote_tmp)}.b64"
    )
    return executor.run(extract_cmd, timeout_sec=60.0)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Deploy HysteriaNet Pure-C Bridge & ZT Mesh to an Ubuntu Sunshine VM (zero hardcoded credentials)."
    )
    p.add_argument("--host", default=DEFAULT_HOST, help=f"SSH target user@host (default: {DEFAULT_HOST})")
    p.add_argument("--port", type=int, default=22, help="SSH port (default: 22)")
    p.add_argument(
        "--auth",
        choices=("key", "password"),
        default="key",
        help="SSH auth mode (default: key; password reads os.environ['VM_PW'])",
    )
    p.add_argument("--identity-file", default="", help="SSH private key path for --auth key")
    p.add_argument("--remote-dir", default=DEFAULT_REMOTE_DIR, help=f"Remote install dir (default: {DEFAULT_REMOTE_DIR})")
    p.add_argument("--zt-ip", default="", help="ZeroTier IPv4 of target VM (default: inferred from --host)")
    p.add_argument("--sig-url", default=DEFAULT_SIG_URL, help=f"Zero-relay signaling URL (default: {DEFAULT_SIG_URL})")
    p.add_argument("--room", default=DEFAULT_ROOM, help=f"ZT mesh room ID (default: {DEFAULT_ROOM})")
    p.add_argument(
        "--expected-hostname",
        default=DEFAULT_EXPECTED_HOSTNAME,
        help=f"Expected Sunshine <hostname> tag in /serverinfo check (default: {DEFAULT_EXPECTED_HOSTNAME})",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate local bundle/systemd units and print the full deployment plan without connecting via SSH",
    )
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    user, host = _split_user_host(args.host)
    zt_ip = _infer_zt_ip(host, args.zt_ip)

    files, issues = _validate_local_bundle(REPO_ROOT)
    tar_bytes = build_tar_gz_bytes(files)
    fatal_issues = [x for x in issues if not x.startswith("warning:")]
    warnings = [x for x in issues if x.startswith("warning:")]

    plan = {
        "target": f"{user}@{host}:{args.port}",
        "auth": args.auth,
        "identity_file": args.identity_file or None,
        "zt_ip": zt_ip,
        "remote_dir": args.remote_dir,
        "expected_sunshine_hostname": args.expected_hostname,
        "sig_url": args.sig_url,
        "room": args.room,
        "upload_file_count": len(files),
        "upload_archive_bytes": len(tar_bytes),
        "upload_roots": list(UPLOAD_PATHS),
        "expected_native_artifacts": list(EXPECTED_NATIVE_ARTIFACTS),
        "zt_mtu_bytes": 1280,
        "ufw_zt_only_rules": [f"{p} ({c})" for p, c in UFW_RULES_ZT_ONLY],
        "sunshine_conf_policy": "backup as sunshine.conf.bak.hysterianet.<ts>; set ONLY fec_percentage = 0 and nvenc_vbv_increase = 0; restart user sunshine.service (XDG_RUNTIME_DIR) ONLY if SUNSHINE_SERVER_FREE",
        "systemd_units": list(SYSTEMD_UNITS),
        "verify_endpoints": [
            f"http://{zt_ip}:37989/serverinfo",
            "http://127.0.0.1:35998/mesh/hosts",
        ],
        "warnings": warnings,
        "errors": fatal_issues,
    }

    if args.dry_run:
        print("=== HysteriaNet VM Sunshine Deploy DRY-RUN ===")
        print(json.dumps(plan, indent=2, ensure_ascii=False))
        print("\n[step 1] Upload bundle (excluding __pycache__/*.pyc/native/build/*):")
        for _, arc in files:
            print(f"  - {arc}")
        print("\n[step 2] Remote native C11 build:")
        print(f"  cd {args.remote_dir} && python3 native/build.py")
        for art in EXPECTED_NATIVE_ARTIFACTS:
            print(f"  expect: {args.remote_dir}/{art}")
        print("\n[step 3] ZeroTier MTU=1280 (live + .link + udev), sysctl-pacing.conf, UFW zt*-only rules")
        print(_build_remote_network_script(args.remote_dir).rstrip())
        print("\n[step 4] Safe sunshine.conf update (backup .bak.hysterianet.<ts> + ONLY fec_percentage=0 & nvenc_vbv_increase=0 + FREE-only user systemd restart)")
        print("  candidate paths: /home/h2so4/.config/sunshine/sunshine.conf, ~/.config/sunshine/sunshine.conf, /etc/sunshine/sunshine.conf")
        print("\n[step 5] Rendered systemd units:")
        for unit_name in SYSTEMD_UNITS:
            print(f"--- /etc/systemd/system/{unit_name} ---")
            print(_render_systemd_unit(REPO_ROOT / "deploy" / "systemd" / unit_name, zt_ip, args.sig_url, args.room).rstrip())
        print("\n[step 6] Post-deployment verification:")
        print(_build_remote_verify_script(zt_ip, args.expected_hostname).rstrip())
        if fatal_issues:
            sys.stderr.write(f"\nDRY-RUN FAILED validation: {fatal_issues}\n")
            return 1
        print("\nDRY-RUN OK (no SSH connection opened).")
        return 0

    if fatal_issues or warnings:
        sys.stderr.write(f"Bundle check issues: {issues}\n")
        if fatal_issues:
            return 1

    vm_pw = ""
    vm_sudo_pw = os.environ.get("VM_SUDO_PW", "")
    if args.auth == "password":
        vm_pw = os.environ.get("VM_PW", "")
        if not vm_pw:
            sys.stderr.write("ERROR: --auth password requires os.environ['VM_PW'] to be set.\n")
            return 2
        if not vm_sudo_pw:
            vm_sudo_pw = vm_pw

    executor = RemoteExecutor(
        user=user,
        host=host,
        port=args.port,
        auth=args.auth,
        identity_file=args.identity_file,
        password=vm_pw,
        sudo_password=vm_sudo_pw,
    )

    print(f"[1/6] Uploading {len(files)} files ({len(tar_bytes)} B tar.gz) to {user}@{host}:{args.remote_dir} ...")
    rc, out = _upload_bundle(executor, args.remote_dir, tar_bytes)
    if rc != 0:
        sys.stderr.write(f"Upload failed (rc={rc}):\n{out}\n")
        return rc

    print("[2/6] Building 3 native C11 artifacts on remote VM ...")
    build_cmd = (
        f"cd {shlex.quote(args.remote_dir)} && python3 native/build.py && "
        + " && ".join(f"test -f {shlex.quote(a)}" for a in EXPECTED_NATIVE_ARTIFACTS)
    )
    rc, out = executor.run(build_cmd, timeout_sec=180.0)
    print(out)
    if rc != 0:
        sys.stderr.write(f"Remote native build failed (rc={rc})\n")
        return rc

    print("[3/6] Locking ZeroTier MTU=1280 (preserving zt-mtu.service), loading sysctl-pacing.conf, applying zt*-only UFW rules ...")
    net_script = _build_remote_network_script(args.remote_dir)
    rc, out = executor.run_sudo_script(net_script, timeout_sec=60.0)
    print(out)
    if rc != 0:
        sys.stderr.write(f"Network/sysctl/UFW step failed (rc={rc})\n")
        return rc

    print("[4/6] Safely setting fec_percentage = 0 and nvenc_vbv_increase = 0 in sunshine.conf (FREE-only user service restart) ...")
    ss_cmd = _build_remote_sunshine_conf_script(user, zt_ip)
    rc, out = executor.run(ss_cmd, timeout_sec=45.0)
    print(out)
    if rc != 0:
        sys.stderr.write(f"Sunshine config step failed (rc={rc})\n")
        return rc

    print("[5/6] Installing and enabling systemd services ...")
    sd_script = _build_remote_systemd_script(args.remote_dir, zt_ip, args.sig_url, args.room)
    rc, out = executor.run_sudo_script(sd_script, timeout_sec=60.0)
    print(out)
    if rc != 0:
        sys.stderr.write(f"Systemd install/enable failed (rc={rc})\n")
        return rc

    print("[6/6] Running post-deployment verification ...")
    ver_script = _build_remote_verify_script(zt_ip, args.expected_hostname)
    rc, out = executor.run(f"bash -c {shlex.quote(ver_script)}", timeout_sec=45.0)
    print(out)
    if rc != 0:
        sys.stderr.write(f"Post-deployment verification failed (rc={rc})\n")
        return rc

    print("DEPLOYMENT COMPLETE.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
