#!/usr/bin/env python3
"""Deploy HysteriaNet zero-relay signaling server to the public VPS.

Must be executed on a POSIX environment with ssh + pty (e.g. WSL2 Ubuntu-24.04).
Password is read strictly from os.environ["VPS_PW"] with zero hardcoded secrets.

Usage (from Windows PowerShell):
    $env:VPS_PW='...'
    $env:WSLENV='VPS_PW'
    wsl -d Ubuntu-24.04 -- python3 /mnt/c/Users/haoa/Downloads/HysteriaNet/deploy/deploy_vps.py
"""

from __future__ import annotations

import base64
import hashlib
import os
import pathlib
import select
import sys
import time

try:
    import pty
except ImportError:
    pty = None  # type: ignore[assignment]

VPS_HOST = os.environ.get("VPS_HOST", "<VPS_PUBLIC_IP>")
VPS_USER = os.environ.get("VPS_USER", "root")
VPS_PORT = os.environ.get("VPS_PORT", "22")
REMOTE_DIR = "/opt/hysterianet-sig"
REMOTE_SCRIPT = f"{REMOTE_DIR}/signaling_server.py"
SERVICE_NAME = "hysteria-sig.service"
SERVICE_PATH = f"/etc/systemd/system/{SERVICE_NAME}"
NGINX_SITE = "/etc/nginx/sites-enabled/default"
NFT_TABLE = "hysteria_sig_guard"
NFT_CONF = "/etc/nftables.d/hysteria-sig-guard.nft"


def run_ssh_command(host: str, user: str, port: str, password: str, remote_cmd: str, timeout_s: float = 90.0) -> tuple[int, str]:
    """Execute a shell command over SSH using pty.fork() password auth."""
    if pty is None:
        raise RuntimeError("pty module is unavailable; run this script inside WSL2/Linux python3")

    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(
            "ssh",
            [
                "ssh",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "NumberOfPasswordPrompts=1",
                "-p",
                str(port),
                f"{user}@{host}",
                remote_cmd,
            ],
        )

    buf = bytearray()
    sent_pw = False
    deadline = time.time() + timeout_s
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
            if not sent_pw:
                low = bytes(buf).lower()
                if b"password:" in low or b"passphrase" in low:
                    os.write(fd, (password + "\n").encode("utf-8"))
                    sent_pw = True
        else:
            wpid, status = os.waitpid(pid, os.WNOHANG)
            if wpid != 0:
                exit_status = os.waitstatus_to_exitcode(status)
                # Drain any remaining bytes.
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
    # Never accidentally echo the password if terminal echoed anything.
    if password:
        text = text.replace(password, "[REDACTED]")
    return exit_status, text


def build_remote_deploy_script(sig_b64: str, sig_sha256: str) -> str:
    systemd_unit = f"""[Unit]
Description=HysteriaNet Zero-Relay Control-Plane Signaling Server
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 -u {REMOTE_SCRIPT} --host 127.0.0.1 --port 44300
Restart=always
RestartSec=2
User=nobody
Group=nogroup
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
MemoryMax=64M
CPUQuota=20%

[Install]
WantedBy=multi-user.target
"""
    unit_b64 = base64.b64encode(systemd_unit.encode("utf-8")).decode("ascii")

    nft_rules = f"""table inet {NFT_TABLE} {{
    counter in_sig_drop {{}}
    counter in_sig_pass {{}}
    counter out_sig_drop {{}}
    counter out_sig_pass {{}}

    chain input_guard {{
        type filter hook input priority filter; policy accept;
        ip daddr 127.0.0.1 tcp dport 44300 limit rate over 8 kbytes/second burst 10 kbytes counter name in_sig_drop drop
        ip daddr 127.0.0.1 tcp dport 44300 counter name in_sig_pass
    }}

    chain output_guard {{
        type filter hook output priority filter; policy accept;
        ip saddr 127.0.0.1 tcp sport 44300 limit rate over 8 kbytes/second burst 10 kbytes counter name out_sig_drop drop
        ip saddr 127.0.0.1 tcp sport 44300 counter name out_sig_pass
    }}
}}
"""
    nft_b64 = base64.b64encode(nft_rules.encode("utf-8")).decode("ascii")

    nginx_patch_py = r"""
import pathlib, re, shutil, sys, time

site = pathlib.Path("/etc/nginx/sites-enabled/default")
real_site = site.resolve()
text = real_site.read_text(encoding="utf-8")

begin_mark = "# BEGIN HYSTERIA-SIG"
end_mark = "# END HYSTERIA-SIG"
block = (
    "    # BEGIN HYSTERIA-SIG\n"
    "    location /hysteria-sig/ {\n"
    "        proxy_pass http://127.0.0.1:44300;\n"
    "        proxy_http_version 1.1;\n"
    "        proxy_set_header Host $host;\n"
    "        proxy_set_header X-Real-IP $remote_addr;\n"
    "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
    '        proxy_set_header Connection "";\n'
    "        client_max_body_size 4k;\n"
    "        proxy_connect_timeout 5s;\n"
    "        proxy_read_timeout 10s;\n"
    "        proxy_send_timeout 10s;\n"
    "    }\n"
    "    # END HYSTERIA-SIG\n"
)

existing_backups = sorted(pathlib.Path("/etc/nginx").glob("default.hysteria-sig.bak.*"))
if not existing_backups:
    bak_path = pathlib.Path(f"/etc/nginx/default.hysteria-sig.bak.{time.strftime('%Y%m%d%H%M%S')}")
    shutil.copy2(real_site, bak_path)
    print(f"BACKUP_CREATED={bak_path}")
else:
    print(f"BACKUP_EXISTS={existing_backups[0]}")

if begin_mark in text and end_mark in text:
    pattern = re.compile(r"[ \t]*# BEGIN HYSTERIA-SIG.*?# END HYSTERIA-SIG[ \t]*\n?", re.S)
    new_text, count = pattern.subn(block, text, count=1)
    assert count == 1, "Failed to replace existing HYSTERIA-SIG block"
else:
    # Insert strictly before `location / {` without modifying `location /` itself.
    m = re.search(r"(?m)^([ \t]*location\s+/\s*\{)", text)
    if not m:
        print("ERROR: Could not locate 'location / {' in nginx default site", file=sys.stderr)
        sys.exit(3)
    idx = m.start()
    new_text = text[:idx] + block + "\n" + text[idx:]

if "<EXISTING_SITE_DOMAIN>" not in new_text:
    print("ERROR: Safety check failed — <EXISTING_SITE_DOMAIN> missing!", file=sys.stderr)
    sys.exit(4)

tmp = real_site.with_suffix(".hysteria-tmp")
tmp.write_text(new_text, encoding="utf-8")
shutil.move(str(tmp), str(real_site))
print(f"NGINX_UPDATED={real_site}")
"""
    nginx_patch_b64 = base64.b64encode(nginx_patch_py.encode("utf-8")).decode("ascii")

    return f"""set -euo pipefail

echo "=== 1. Upload signaling_server.py ==="
mkdir -p {REMOTE_DIR}
printf '%s' '{sig_b64}' | base64 -d > {REMOTE_SCRIPT}.tmp
ACTUAL_SHA=$(sha256sum {REMOTE_SCRIPT}.tmp | awk '{{print $1}}')
if [ "$ACTUAL_SHA" != "{sig_sha256}" ]; then
    echo "SHA256 mismatch: expected {sig_sha256}, got $ACTUAL_SHA" >&2
    rm -f {REMOTE_SCRIPT}.tmp
    exit 10
fi
mv {REMOTE_SCRIPT}.tmp {REMOTE_SCRIPT}
chmod 755 {REMOTE_SCRIPT}
echo "UPLOAD_OK sha256=$ACTUAL_SHA"

echo "=== 2. Install & start systemd service ==="
printf '%s' '{unit_b64}' | base64 -d > {SERVICE_PATH}
chmod 644 {SERVICE_PATH}
systemctl daemon-reload
systemctl enable {SERVICE_NAME}
systemctl restart {SERVICE_NAME}
sleep 0.8
systemctl is-active --quiet {SERVICE_NAME}
echo "SERVICE_ACTIVE={SERVICE_NAME}"

echo "=== 3. Backup & patch nginx ==="
printf '%s' '{nginx_patch_b64}' | base64 -d > /tmp/patch_nginx_hysteria_sig.py
python3 /tmp/patch_nginx_hysteria_sig.py
rm -f /tmp/patch_nginx_hysteria_sig.py
if ! nginx -t; then
    LATEST_BAK=$(ls -1t /etc/nginx/default.hysteria-sig.bak.* | head -n 1)
    echo "nginx -t failed, restoring $LATEST_BAK" >&2
    cp -a "$LATEST_BAK" "$(readlink -f {NGINX_SITE})"
    exit 11
fi
systemctl reload nginx
echo "NGINX_RELOADED=OK"

echo "=== 4. Deploy loopback-only nftables guard ==="
mkdir -p /etc/nftables.d
printf '%s' '{nft_b64}' | base64 -d > {NFT_CONF}
chmod 644 {NFT_CONF}
nft delete table inet {NFT_TABLE} 2>/dev/null || true
nft -f {NFT_CONF}
echo "NFT_LOADED={NFT_TABLE}"

echo "=== 5. Verify on VPS ==="
echo "--- systemctl status ---"
systemctl --no-pager --lines=5 status {SERVICE_NAME}
echo "--- local sync ---"
curl -sS -m 5 http://127.0.0.1:44300/hysteria-sig/sync; echo
echo "--- nginx loopback sync ---"
curl -sS -m 5 http://127.0.0.1/hysteria-sig/sync; echo
echo "--- nft table ---"
nft list table inet {NFT_TABLE}
echo "--- docker ps ---"
docker ps --format '{{{{.Names}}}} {{{{.Status}}}} {{{{.Ports}}}}'
echo "--- nginx default ---"
cat {NGINX_SITE}
echo "=== DEPLOY_COMPLETE ==="
"""


def main() -> int:
    password = os.environ.get("VPS_PW", "")
    if not password:
        sys.stderr.write("ERROR: VPS_PW environment variable is required (no hardcoded passwords allowed).\n")
        return 2

    if pty is None:
        sys.stderr.write("ERROR: Run this script inside WSL2 Ubuntu-24.04 python3 (pty module required).\n")
        return 2

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    local_sig = repo_root / "src" / "signaling_server.py"
    if not local_sig.is_file():
        sys.stderr.write(f"ERROR: Missing {local_sig}\n")
        return 2

    sig_bytes = local_sig.read_bytes()
    sig_sha256 = hashlib.sha256(sig_bytes).hexdigest()
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

    remote_script = build_remote_deploy_script(sig_b64, sig_sha256)
    rc, output = run_ssh_command(VPS_HOST, VPS_USER, VPS_PORT, password, remote_script, timeout_s=120.0)
    sys.stdout.write(output)
    if not output.endswith("\n"):
        sys.stdout.write("\n")
    sys.stdout.flush()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
