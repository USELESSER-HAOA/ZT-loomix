#!/usr/bin/env python3
"""Live isolated Windows <-> Linux cross-OS smoke test for patched ZeroTier One 1.16.2+hysterianet."""

import base64
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from build_zt_linux import scp_upload, ssh_run  # noqa: E402

WIN_BIN = ROOT / "dist" / "windows-x86_64" / "zerotier-one_x64.exe"
LIN_BIN = ROOT / "dist" / "linux-x86_64" / "zerotier-one"
PLANET = Path(r"C:\ProgramData\ZeroTier\One\planet")
OUT = ROOT / "results" / "p7" / "cross_os_win_linux_smoke.json"
REMOTE_HOST = "<NODE_USER>@10.0.0.219"
WSL_DISTRO = "Ubuntu-24.04"
LIN_TMP = "/tmp/zt-p7-cross-lin"


def http_get_json(host: str, port: int, path: str, headers=None, timeout: float = 5.0):
    c = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        c.request("GET", path, headers=headers or {})
        r = c.getresponse()
        raw = r.read().decode("utf-8", "replace")
        try:
            return r.status, json.loads(raw)
        except Exception:
            return r.status, raw
    finally:
        c.close()


def main() -> int:
    if "NODE_PW" not in os.environ:
        raise SystemExit("ERROR: set NODE_PW in runtime environment")

    pinfo = json.loads(
        subprocess.check_output([str(WIN_BIN), "--hysteria-selftest", "--planet", str(PLANET)], text=True)
    )
    sig_url = pinfo["signaling_urls"][0]
    u = urlparse(sig_url)
    sig_host, sig_port, sig_path = u.hostname, (u.port or 80), u.path.rstrip("/")

    room = f"hyzt-p7-cross-os-{int(time.time())}"
    win_tmp = Path(tempfile.mkdtemp(prefix="zt-p7-cross-win-"))
    win_proc = None
    win_log = None
    result = {
        "ephemeral_room": room,
        "signaling_url": sig_url,
        "planet_world_id": pinfo["world_id"],
    }

    try:
        st, body = http_get_json(sig_host, sig_port, f"{sig_path}/stats")
        result["sig_stats_before"] = {"http": st, "body": body}

        shutil.copy2(PLANET, win_tmp / "planet")
        (win_tmp / "local.conf").write_text(
            json.dumps({
                "settings": {
                    "primaryPort": 19996,
                    "allowTcpFallbackRelay": False,
                    "hysteria": {
                        "enabled": True,
                        "kActive": 4,
                        "sWarm": 1,
                        "signalingEnabled": True,
                        "signalingIntervalSec": 4,
                        "signalingRoom": room,
                    },
                }
            }),
            encoding="utf-8",
        )

        ssh_run(REMOTE_HOST, f"rm -rf {LIN_TMP} && mkdir -p {LIN_TMP}/node", wsl_distro=WSL_DISTRO)
        scp_upload(LIN_BIN, f"{LIN_TMP}/zerotier-one", REMOTE_HOST, wsl_distro=WSL_DISTRO)
        scp_upload(PLANET, f"{LIN_TMP}/node/planet", REMOTE_HOST, wsl_distro=WSL_DISTRO)

        lconf = json.dumps({
            "settings": {
                "primaryPort": 19997,
                "allowTcpFallbackRelay": False,
                "hysteria": {
                    "enabled": True,
                    "kActive": 4,
                    "sWarm": 1,
                    "signalingEnabled": True,
                    "signalingIntervalSec": 4,
                    "signalingRoom": room,
                },
            }
        })
        lconf_b64 = base64.b64encode(lconf.encode("utf-8")).decode("ascii")
        ssh_run(
            REMOTE_HOST,
            f"chmod +x {LIN_TMP}/zerotier-one && echo {lconf_b64} | base64 -d > {LIN_TMP}/node/local.conf",
            wsl_distro=WSL_DISTRO,
        )

        # Start remote Linux daemon detached via setsid so SSH PTY close cannot SIGHUP it
        _, launch_out = ssh_run(
            REMOTE_HOST,
            f"setsid -f {LIN_TMP}/zerotier-one -U -p19997 {LIN_TMP}/node > {LIN_TMP}/node.log 2>&1 < /dev/null; sleep 1; pgrep -af '{LIN_TMP}/zerotier-one' || cat {LIN_TMP}/node.log",
            wsl_distro=WSL_DISTRO,
            check=False,
        )
        result["linux_launch_out"] = launch_out.strip()

        # Start local Windows daemon
        win_log = (win_tmp / "node.log").open("wb")
        win_proc = subprocess.Popen(
            [str(WIN_BIN), "-C", "-U", "-p19996", str(win_tmp)],
            stdout=win_log,
            stderr=subprocess.STDOUT,
        )

        win_st, win_hy = {}, {}
        t0 = time.time()
        while time.time() - t0 < 20.0:
            time.sleep(2.0)
            tok_f = win_tmp / "authtoken.secret"
            if tok_f.exists():
                tok = tok_f.read_text(encoding="utf-8").strip()
                try:
                    _, win_st = http_get_json("127.0.0.1", 19996, "/status", {"X-ZT1-Auth": tok})
                    _, win_hy = http_get_json("127.0.0.1", 19996, "/hysteria", {"X-ZT1-Auth": tok})
                except Exception:
                    pass

        q_src = (
            "import http.client, json\n"
            f"tok = open('{LIN_TMP}/node/authtoken.secret').read().strip()\n"
            "def g(p):\n"
            "    c = http.client.HTTPConnection('127.0.0.1', 19997, timeout=4)\n"
            "    c.request('GET', p, headers={'X-ZT1-Auth': tok})\n"
            "    r = c.getresponse(); d = r.read().decode(); c.close()\n"
            "    return r.status, json.loads(d)\n"
            "print('__CROSS_JSON_BEGIN__')\n"
            "print(json.dumps({'status': g('/status')[1], 'hysteria': g('/hysteria')[1]}))\n"
            "print('__CROSS_JSON_END__')\n"
        )
        q_b64 = base64.b64encode(q_src.encode("utf-8")).decode("ascii")
        rc_q, lin_out = ssh_run(
            REMOTE_HOST,
            f"python3 -c 'import base64; exec(base64.b64decode(\"{q_b64}\"))'",
            wsl_distro=WSL_DISTRO,
            check=False,
        )
        lin_data = {"rc": rc_q, "raw": lin_out[-800:]}
        i0 = lin_out.find("__CROSS_JSON_BEGIN__")
        i1 = lin_out.find("__CROSS_JSON_END__")
        if i0 != -1 and i1 != -1 and i1 > i0:
            lin_data = json.loads(lin_out[i0 + len("__CROSS_JSON_BEGIN__"):i1].strip())

        ps, pb = http_get_json(sig_host, sig_port, f"{sig_path}/peers?room={room}")
        sa_s, sa_b = http_get_json(sig_host, sig_port, f"{sig_path}/stats")

        result["sig_peers"] = {"http": ps, "body": pb}
        result["sig_stats_after"] = {"http": sa_s, "body": sa_b}
        result["windows"] = {"status": win_st, "hysteria": win_hy}
        result["linux"] = lin_data

        l_st = lin_data.get("status") or {}
        l_hy = lin_data.get("hysteria") or {}
        rb = (result["sig_stats_before"]["body"] or {}).get("data_relay_bytes")
        ra = (sa_b or {}).get("data_relay_bytes") if isinstance(sa_b, dict) else None
        result["checks"] = {
            "win_online": bool(win_st.get("online")),
            "lin_online": bool(l_st.get("online")),
            "win_version": win_st.get("version"),
            "lin_version": l_st.get("version"),
            "win_address": win_st.get("address"),
            "lin_address": l_st.get("address"),
            "win_hysteria_running": bool(win_hy.get("running")),
            "lin_hysteria_running": bool(l_hy.get("running")),
            "win_sig_urls": win_hy.get("signalingUrls"),
            "lin_sig_urls": l_hy.get("signalingUrls"),
            "win_sig_success": win_hy.get("signalingSuccess", 0),
            "lin_sig_success": l_hy.get("signalingSuccess", 0),
            "win_peers_discovered": win_hy.get("signalingPeersDiscovered", 0),
            "lin_peers_discovered": l_hy.get("signalingPeersDiscovered", 0),
            "data_relay_bytes_before": rb,
            "data_relay_bytes_after": ra,
            "zero_data_relay": (ra == 0),
        }
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result["checks"], indent=2))
        return 0
    finally:
        if win_proc is not None:
            win_proc.terminate()
            try:
                win_proc.wait(timeout=5)
            except Exception:
                win_proc.kill()
        if win_log is not None:
            win_log.close()
        shutil.rmtree(win_tmp, ignore_errors=True)
        try:
            ssh_run(
                REMOTE_HOST,
                f"pkill -f '{LIN_TMP}/zerotier-one' 2>/dev/null || true; "
                f"sleep 0.5; pkill -9 -f '{LIN_TMP}/zerotier-one' 2>/dev/null || true; rm -rf {LIN_TMP}",
                wsl_distro=WSL_DISTRO,
                check=False,
            )
        except Exception:
            pass
        print(f"CLEANUP_DONE win_tmp_exists={win_tmp.exists()}")


if __name__ == "__main__":
    raise SystemExit(main())
