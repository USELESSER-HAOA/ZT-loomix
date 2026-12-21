#!/usr/bin/env python3
"""Cross-platform builder for HysteriaNet C11 native data-plane artifacts.

Outputs to native/build/:
  Windows (MinGW-w64 gcc): hysteria_native.dll, hysteria_udp.exe, hysteria_bridge.exe
  Linux   (gcc):           libhysteria_native.so, hysteria_udp, hysteria_bridge
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

NATIVE_DIR = Path(__file__).resolve().parent
BUILD_DIR = NATIVE_DIR / "build"


def build_all() -> dict[str, str]:
    gcc = shutil.which("gcc")
    if not gcc:
        raise RuntimeError("gcc not found in PATH")

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    is_win = sys.platform == "win32" or os.name == "nt"

    fec_src = NATIVE_DIR / "hysteria_fec_pacer.c"
    udp_src = NATIVE_DIR / "hysteria_udp_engine.c"
    bridge_src = NATIVE_DIR / "hysteria_bridge.c"

    if is_win:
        lib_out = BUILD_DIR / "hysteria_native.dll"
        udp_out = BUILD_DIR / "hysteria_udp.exe"
        bridge_out = BUILD_DIR / "hysteria_bridge.exe"
        lib_cmd = [
            gcc, "-O3", "-std=c11", "-Wall", "-Wextra",
            "-shared", "-fPIC",
            str(fec_src),
            "-o", str(lib_out),
            "-lwinmm",
        ]
        udp_cmd = [
            gcc, "-O3", "-std=c11", "-Wall", "-Wextra",
            str(udp_src),
            "-o", str(udp_out),
            "-lws2_32", "-lwinmm", "-lm",
        ]
        bridge_cmd = [
            gcc, "-O3", "-std=c11", "-Wall", "-Wextra",
            str(bridge_src), str(fec_src),
            "-o", str(bridge_out),
            "-lws2_32", "-lwinmm", "-lm",
        ]
    else:
        lib_out = BUILD_DIR / "libhysteria_native.so"
        udp_out = BUILD_DIR / "hysteria_udp"
        bridge_out = BUILD_DIR / "hysteria_bridge"
        lib_cmd = [
            gcc, "-O3", "-std=c11", "-Wall", "-Wextra",
            "-shared", "-fPIC",
            str(fec_src),
            "-o", str(lib_out),
        ]
        udp_cmd = [
            gcc, "-O3", "-std=c11", "-Wall", "-Wextra",
            str(udp_src),
            "-o", str(udp_out),
            "-lpthread", "-lm",
        ]
        bridge_cmd = [
            gcc, "-O3", "-std=c11", "-Wall", "-Wextra",
            str(bridge_src), str(fec_src),
            "-o", str(bridge_out),
            "-lpthread", "-lm",
        ]

    print(f"[build] Compiling shared library: {' '.join(lib_cmd)}")
    subprocess.run(lib_cmd, check=True)
    print(f"[build] Built {lib_out} ({lib_out.stat().st_size} bytes)")

    print(f"[build] Compiling UDP engine: {' '.join(udp_cmd)}")
    subprocess.run(udp_cmd, check=True)
    print(f"[build] Built {udp_out} ({udp_out.stat().st_size} bytes)")

    print(f"[build] Compiling C bridge daemon: {' '.join(bridge_cmd)}")
    subprocess.run(bridge_cmd, check=True)
    print(f"[build] Built {bridge_out} ({bridge_out.stat().st_size} bytes)")

    if not is_win:
        for exe in (udp_out, bridge_out):
            try:
                exe.chmod(exe.stat().st_mode | 0o111)
            except OSError:
                pass

    return {
        "library": str(lib_out),
        "udp_engine": str(udp_out),
        "bridge": str(bridge_out),
    }


if __name__ == "__main__":
    res = build_all()
    print(f"[build] OK: {res}")
