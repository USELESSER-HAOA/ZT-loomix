#!/usr/bin/env python3
"""Pre-commit secret & private-IP scanner for ZT-loomix."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "third_party", "dist", "build", "__pycache__"}
SKIP_SUFFIXES = {".exe", ".so", ".dll", ".o", ".a", ".pyc", ".png", ".jpg"}

# Patterns that must never appear committed in the public repository.
PATTERNS = {
    "private_key_header": re.compile(rb"-----BEGIN (?:RSA|OPENSSH|EC|DSA) PRIVATE KEY-----"),
    "github_token": re.compile(rb"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    "hardcoded_pw_assign": re.compile(rb"(?im)^(?!\s*#)(?!.*\"VM_PW=\")(?!.*'VM_PW=')(?!.*os\.environ).*?\b(?:VPS_PW|NODE_PW|VM_PW|VM_SUDO_PW)\s*=\s*['\"]?(?!\$|<|\.\.\.|['\"]?\s*$)[A-Za-z0-9@!#%^&*._-]{6,}"),
    "ssh_key_personal_path": re.compile(rb"LinuxVMWithVGPU"),
}

# Optional extra blocked literals supplied via CHECK_BLOCK_LITERALS (comma-separated).
import os
EXTRA = [x.strip().encode("utf-8") for x in os.environ.get("CHECK_BLOCK_LITERALS", "").split(",") if x.strip()]


def main() -> int:
    hits = 0
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if p.name in {"build.env", "deploy.env", "check_secrets.py"}:
            continue
        if p.suffix.lower() in SKIP_SUFFIXES:
            continue
        data = p.read_bytes()
        for name, rx in PATTERNS.items():
            if rx.search(data):
                print(f"[FAIL] {name}: {rel}")
                hits += 1
        for lit in EXTRA:
            if lit in data:
                print(f"[FAIL] blocked_literal: {rel}")
                hits += 1
    if hits:
        print(f"\nSecret scan failed: {hits} hit(s).")
        return 1
    print("Secret scan PASS: 0 hits.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
