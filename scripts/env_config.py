#!/usr/bin/env python3
"""Minimal zero-dependency .env loader for ZT-loomix build and deploy scripts.

Reads key=value pairs from the specified file (if present) and sets them in
os.environ using setdefault(), so explicit process environment variables always
take precedence.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable


def load_env_file(path: Path) -> bool:
    """Load simple KEY=VALUE lines from *path* into os.environ (setdefault)."""
    if not path.is_file():
        return False
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
            val = val[1:-1]
        if key and val and key not in os.environ:
            os.environ[key] = val
    return True


def load_default_envs(repo_root: Path, names: Iterable[str] = ("configs/build.env", "deploy/deploy.env")) -> list[Path]:
    loaded: list[Path] = []
    for rel in names:
        p = repo_root / rel
        if load_env_file(p):
            loaded.append(p)
    return loaded
