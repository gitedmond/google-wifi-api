#!/usr/bin/env python3
"""Download and install portable JADX v1.5.7 into tools/jadx/."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

JADX_VERSION = "1.5.7"
JADX_URL = f"https://github.com/skylot/jadx/releases/download/v{JADX_VERSION}/jadx-{JADX_VERSION}.zip"
ROOT_DIR = Path(__file__).resolve().parent.parent
TOOLS_DIR = ROOT_DIR / "tools"
JADX_DIR = TOOLS_DIR / "jadx"


def jadx_executable(jadx_dir: Path = JADX_DIR) -> Path:
    binary = "jadx.bat" if os.name == "nt" else "jadx"
    return jadx_dir / "bin" / binary


def _verify_jadx(exe: Path) -> str:
    res = subprocess.run(
        [str(exe), "--version"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return (res.stdout or res.stderr).strip()


def install_jadx(url: str = JADX_URL, target_dir: Path = JADX_DIR) -> Path:
    exe = jadx_executable(target_dir)
    if exe.exists():
        version = _verify_jadx(exe)
        print(f"JADX already installed at {exe} (version {version})")
        return exe

    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = TOOLS_DIR / f"jadx-{JADX_VERSION}.zip"
    print(f"Downloading {url} ...")
    req = urllib.request.Request(url, headers={"User-Agent": "gwifi-jadx-setup"})
    with urllib.request.urlopen(req, timeout=120) as resp, zip_path.open("wb") as out:
        shutil.copyfileobj(resp, out)

    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    print(f"Extracting to {target_dir} ...")
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(target_dir)
    zip_path.unlink(missing_ok=True)

    if os.name != "nt":
        for candidate in (target_dir / "bin").glob("*"):
            mode = candidate.stat().st_mode
            candidate.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    exe = jadx_executable(target_dir)
    if not exe.exists():
        raise FileNotFoundError(f"Expected JADX executable not found at {exe}")

    version = _verify_jadx(exe)
    print(f"Installed JADX {version} at {exe}")
    return exe


def main() -> int:
    try:
        install_jadx()
        return 0
    except Exception as exc:
        print(f"Error setting up JADX: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
