"""Build the headless gwifi-server sidecar binary into desktop/resources/bin/."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENTRY = ROOT / "packaging" / "gwifi_server.py"
STATIC_DIR = ROOT / "gwifi" / "web" / "static"
DIST_DIR = ROOT / "desktop" / "resources" / "bin"


def main() -> int:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    sep = ";" if os.name == "nt" else ":"
    add_data = f"{STATIC_DIR}{sep}gwifi/web/static"

    hidden_imports = [
        "gwifi.server",
        "gwifi.web.app",
        "gwifi.web.demo",
        "gwifi.settings",
        "gwifi.local",
        "gwifi.proto_wire",
        "gwifi.iac",
        "gwifi.exporter",
        "gwifi.watch",
        "gwifi.doctor",
        "gwifi.dns_watchdog",
        "gwifi.schema_diff",
        "yaml",
        "uvicorn.logging",
        "uvicorn.loops",
        "uvicorn.loops.auto",
        "uvicorn.protocols",
        "uvicorn.protocols.http",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.websockets",
        "uvicorn.protocols.websockets.auto",
        "uvicorn.lifespan",
        "uvicorn.lifespan.on",
        "grpc",
        "gpsoauth",
    ]

    excludes = [
        "webview",
        "tkinter",
        "pytest",
        "matplotlib",
    ]

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--name",
        "gwifi-server",
        "--distpath",
        str(DIST_DIR),
        "--add-data",
        add_data,
        "--paths",
        str(ROOT),
    ]
    for pkg in ("gpsoauth", "grpcio", "requests", "fastapi", "uvicorn", "PyYAML"):
        cmd.extend(["--copy-metadata", pkg])
    for mod in hidden_imports:
        cmd.extend(["--hidden-import", mod])
    for mod in excludes:
        cmd.extend(["--exclude-module", mod])
    cmd.append(str(ENTRY))

    print("Running:", " ".join(cmd))
    return subprocess.call(cmd, cwd=str(ROOT))


if __name__ == "__main__":
    raise SystemExit(main())
