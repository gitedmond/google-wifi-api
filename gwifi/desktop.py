"""Standalone desktop launcher for gwifi (FastAPI + uvicorn + pywebview)."""

from __future__ import annotations

import argparse
import json
import socket
import threading
import time
import webbrowser
from pathlib import Path
from typing import Sequence

import requests

from .auth import DEFAULT_CONFIG_PATH


def _find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _wait_for_health(url: str, timeout: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = requests.get(f"{url}/api/health", timeout=1.0)
            if resp.status_code == 200:
                return resp.json()
        except Exception as exc:
            last_err = exc
        time.sleep(0.15)
    raise RuntimeError(f"gwifi local server did not become ready at {url}: {last_err}")


def launch_desktop(
    *,
    config_path: Path | str = DEFAULT_CONFIG_PATH,
    group_id: str | None = None,
    demo: bool = False,
    width: int = 1280,
    height: int = 840,
    open_browser_fallback: bool = True,
    check_only: bool = False,
    check_file: Path | str | None = None,
) -> int:
    """Start the local gwifi FastAPI server and display it in a native desktop window."""
    import uvicorn

    from .web.app import create_app

    host = "127.0.0.1"
    port = _find_free_port(host)
    url = f"http://{host}:{port}"

    app = create_app(config_path=config_path, group_id=group_id, demo=demo)
    config = uvicorn.Config(app, host=host, port=port, log_level="warning", log_config=None)
    server = uvicorn.Server(config)

    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    try:
        health = _wait_for_health(url)
        if check_only or check_file:
            payload = json.dumps(health, indent=2)
            if check_file:
                Path(check_file).write_text(payload, encoding="utf-8")
            print(payload)
            return 0

        try:
            import webview
        except ImportError:
            if not open_browser_fallback:
                raise
            print(f"pywebview is not installed; opening {url} in your default browser (Ctrl+C to stop).")
            webbrowser.open(url)
            while thread.is_alive():
                time.sleep(0.5)
            return 0

        try:
            webview.create_window(
                "Google Wifi Control Panel — gwifi",
                url,
                width=width,
                height=height,
                min_size=(960, 640),
            )
            webview.start()
            return 0
        except Exception as exc:
            if not open_browser_fallback:
                raise
            print(f"Native window unavailable ({exc}); opening {url} in your browser.")
            webbrowser.open(url)
            while thread.is_alive():
                time.sleep(0.5)
            return 0
    except KeyboardInterrupt:
        return 0
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gwifi-desktop", description="Standalone gwifi desktop control panel")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="Path to gwifi config JSON")
    parser.add_argument("--group", default=None, help="Override default Google Wifi group ID")
    parser.add_argument("--demo", action="store_true", help="Launch with placeholder demo data (no credentials)")
    parser.add_argument("--check", action="store_true", help="Start server, verify /api/health, and exit")
    parser.add_argument("--check-file", type=Path, default=None, help="Write /api/health JSON to file and exit")
    args = parser.parse_args(argv)
    return launch_desktop(
        config_path=args.config,
        group_id=args.group,
        demo=args.demo,
        check_only=args.check,
        check_file=args.check_file,
    )


if __name__ == "__main__":
    raise SystemExit(main())
