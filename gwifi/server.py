"""Headless local HTTP sidecar server for gwifi desktop clients (e.g. Electron)."""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import threading
import time
from pathlib import Path
from typing import Sequence

import requests

from . import __version__
from .auth import DEFAULT_CONFIG_PATH


def _find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _wait_for_health(url: str, timeout: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = requests.get(f"{url}/api/health", timeout=1.0)
            if resp.status_code == 200:
                return resp.json()
        except Exception as exc:
            last_err = exc
        time.sleep(0.1)
    raise RuntimeError(f"gwifi server did not become ready at {url}: {last_err}")


def run_server(
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    config_path: Path | str = DEFAULT_CONFIG_PATH,
    group_id: str | None = None,
    demo: bool = False,
    auth_token: str | None = None,
    check_only: bool = False,
    check_file: Path | str | None = None,
) -> int:
    """Start the FastAPI backend on localhost and emit a JSON readiness line on stdout."""
    import uvicorn

    from .web.app import create_app

    resolved_port = _find_free_port(host) if port == 0 else int(port)
    url = f"http://{host}:{resolved_port}"
    token = auth_token if auth_token is not None else os.environ.get("GWIFI_UI_TOKEN", "")

    app = create_app(
        config_path=config_path,
        group_id=group_id,
        demo=demo,
        auth_token=token,
    )
    config = uvicorn.Config(app, host=host, port=resolved_port, log_level="warning", log_config=None)
    server = uvicorn.Server(config)

    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    stop_event = threading.Event()

    def _handle_stop(_signum: int, _frame: object) -> None:
        stop_event.set()

    prev_sigterm = None
    prev_sigint = None
    if threading.current_thread() is threading.main_thread():
        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_stop)
        except Exception:
            prev_sigterm = None
        try:
            prev_sigint = signal.signal(signal.SIGINT, _handle_stop)
        except Exception:
            prev_sigint = None

    try:
        health = _wait_for_health(url)
        if check_only or check_file:
            payload = json.dumps(health, indent=2)
            if check_file:
                Path(check_file).write_text(payload, encoding="utf-8")
            print(payload, flush=True)
            return 0

        print(
            json.dumps(
                {
                    "ready": True,
                    "url": url,
                    "port": resolved_port,
                    "version": __version__,
                    "demo": demo,
                }
            ),
            flush=True,
        )

        while not stop_event.is_set() and thread.is_alive():
            stop_event.wait(0.25)
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)
        if prev_sigterm is not None:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except Exception:
                pass
        if prev_sigint is not None:
            try:
                signal.signal(signal.SIGINT, prev_sigint)
            except Exception:
                pass


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gwifi-server",
        description="Headless local FastAPI sidecar server for gwifi desktop apps",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=0, help="Bind port; 0 picks a free ephemeral port")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="Path to gwifi config JSON")
    parser.add_argument("--group", default=None, help="Override default Google Wifi group ID")
    parser.add_argument("--demo", action="store_true", help="Serve placeholder demo data without credentials")
    parser.add_argument("--check", action="store_true", help="Start server, verify /api/health, and exit")
    parser.add_argument("--check-file", type=Path, default=None, help="Write /api/health JSON to file and exit")
    args = parser.parse_args(argv)
    return run_server(
        host=args.host,
        port=args.port,
        config_path=args.config,
        group_id=args.group,
        demo=args.demo,
        check_only=args.check,
        check_file=args.check_file,
    )


if __name__ == "__main__":
    raise SystemExit(main())
