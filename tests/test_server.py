"""Tests for the headless gwifi.server sidecar and desktop auth endpoints."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import requests
from fastapi.testclient import TestClient

from gwifi import server
from gwifi.web.app import create_app


def test_server_demo_check_file(tmp_path: Path) -> None:
    out_file = tmp_path / "health.json"
    code = server.main(["--demo", "--port", "0", "--check-file", str(out_file)])
    assert code == 0
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["ok"] is True
    assert payload["demo"] is True
    assert payload["configured"] is True
    assert "email" in payload


def test_health_token_enforcement_and_signout(tmp_path: Path) -> None:
    cfg = tmp_path / "config.json"
    cfg.write_text(
        json.dumps(
            {
                "email": "user@example.com",
                "master_token": "secret",
                "android_id": "0123456789abcdef",
                "group_id": "grp-1",
            }
        ),
        encoding="utf-8",
    )
    app = create_app(config_path=cfg, demo=False, auth_token="secret-tok")
    client = TestClient(app)

    # /api/health stays unauthenticated and returns email
    health = client.get("/api/health")
    assert health.status_code == 200
    body = health.json()
    assert body["auth_required"] is True
    assert body["email"] == "user@example.com"

    # Protected endpoints reject missing/bad token
    assert client.get("/api/overview").status_code == 401
    assert client.post("/api/auth/signout").status_code == 401
    assert client.post("/api/auth/signout", headers={"X-GWIFI-Token": "wrong"}).status_code == 401

    # Sign out removes local config file when token matches
    res = client.post("/api/auth/signout", headers={"X-GWIFI-Token": "secret-tok"})
    assert res.status_code == 200
    assert res.json() == {"ok": True, "signed_out": True}
    assert not cfg.exists()


def test_overview_accepts_matching_token() -> None:
    app = create_app(demo=True, auth_token="demo-tok")
    client = TestClient(app)
    assert client.get("/api/overview").status_code == 401
    res = client.get("/api/overview", headers={"X-GWIFI-Token": "demo-tok"})
    assert res.status_code == 200
    assert res.json()["demo"] is True


def test_server_subprocess_readiness_and_shutdown() -> None:
    env = dict(os.environ)
    env["GWIFI_UI_TOKEN"] = "subproc-tok"
    proc = subprocess.Popen(
        [sys.executable, "-m", "gwifi.server", "--host", "127.0.0.1", "--port", "0", "--demo"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        assert proc.stdout is not None
        line = proc.stdout.readline().strip()
        assert line, "Expected JSON readiness line on stdout"
        ready = json.loads(line)
        assert ready["ready"] is True
        url = ready["url"]

        health = requests.get(f"{url}/api/health", timeout=5)
        assert health.status_code == 200
        assert health.json()["auth_required"] is True

        assert requests.get(f"{url}/api/overview", timeout=5).status_code == 401
        ok_ov = requests.get(f"{url}/api/overview", headers={"X-GWIFI-Token": "subproc-tok"}, timeout=5)
        assert ok_ov.status_code == 200
    finally:
        proc.terminate()
        proc.wait(timeout=10)
