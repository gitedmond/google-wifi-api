"""Offline unit tests for gwifi.web.app."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from gwifi.web.app import create_app


def test_web_demo_mode_reads_and_static(tmp_path: Path):
    app = create_app(config_path=tmp_path / "missing.json", demo=True)
    client = TestClient(app)

    assert client.get("/").status_code == 200
    assert "gwifi" in client.get("/").text

    health = client.get("/api/health").json()
    assert health["ok"] is True
    assert health["demo"] is True
    assert health["configured"] is True

    ov = client.get("/api/overview").json()
    assert ov["groups"]["groups"][0]["groupSettings"]["wlanSettings"]["privateSsid"] == "MyHomeWifi"
    assert ov["groups"]["groups"][0]["groupSettings"]["wlanSettings"]["privatePsk"] == "<REDACTED>"

    devs = client.get("/api/devices").json()
    assert len(devs["stations"]) >= 3

    usage = client.get("/api/usage?period=day").json()
    assert usage["period"] == "day"
    assert usage["usage"]["total_gb"] > 0

    assert client.get("/api/mesh-results").json()["count"] >= 1
    assert client.get("/api/firmware/ota").json()["status"] == "NOT_REQUIRED"
    assert client.get("/api/local-status").json()["dns"]["mode"] == "custom"


def test_web_token_protection_and_auth_exchange(tmp_path: Path):
    cfg = tmp_path / "config.json"
    app = create_app(config_path=cfg, demo=False, auth_token="secret-ui-tok")
    client = TestClient(app)

    # /api/health remains open so UI can check auth_required
    assert client.get("/api/health").json()["auth_required"] is True

    # Protected routes enforce X-GWIFI-Token
    assert client.get("/api/overview").status_code == 401
    assert client.post("/api/actions/dns", json={"mode": "auto", "dry_run": True}).status_code == 401

    headers = {"X-GWIFI-Token": "secret-ui-tok"}
    with (
        patch("gwifi.web.app.exchange_oauth_token", return_value="aas_et/mock_master"),
        patch("gwifi.web.app.GoogleWifiClient.get_groups", return_value={"groups": [{"id": "grp-99"}]}),
    ):
        resp = client.post(
            "/api/auth/exchange",
            headers=headers,
            json={"email": "user@example.com", "oauth_token": "oauth2_4/abc"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["group_id"] == "grp-99"
    assert "master_token" not in json.dumps(body)
    assert cfg.exists()


def test_web_actions_dry_run_and_redaction(tmp_path: Path):
    app = create_app(config_path=tmp_path / "missing.json", group_id="g1", demo=False)
    client = TestClient(app)

    r = client.post("/api/actions/dns", json={"mode": "custom", "ipv4_servers": ["1.1.1.1"], "dry_run": True})
    assert r.status_code == 200
    assert r.json()["method"].endswith("/UpdateDns")

    r = client.post(
        "/api/actions/port-forward",
        json={"ip": "192.168.86.20", "wan_start": 51820, "protocol": "udp", "dry_run": True},
    )
    assert r.status_code == 200
    assert r.json()["method"].endswith("/CreatePortForwarding")

    r = client.request(
        "DELETE",
        "/api/actions/port-forward",
        json={"station_id": "st-1", "start_port": 51820, "protocol": "udp", "dry_run": True},
    )
    assert r.status_code == 200
    assert r.json()["method"].endswith("/DeleteExposedPort")

    r = client.post("/api/actions/static-ip", json={"station_id": "st-1", "ip_address": "192.168.86.50", "dry_run": True})
    assert r.status_code == 200
    assert r.json()["method"].endswith("/UpdateStationStaticIp")

    for setting in ("ipv6", "upnp", "wpa3", "bandwidth_160mhz", "bridge_mode", "guest_psk_visibility"):
        resp = client.post("/api/actions/toggle", json={"setting": setting, "enabled": True, "dry_run": True})
        assert resp.status_code == 200
        assert resp.json()["dry_run"] is True

    wan = client.post(
        "/api/actions/wan",
        json={"mode": "pppoe", "username": "isp-u", "password": "topsecretpassword", "dry_run": True},
    )
    assert wan.status_code == 200
    assert "topsecretpassword" not in wan.text
    assert wan.json()["body"]["password"] == "<REDACTED>"

    wifi = client.post("/api/actions/wifi", json={"ssid": "MyHomeWifi", "psk": "supersecret99", "dry_run": True})
    assert wifi.status_code == 200
    assert "supersecret99" not in wifi.text

    assert client.post("/api/actions/device/pause", json={"station_id": "st-1", "paused": True, "dry_run": True}).status_code == 200
    assert client.post("/api/actions/device/prioritize", json={"clear": True, "dry_run": True}).status_code == 200
    assert client.post("/api/actions/device/rename", json={"station_id": "st-1", "name": "Desk PC", "dry_run": True}).status_code == 200
    assert client.post("/api/actions/lighting", json={"ap_id": "ap-1", "intensity": 25, "dry_run": True}).status_code == 200
    assert client.post("/api/actions/reboot", json={"dry_run": True}).status_code == 200
    assert client.post("/api/actions/speedtest", json={"kind": "mesh", "dry_run": True}).status_code == 200
    assert client.post("/api/actions/speedtest", json={"kind": "wan", "dry_run": True}).status_code == 200
    assert client.post("/api/actions/privacy", json={"cloud_services": True, "anonymous_stats": False, "dry_run": True}).status_code == 200
    assert client.post("/api/actions/labels", json={"action": "create", "name": "Kids", "station_ids": ["st-1"], "dry_run": True}).status_code == 200
    assert client.post("/api/actions/safe-search", json={"label_ids": ["lbl-1"], "enabled": True, "dry_run": True}).status_code == 200
    assert (
        client.post(
            "/api/actions/schedule",
            json={"action": "create", "label_ids": ["lbl-1"], "name": "Bedtime", "days": ["mon"], "start": "22:00", "end": "07:00", "dry_run": True},
        ).status_code
        == 200
    )

    # Validation error returns 400 cleanly
    bad = client.post("/api/actions/dns", json={"mode": "custom", "ipv4_servers": [], "dry_run": True})
    assert bad.status_code == 400
