"""Offline tests for Home Graph UsersService/{Get,Set}UserPreferences."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from gwifi import cli, proto_wire as pw, settings
from gwifi.client import GoogleWifiClient
from gwifi.mcp_server import create_mcp_server
from gwifi.web.app import create_app


def _build_fake_bclk_response() -> bytes:
    """Build a synthetic bcby response matching live Google Wifi selector 82/99 shapes."""
    leaf_bcli = pw.encode_field_varint(2, 919)
    leaf_bclm = pw.encode_field_varint(1, 2)  # OFF
    leaf = (
        pw.encode_field_bytes(1, leaf_bcli)
        + pw.encode_field_bytes(2, leaf_bclm)
        + pw.encode_field_string(3, "Video conferencing")
        + pw.encode_field_string(4, "Includes Google Meet, Zoom and more")
        + pw.encode_field_varint(7, 4)
    )
    leaf_on = (
        pw.encode_field_bytes(1, pw.encode_field_varint(2, 920))
        + pw.encode_field_bytes(2, pw.encode_field_varint(1, 1))  # ON
        + pw.encode_field_string(3, "Gaming")
        + pw.encode_field_varint(7, 4)
    )
    section = (
        pw.encode_field_bytes(1, pw.encode_field_varint(2, 918))
        + pw.encode_field_string(3, "Activities")
        + pw.encode_field_bytes(6, leaf)
        + pw.encode_field_bytes(6, leaf_on)
    )
    root = (
        pw.encode_field_bytes(1, pw.encode_field_varint(2, 916))
        + pw.encode_field_string(3, "Preferred activities")
        + pw.encode_field_bytes(6, section)
    )
    return pw.encode_field_bytes(1, root)


def test_user_preferences_wire_encode_and_parse() -> None:
    req = pw.encode_get_user_preferences_request("struct-123", 82)
    top = pw.decode_fields(req)
    assert (1, 2, b"struct-123") in top
    assert (2, 0, 82) in top
    assert (3, 2, pw.encode_field_string(1, "struct-123")) in top

    parsed = pw.parse_user_preferences_response(_build_fake_bclk_response())
    assert parsed["count"] == 2
    by_id = {it["category_id"]: it for it in parsed["items"]}
    assert by_id[919]["enabled"] is False
    assert by_id[919]["toggle_enum"] if "toggle_enum" in by_id[919] else True
    assert by_id[920]["enabled"] is True

    set_req = pw.encode_set_user_preferences_request(
        "struct-123",
        82,
        [{"category_id": 919, "enabled": True, "bcli_hex": by_id[919]["bcli_hex"]}],
    )
    set_fields = pw.decode_fields(set_req)
    assert (1, 2, b"struct-123") in set_fields
    assert (4, 0, 82) in set_fields
    bcll = [v for fn, wt, v in set_fields if fn == 2 and wt == 2][0]
    bcll_fields = pw.decode_fields(bcll)
    assert (1, 2, pw.encode_field_varint(2, 919)) in bcll_fields
    assert (2, 2, pw.encode_field_varint(1, 1)) in bcll_fields  # ON = 1

    set_resp = pw.parse_set_user_preferences_response(_build_fake_bclk_response())
    assert set_resp["ok"] is True
    assert set_resp["items"][0]["category_id"] == 919


def test_settings_prefs_dry_run_and_live_mock() -> None:
    dry = GoogleWifiClient("", "", "", dry_run=True)
    res_get = settings.get_user_preferences(dry, "grp-1", "qos")
    assert res_get["dry_run"] is True
    assert res_get["method"] == settings.METHOD_GET_USER_PREFERENCES
    assert res_get["request"]["selector_id"] == 82

    res_set = settings.set_qos_activity(dry, "grp-1", "video_conferencing", True)
    assert res_set["dry_run"] is True
    assert res_set["method"] == settings.METHOD_SET_USER_PREFERENCES
    assert res_set["request"]["category_id"] == 919
    assert res_set["request"]["enabled"] is True

    # Live mocked client preserves bcli bytes and handles INTERNAL gracefully
    live = GoogleWifiClient("u@example.com", "tok", "0123456789abcdef")
    live.get_groups = MagicMock(return_value={"groups": [{"id": "grp-1", "hgsStructureId": "struct-abc"}]})
    live.grpc_unary = MagicMock(return_value=_build_fake_bclk_response())

    out = settings.set_qos_activity(live, "grp-1", "video_conferencing", True)
    assert out["ok"] is True
    assert live.grpc_unary.call_count == 2  # GetUserPreferences then SetUserPreferences
    assert live.grpc_unary.call_args_list[1].kwargs["oauth_scope"] == settings.HOMEGRAPH_OAUTH_SCOPE

    live.grpc_unary = MagicMock(side_effect=RuntimeError("gRPC error (StatusCode.INTERNAL): Internal error"))
    unsup = settings.get_user_preferences(live, "grp-1", "afc")
    assert unsup["supported"] is False
    assert unsup["items"] == []


def test_cli_prefs_qos_notifications_dry_run(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg.json"
    cfg.write_text(
        json.dumps(
            {
                "email": "u@example.com",
                "master_token": "tok",
                "android_id": "0123456789abcdef",
                "group_id": "grp-1",
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["--config", str(cfg), "prefs", "get", "qos", "--dry-run"]) == 0
    assert cli.main(["--config", str(cfg), "prefs", "set", "--selector", "qos", "--category", "gaming", "--on", "--dry-run"]) == 0
    assert cli.main(["--config", str(cfg), "qos", "--video-conferencing", "on", "--dry-run"]) == 0
    assert cli.main(["--config", str(cfg), "notifications", "--new-device", "on", "--dry-run"]) == 0


def test_web_and_mcp_prefs_demo_and_dry_run() -> None:
    app = create_app(demo=True)
    client = TestClient(app)
    r_get = client.get("/api/prefs?selector=all")
    assert r_get.status_code == 200
    body = r_get.json()
    assert body["qos"]["supported"] is True
    assert body["afc"]["supported"] is False

    r_set = client.post(
        "/api/actions/prefs",
        json={"selector": "qos", "category": "video_conferencing", "enabled": True, "dry_run": True},
    )
    assert r_set.status_code == 200
    assert r_set.json()["dry_run"] is True

    mcp = create_mcp_server(config_path="/nonexistent/config.json")
    tools = {t.name: t for t in mcp._tool_manager.list_tools()}
    assert "gwifi_get_preferences" in tools
    assert "gwifi_set_preference" in tools
    assert tools["gwifi_set_preference"].parameters["properties"]["dry_run"]["default"] is True
