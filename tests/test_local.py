"""Offline unit tests for gwifi.local."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from gwifi import local
from gwifi.auth import GoogleWifiApiError, GoogleWifiAuthError, GoogleWifiError, GoogleWifiForbiddenError


def _mock_response(status_code: int = 200, json_data=None, text: str = "{}") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    if json_data is not None:
        resp.json.return_value = json_data
    else:
        resp.json.side_effect = ValueError("No JSON")
    return resp


def test_get_local_status_http_https_and_redaction():
    sess = MagicMock()
    payload = {
        "dns": {"mode": "custom", "servers": ["1.1.1.1"]},
        "system": {"deviceId": "dev-1", "localAuthorizationToken": "secret-lat"},
    }
    sess.request.return_value = _mock_response(200, json_data=payload)

    res = local.get_local_status("192.168.86.1", session=sess, redact=True)
    args, kwargs = sess.request.call_args
    assert args == ("GET", "http://192.168.86.1/api/v1/status")
    assert kwargs["headers"]["Origin"] == "https://www.google.com"
    assert "verify" not in kwargs
    assert res["system"]["localAuthorizationToken"] == "<REDACTED>"

    # HTTPS triggered automatically when token is provided
    res_raw = local.get_local_status(
        "192.168.86.1", local_auth_token="lat-123", session=sess, redact=False
    )
    args, kwargs = sess.request.call_args
    assert args == ("GET", "https://192.168.86.1:8443/api/v1/status")
    assert kwargs["headers"]["cast-local-authorization-token"] == "lat-123"
    assert kwargs["verify"] is False
    assert res_raw["system"]["localAuthorizationToken"] == "secret-lat"


def test_get_local_status_error_codes():
    sess = MagicMock()
    sess.request.return_value = _mock_response(401)
    with pytest.raises(GoogleWifiAuthError):
        local.get_local_status("192.168.86.1", session=sess)

    sess.request.return_value = _mock_response(403)
    with pytest.raises(GoogleWifiForbiddenError):
        local.get_local_status("192.168.86.1", session=sess)

    sess.request.return_value = _mock_response(500)
    with pytest.raises(GoogleWifiApiError):
        local.get_local_status("192.168.86.1", session=sess)

    with pytest.raises(ValueError, match="Invalid router IPv4"):
        local.get_local_status("not-an-ip", session=sess)


def test_set_wan_config_modes_and_dry_run_redaction():
    # DHCP dry-run
    out = local.set_wan_config("192.168.86.1", "dhcp", local_auth_token="tok-secret", dry_run=True)
    assert out["dry_run"] is True
    assert out["url"] == "https://192.168.86.1:8443/api/v1/wan-configuration"
    assert out["headers"]["Origin"] == "https://www.google.com"
    assert out["headers"]["X-XSRF-Protection"] == "1"
    assert out["headers"]["cast-local-authorization-token"] == "<REDACTED>"
    assert out["body"] == {"type": "dhcp"}

    # PPPoE dry-run redacts password + token
    out = local.set_wan_config(
        "192.168.86.1",
        "pppoe",
        local_auth_token="tok-secret",
        username="isp-user",
        password="super-secret-password",
        dry_run=True,
    )
    assert out["body"] == {"type": "pppoe", "username": "isp-user", "password": "<REDACTED>"}
    assert "super-secret-password" not in str(out)
    assert "tok-secret" not in str(out)

    # Static IP live mock POST
    sess = MagicMock()
    sess.request.return_value = _mock_response(200, json_data={"status": "ok"})
    res = local.set_wan_config(
        "192.168.86.1",
        "static",
        local_auth_token="tok-123",
        ip_address="203.0.113.10",
        netmask="255.255.255.0",
        gateway="203.0.113.1",
        session=sess,
    )
    assert res["ok"] is True
    assert res["mode"] == "static"
    args, kwargs = sess.request.call_args
    assert args == ("POST", "https://192.168.86.1:8443/api/v1/wan-configuration")
    assert kwargs["verify"] is False
    assert kwargs["headers"]["X-XSRF-Protection"] == "1"
    assert kwargs["headers"]["cast-local-authorization-token"] == "tok-123"
    assert kwargs["json"] == {
        "type": "static",
        "ipAddress": "203.0.113.10",
        "netmask": "255.255.255.0",
        "gateway": "203.0.113.1",
    }

    # Validation checks
    with pytest.raises(ValueError, match="Invalid WAN mode"):
        local.set_wan_config("192.168.86.1", "pptp", dry_run=True)
    with pytest.raises(ValueError, match="username"):
        local.set_wan_config("192.168.86.1", "pppoe", password="pw", dry_run=True)
    with pytest.raises(ValueError, match="password"):
        local.set_wan_config("192.168.86.1", "pppoe", username="u", dry_run=True)
    with pytest.raises(ValueError, match="Invalid netmask"):
        local.set_wan_config(
            "192.168.86.1",
            "static",
            ip_address="203.0.113.10",
            netmask="255.0.255.0",
            gateway="203.0.113.1",
            dry_run=True,
        )


def test_resolve_root_ap_local_info():
    client = MagicMock()
    client.get_groups.return_value = {
        "groups": [
            {
                "id": "grp-1",
                "groupSettings": {"lanSettings": {"ipAddress": "192.168.88.1"}},
                "accessPoints": [
                    {"id": "leaf", "accessPointProperties": {"isGroupRoot": False, "localAuthorizationToken": "leaf-tok"}},
                    {"id": "root", "accessPointProperties": {"isGroupRoot": True, "localAuthorizationToken": "root-tok"}},
                ],
            }
        ]
    }
    ip, tok = local.resolve_root_ap_local_info(client, "grp-1")
    assert ip == "192.168.88.1"
    assert tok == "root-tok"

    with pytest.raises(GoogleWifiError, match="not found"):
        local.resolve_root_ap_local_info(client, "missing")
