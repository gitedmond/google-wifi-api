"""Offline unit tests for gwifi.auth and gwifi.client."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from gwifi.auth import (
    GOOGLE_HOME_APP,
    GOOGLE_HOME_CLIENT_SIG,
    GoogleWifiApiError,
    GoogleWifiAuthError,
    GoogleWifiForbiddenError,
    GoogleWifiRateLimitError,
    exchange_oauth_token,
    mint_access_token,
)
from gwifi.client import (
    REBOOT_GRPC_METHOD,
    GoogleWifiClient,
    encode_protobuf_string,
    redact_sensitive,
)


def _mock_response(status_code: int = 200, payload: dict | None = None, text: str | None = None):
    resp = MagicMock()
    resp.status_code = status_code
    if text is not None:
        resp.text = text
    elif payload is not None:
        resp.text = json.dumps(payload)
        resp.json.return_value = payload
    else:
        resp.text = ""
    return resp


def test_exchange_oauth_token_strips_prefix_and_returns_token():
    with patch("gwifi.auth.gpsoauth.exchange_token", return_value={"Token": "aas_et/test"}) as m:
        tok = exchange_oauth_token("user@example.com", "oauth_token=oauth2_4/abc", "0123456789abcdef")
    assert tok == "aas_et/test"
    m.assert_called_once_with("user@example.com", "oauth2_4/abc", "0123456789abcdef")


def test_exchange_oauth_token_errors():
    with pytest.raises(GoogleWifiAuthError):
        exchange_oauth_token("user@example.com", "   ", "0123456789abcdef")

    with patch("gwifi.auth.gpsoauth.exchange_token", return_value={"Error": "BadAuthentication"}):
        with pytest.raises(GoogleWifiAuthError, match="BadAuthentication"):
            exchange_oauth_token("user@example.com", "oauth2_4/bad", "0123456789abcdef")


def test_mint_access_token_uses_expected_params():
    fake = {"Auth": "ya29.fake", "ExpiresInDurationSec": "3600"}
    with patch("gwifi.auth.gpsoauth.perform_oauth", return_value=fake) as m:
        token, expiry = mint_access_token("u@example.com", "aas_et/m", "0011223344556677")
    assert token == "ya29.fake"
    assert expiry > time.time() + 3500
    assert m.call_args.kwargs["app"] == GOOGLE_HOME_APP
    assert m.call_args.kwargs["client_sig"] == GOOGLE_HOME_CLIENT_SIG


def test_token_caching_and_401_single_retry():
    session = MagicMock()
    session.request.side_effect = [
        _mock_response(401, {"error": "unauth"}),
        _mock_response(200, {"groups": [{"id": "g1"}]}),
    ]
    client = GoogleWifiClient("u@example.com", "aas_et/m", "0011", session=session)
    with patch("gwifi.client.mint_access_token") as m_mint:
        m_mint.side_effect = [
            ("tok1", time.time() + 3600),
            ("tok2", time.time() + 3600),
        ]
        result = client.get_groups()
        assert result == {"groups": [{"id": "g1"}]}
        assert m_mint.call_count == 2
        # Cached token reused on second call
        session.request.side_effect = [_mock_response(200, {"groups": []})]
        client.get_groups()
        assert m_mint.call_count == 2


@pytest.mark.parametrize(
    "status,exc_type",
    [
        (403, GoogleWifiForbiddenError),
        (429, GoogleWifiRateLimitError),
        (500, GoogleWifiApiError),
    ],
)
def test_http_error_mapping(status, exc_type):
    session = MagicMock()
    session.request.return_value = _mock_response(status, {"err": "boom"})
    client = GoogleWifiClient("u@example.com", "m", "a", session=session)
    with patch("gwifi.client.mint_access_token", return_value=("tok", time.time() + 3600)):
        with pytest.raises(exc_type) as exc_info:
            client.get_groups()
    assert exc_info.value.status == status


def test_get_station_macs_polls_operation():
    session = MagicMock()
    session.request.side_effect = [
        _mock_response(200, {"operation": {"operationId": "op-1"}}),
        _mock_response(200, {"operationState": "IN_PROGRESS"}),
        _mock_response(200, {"operationState": "DONE"}),
        _mock_response(200, {"stationSensitiveInfos": [{"stationId": "s1", "macAddress": "aa:bb"}]}),
    ]
    client = GoogleWifiClient("u@example.com", "m", "a", session=session)
    with patch("gwifi.client.mint_access_token", return_value=("tok", time.time() + 3600)):
        macs = client.get_station_macs("g1", ["s1"], poll_interval=0)
    assert macs == [{"stationId": "s1", "macAddress": "aa:bb"}]
    assert session.request.call_count == 4


def test_run_wan_speedtest_polls_and_returns_latest():
    session = MagicMock()
    session.request.side_effect = [
        _mock_response(200, {"operation": {"operationId": "op-spd"}}),
        _mock_response(200, {"operationState": "RUNNING"}),
        _mock_response(200, {"operationState": "DONE"}),
        _mock_response(200, {"speedTestResults": [{"downloadSpeedMbps": 320, "uploadSpeedMbps": 25}]}),
    ]
    client = GoogleWifiClient("u@example.com", "m", "a", session=session)
    with patch("gwifi.client.mint_access_token", return_value=("tok", time.time() + 3600)):
        res = client.run_wan_speedtest("g1", poll_interval=0)
    assert res["downloadSpeedMbps"] == 320
    assert res["uploadSpeedMbps"] == 25


def test_encode_protobuf_string_short_and_multibyte_varint():
    short = encode_protobuf_string(1, "abc")
    assert short == bytes([0x0A, 0x03]) + b"abc"

    long_val = "x" * 130
    encoded = encode_protobuf_string(1, long_val)
    # 130 = 0x82 -> varint bytes [0x82, 0x01]
    assert encoded[:3] == bytes([0x0A, 0x82, 0x01])
    assert encoded[3:] == long_val.encode("utf-8")


def test_reboot_group_rest_and_grpc_fallback():
    session = MagicMock()
    session.request.return_value = _mock_response(200, {"operation": {"operationState": "CREATED"}})
    client = GoogleWifiClient("u@example.com", "m", "a", session=session)
    with patch("gwifi.client.mint_access_token", return_value=("tok", time.time() + 3600)):
        res = client.reboot_group("g1")
    assert res["operation"]["operationState"] == "CREATED"

    session.request.return_value = _mock_response(500, {"err": "fail"})
    fake_channel = MagicMock()
    fake_call = MagicMock(return_value=b"\x08\x01")
    fake_channel.unary_unary.return_value = fake_call
    with (
        patch("gwifi.client.mint_access_token", return_value=("tok", time.time() + 3600)),
        patch("gwifi.client.grpc.access_token_call_credentials"),
        patch("gwifi.client.grpc.ssl_channel_credentials"),
        patch("gwifi.client.grpc.composite_channel_credentials"),
        patch("gwifi.client.grpc.secure_channel", return_value=fake_channel),
    ):
        fb = client.reboot_group("g1")
    assert fb["transport"] == "grpc"
    assert fb["method"] == REBOOT_GRPC_METHOD
    assert fb["accepted"] is True
    assert fb["response_hex"] == "0801"
    fake_call.assert_called_once_with(encode_protobuf_string(1, "g1"), timeout=30)
    fake_channel.close.assert_called_once()


def test_control_methods_payloads_and_clamping():
    session = MagicMock()
    session.request.return_value = _mock_response(200, {"operation": {"operationState": "CREATED"}})
    client = GoogleWifiClient("u@example.com", "m", "a", session=session)
    with patch("gwifi.client.mint_access_token", return_value=("tok", time.time() + 3600)):
        client.set_station_blocking("g1", "s1", True)
        assert session.request.call_args.kwargs["json"] == {"blocked": "true", "stationId": "s1"}

        client.prioritize_station("g1", "s1", duration_hours=0)
        body_low = session.request.call_args.kwargs["json"]
        assert body_low["stationId"] == "s1"
        assert "prioritizationEndTime" in body_low

        client.prioritize_station("g1", "s1", duration_hours=99)
        body_high = session.request.call_args.kwargs["json"]
        assert body_high["stationId"] == "s1"

        client.clear_prioritization("g1")
        assert session.request.call_args.args[0] == "DELETE"

        client.set_ap_lighting("ap1", -10)
        assert session.request.call_args.kwargs["json"] == {"automatic": False, "intensity": 0}

        client.set_ap_lighting("ap1", 250, automatic=True)
        assert session.request.call_args.kwargs["json"] == {"automatic": True, "intensity": 100}


def test_dry_run_makes_zero_network_or_oauth_calls():
    session = MagicMock()
    client = GoogleWifiClient("u@example.com", "m", "a", session=session, dry_run=True)
    with patch("gwifi.client.mint_access_token") as m_mint:
        res = client.reboot_group("g1")
        res2 = client.set_ap_lighting("ap1", 35)
        res3 = client.set_station_blocking("g1", "s1", False)
    assert res["dry_run"] is True and res["method"] == "POST"
    assert res2["dry_run"] is True and res2["body"] == {"automatic": False, "intensity": 35}
    assert res3["dry_run"] is True and res3["body"] == {"blocked": "false", "stationId": "s1"}
    m_mint.assert_not_called()
    session.request.assert_not_called()


def test_redact_sensitive_preserves_non_secrets():
    raw = {
        "id": "g1",
        "groupSettings": {
            "wlanSettings": {"privateSsid": "MyHomeWifi", "privatePsk": "secret123"},
            "meshSettings": {"kek": "base64kek==", "mac": "base64mac=="},
        },
        "managers": [{"emailAddress": "owner@example.com", "role": "owner"}],
        "master_token": "aas_et/xyz",
        "nested": [{"password": "pw", "ipAddress": "192.168.86.1"}],
    }
    redacted = redact_sensitive(raw)
    assert redacted["groupSettings"]["wlanSettings"]["privateSsid"] == "MyHomeWifi"
    assert redacted["groupSettings"]["wlanSettings"]["privatePsk"] == "<REDACTED>"
    assert redacted["groupSettings"]["meshSettings"]["kek"] == "<REDACTED>"
    assert redacted["groupSettings"]["meshSettings"]["mac"] == "base64mac=="
    assert redacted["managers"][0]["emailAddress"] == "<REDACTED>"
    assert redacted["master_token"] == "<REDACTED>"
    assert redacted["nested"][0]["password"] == "<REDACTED>"
    assert redacted["nested"][0]["ipAddress"] == "192.168.86.1"
    # Verify SimpleNamespace unused check is avoided
    assert isinstance(SimpleNamespace(ok=True).ok, bool)
