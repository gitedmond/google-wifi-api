"""Offline unit tests for gwifi.proto_wire and gwifi.settings."""

from __future__ import annotations

import time
from unittest.mock import MagicMock, patch

import pytest

from gwifi import settings
from gwifi.client import GoogleWifiClient
from gwifi.proto_wire import (
    decode_fields,
    encode_field_bool,
    encode_field_bytes,
    encode_field_string,
    encode_field_varint,
    encode_repeated_string,
    parse_lan_addresses_response,
    parse_operation_wrapper,
)


def _as_dict(data: bytes) -> dict[int, list[int | bytes]]:
    out: dict[int, list[int | bytes]] = {}
    for fnum, _wtype, val in decode_fields(data):
        out.setdefault(fnum, []).append(val)
    return out


def _make_op_response(op_id: str, state: int = 1, op_field: int = 1) -> bytes:
    op_msg = encode_field_string(1, op_id) + encode_field_varint(2, state)
    return encode_field_bytes(op_field, op_msg)


def _make_client(dry_run: bool = False) -> GoogleWifiClient:
    return GoogleWifiClient("u@example.com", "m", "a", session=MagicMock(), dry_run=dry_run)


def test_proto_wire_round_trip():
    msg = (
        encode_field_string(1, "grp-1")
        + encode_field_varint(2, 51820)
        + encode_field_bool(3, True)
        + encode_field_bool(4, False)
        + encode_repeated_string(5, ["1.1.1.1", "1.0.0.1"])
    )
    decoded = _as_dict(msg)
    assert decoded[1] == [b"grp-1"]
    assert decoded[2] == [51820]
    assert decoded[3] == [1]
    assert 4 not in decoded  # proto3 omits false
    assert decoded[5] == [b"1.1.1.1", b"1.0.0.1"]


def test_parse_operation_and_lan_responses():
    op_resp = parse_operation_wrapper(_make_op_response("op-123", state=2))
    assert op_resp["operation_id"] == "op-123"
    assert op_resp["operation_state_code"] == 2

    lan_ok = parse_lan_addresses_response(_make_op_response("op-lan", state=1, op_field=4))
    assert lan_ok["ok"] is True
    assert lan_ok["operation_id"] == "op-lan"

    err_msg = encode_field_varint(2, 7)
    lan_err = parse_lan_addresses_response(encode_field_bytes(1, err_msg))
    assert lan_err["ok"] is False
    assert lan_err["error_code"] == 7


def test_set_dns_wire_payload_and_validation():
    client = _make_client()
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-dns")) as m:
        res = settings.set_dns(client, "g1", "custom", ["192.168.86.53"], ["2606:4700:4700::1111"])
    assert res["operation_id"] == "op-dns"
    method, payload = m.call_args.args
    assert method == settings.METHOD_UPDATE_DNS
    outer = _as_dict(payload)
    assert outer[1] == [b"g1"]
    cfg = _as_dict(outer[2][0])  # type: ignore[arg-type]
    assert cfg[1] == [3]  # CUSTOM
    assert cfg[2] == [b"192.168.86.53"]
    assert cfg[3] == [b"2606:4700:4700::1111"]

    with pytest.raises(ValueError, match="requires at least one"):
        settings.set_dns(client, "g1", "custom")
    with pytest.raises(ValueError, match="may only be specified"):
        settings.set_dns(client, "g1", "auto", ["1.1.1.1"])
    with pytest.raises(ValueError, match="Invalid DNS IPv4"):
        settings.set_dns(client, "g1", "custom", ["999.1.1.1"])
    with pytest.raises(ValueError, match="Invalid DNS IPv6"):
        settings.set_dns(client, "g1", "custom", ipv6_servers=["not-ipv6"])


def test_port_forward_create_ipv6_and_delete():
    client = _make_client()
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-pf")) as m:
        settings.add_port_forward(client, "g1", "192.168.86.51", 51820, 51820, 51820, "udp")
    method, payload = m.call_args.args
    assert method == settings.METHOD_CREATE_PORT_FORWARDING
    rule = _as_dict(_as_dict(payload)[2][0])  # type: ignore[arg-type]
    assert rule[1] == [51820]
    assert rule[2] == [51820]
    assert rule[3] == [51820]
    assert 4 not in rule  # tcp=False omitted
    assert rule[5] == [1]  # udp=True
    assert rule[6] == [b"192.168.86.51"]

    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-v6")) as m:
        settings.add_exposed_port_ipv6(client, "g1", "st-1", 443, 443, "both")
    method, payload = m.call_args.args
    assert method == settings.METHOD_CREATE_EXPOSED_PORT
    ep = _as_dict(_as_dict(payload)[2][0])  # type: ignore[arg-type]
    assert ep[1] == [b"st-1"]
    assert ep[2] == [2]  # IPv6
    assert ep[3] == [443]
    assert ep[4] == [443]
    assert ep[6] == [1]
    assert ep[7] == [1]

    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-del")) as m:
        settings.delete_port_forward(client, "g1", "st-1", 51820, 51820, "udp", lan_start=51820)
    method, payload = m.call_args.args
    assert method == settings.METHOD_DELETE_EXPOSED_PORT
    dp = _as_dict(_as_dict(payload)[2][0])  # type: ignore[arg-type]
    assert dp[1] == [b"st-1"]
    assert dp[2] == [1]  # IPv4
    assert dp[5] == [51820]
    assert dp[7] == [1]

    with pytest.raises(ValueError, match="1..65535"):
        settings.add_port_forward(client, "g1", "192.168.86.51", 0, 10, 10, "tcp")
    with pytest.raises(ValueError, match="cannot exceed"):
        settings.add_port_forward(client, "g1", "192.168.86.51", 9000, 8000, 8000, "tcp")
    with pytest.raises(ValueError, match="Invalid protocol"):
        settings.add_port_forward(client, "g1", "192.168.86.51", 80, 80, 80, "icmp")


def test_static_ip_set_and_remove():
    client = _make_client()
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-sip")) as m:
        settings.set_static_ip(client, "g1", "st-51", "192.168.86.51")
    outer = _as_dict(m.call_args.args[1])
    assert outer[1] == [b"g1"]
    res_msg = _as_dict(outer[2][0])  # type: ignore[arg-type]
    assert res_msg[1] == [b"st-51"]
    assert res_msg[2] == [b"192.168.86.51"]
    assert 3 not in res_msg  # remove=False omitted

    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-rem")) as m:
        settings.set_static_ip(client, "g1", "st-51", remove=True)
    outer = _as_dict(m.call_args.args[1])
    assert outer[3] == [1]  # remove=True
    res_msg = _as_dict(outer[2][0])  # type: ignore[arg-type]
    assert 2 not in res_msg  # ip omitted on remove

    with pytest.raises(ValueError, match="required"):
        settings.set_static_ip(client, "g1", "st-51")
    with pytest.raises(ValueError, match="remove=True"):
        settings.set_static_ip(client, "g1", "st-51", "192.168.86.51", remove=True)


def test_ipv6_upnp_lan_wpa3_and_dry_run():
    client = _make_client()
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-x")) as m:
        settings.set_ipv6(client, "g1", True)
        assert _as_dict(m.call_args.args[1])[2] == [1]
        settings.set_upnp(client, "g1", False)
        assert 2 not in _as_dict(m.call_args.args[1])
        settings.set_lan_addresses(
            client, "g1", "192.168.86.1", "255.255.255.0", "192.168.86.20", "192.168.86.250"
        )
        lan = _as_dict(_as_dict(m.call_args.args[1])[2][0])  # type: ignore[arg-type]
        assert lan[1] == [b"192.168.86.1"]
        assert lan[2] == [b"255.255.255.0"]
        assert lan[3] == [b"192.168.86.20"]
        assert lan[4] == [b"192.168.86.250"]
    with patch.object(client, "grpc_unary", return_value=b""):
        assert settings.set_wpa3(client, "g1", True)["ok"] is True

    with pytest.raises(ValueError, match="Invalid IPv4 network"):
        settings.set_lan_addresses(client, "g1", "192.168.86.1", "255.0.255.0", "192.168.86.20", "192.168.86.30")
    with pytest.raises(ValueError, match="must lie inside"):
        settings.set_lan_addresses(client, "g1", "192.168.86.1", "255.255.255.0", "10.0.0.2", "10.0.0.50")

    dry = _make_client(dry_run=True)
    with patch("gwifi.client.grpc.secure_channel") as m_chan:
        out = settings.set_dns(dry, "g1", "custom", ["1.1.1.1"])
    assert out["dry_run"] is True
    assert out["transport"] == "grpc"
    assert out["method"] == settings.METHOD_UPDATE_DNS
    assert out["request"]["ipv4_servers"] == ["1.1.1.1"]
    m_chan.assert_not_called()


def test_wait_operation_called_when_requested():
    client = _make_client()
    with (
        patch.object(client, "grpc_unary", return_value=_make_op_response("op-wait")),
        patch.object(client, "wait_operation", return_value={"operationState": "DONE"}) as m_wait,
        patch("gwifi.client.mint_access_token", return_value=("tok", time.time() + 3600)),
    ):
        res = settings.set_upnp(client, "g1", True, wait=True)
    m_wait.assert_called_once_with("op-wait")
    assert res["operation_final"] == {"operationState": "DONE"}
