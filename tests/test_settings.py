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


def test_160mhz_primary_and_guest_wifi():
    client = _make_client()

    with patch.object(client, "grpc_unary", return_value=b"") as m:
        res = settings.set_160mhz_bandwidth(client, "g1", True)
    assert res["ok"] is True
    outer = _as_dict(m.call_args.args[1])
    assert outer[1] == [b"g1"]
    assert _as_dict(outer[2][0])[1] == [1]  # type: ignore[arg-type]

    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-wifi")) as m:
        res = settings.set_primary_wifi(client, "g1", "MyHomeWifi", "supersecret99")
    assert res["operation_id"] == "op-wifi"
    outer = _as_dict(m.call_args.args[1])
    wlan = _as_dict(outer[2][0])  # type: ignore[arg-type]
    assert wlan[1] == [b"MyHomeWifi"]
    assert wlan[2] == [b"supersecret99"]

    dry = _make_client(dry_run=True)
    dry_wifi = settings.set_primary_wifi(dry, "g1", "MyHomeWifi", "supersecret99")
    assert dry_wifi["request"]["psk"] == "<REDACTED>"
    assert dry_wifi["payload_hex"] == "<REDACTED_CONTAINS_PSK>"

    with pytest.raises(ValueError, match="8..63"):
        settings.set_primary_wifi(client, "g1", "MyHomeWifi", "short")

    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-guest")) as m:
        settings.set_guest_wifi(
            client,
            "g1",
            True,
            ssid="MyHomeWifi-Guest",
            psk="guestpass123",
            shared_station_ids=["st-tv", "st-printer"],
        )
    outer = _as_dict(m.call_args.args[1])
    assert outer[1] == [b"g1"]
    assert _as_dict(outer[2][0])[1] == [1]  # type: ignore[arg-type]
    gwlan = _as_dict(outer[3][0])  # type: ignore[arg-type]
    assert gwlan[1] == [b"MyHomeWifi-Guest"]
    assert gwlan[2] == [b"guestpass123"]
    assert outer[4] == [b"st-tv", b"st-printer"]

    dry_guest = settings.set_guest_wifi(dry, "g1", True, ssid="MyHomeWifi-Guest", psk="guestpass123")
    assert dry_guest["request"]["psk"] == "<REDACTED>"
    assert dry_guest["payload_hex"] == "<REDACTED_CONTAINS_PSK>"

    with patch.object(client, "grpc_unary", return_value=b"") as m:
        assert settings.set_guest_psk_visibility(client, "g1", True)["ok"] is True
    assert _as_dict(m.call_args.args[1])[2] == [1]


def test_psks_and_wifiblaster_and_firmware():
    client = _make_client()
    psk_resp = encode_field_string(1, "primarySecret1") + encode_field_string(2, "guestSecret2") + encode_field_varint(3, 1)
    with (
        patch.object(client, "grpc_unary", side_effect=[_make_op_response("op-psk"), psk_resp]),
        patch.object(client, "wait_operation", return_value={"operationState": "DONE"}) as m_wait,
    ):
        redacted = settings.get_wifi_psks(client, "g1", redact=True)
    m_wait.assert_called_once_with("op-psk")
    assert redacted["primary_psk"] == "<REDACTED>"
    assert redacted["guest_psk"] == "<REDACTED>"
    assert redacted["has_primary_psk"] is True

    with (
        patch.object(client, "grpc_unary", side_effect=[_make_op_response("op-psk2"), psk_resp]),
        patch.object(client, "wait_operation", return_value={"operationState": "DONE"}),
    ):
        raw = settings.get_wifi_psks(client, "g1", redact=False)
    assert raw["primary_psk"] == "primarySecret1"
    assert raw["guest_psk"] == "guestSecret2"

    # Wifiblaster start + results
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-wb")) as m:
        wb = settings.start_wifiblaster_speedtest(client, "g1", ["st-1", "st-2"])
    assert wb["operation_id"] == "op-wb"
    assert _as_dict(m.call_args.args[1])[2] == [b"st-1", b"st-2"]

    ts_bytes = encode_field_varint(1, 1700000000)
    entry = (
        encode_field_bytes(1, ts_bytes)
        + encode_field_string(2, "ap-1")
        + encode_field_string(3, "st-1")
        + encode_field_varint(4, 245_000_000)
    )
    wb_resp = encode_field_bytes(1, entry)
    with patch.object(client, "grpc_unary", return_value=wb_resp) as m:
        res = settings.get_wifiblaster_results(client, "g1", latest_only=True)
    assert _as_dict(m.call_args.args[1])[4] == [1]
    assert res["count"] == 1
    assert res["results"][0]["throughput_mbps"] == 245.0
    assert res["results"][0]["station_id"] == "st-1"

    # Firmware status (verified: #1 ap_version, #2 ap_model_id) + reboot-when-ready
    with patch.object(client, "grpc_unary", return_value=encode_field_bool(1, True)) as m:
        fw = settings.get_ap_software_status(client, "14150.376.32", "BREEZE")
    assert fw["update_ready"] is True
    assert _as_dict(m.call_args.args[1])[1] == [b"14150.376.32"]
    assert _as_dict(m.call_args.args[1])[2] == [b"BREEZE"]

    with patch.object(client, "grpc_unary", return_value=b"") as m:
        rb = settings.reboot_when_update_ready(client, "g1")
    assert rb["ok"] is True
    assert _as_dict(m.call_args.args[1])[1] == [b"g1"]


def test_privacy_labels_safesearch_family_pause_and_prioritize_grpc():
    client = _make_client()

    # Privacy / UpdateDataCollection (verified field mapping: #1 anon, #2 cloud_services, #3 nlos)
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-dc")) as m:
        settings.set_data_collection(client, "g1", cloud_services=True, anonymous_stats=False)
    outer = _as_dict(m.call_args.args[1])
    dc = _as_dict(outer[2][0])  # type: ignore[arg-type]
    assert 1 not in dc  # anonymous_stats=False omitted
    assert dc[2] == [1]  # background_data_collection_opt_in=True
    mask = _as_dict(outer[3][0])  # type: ignore[arg-type]
    assert mask[1] == [
        b"data_collection_settings.background_data_collection_opt_in",
        b"data_collection_settings.anonymous_stats_opt_in",
    ]

    with pytest.raises(ValueError, match="at least one"):
        settings.set_data_collection(client, "g1")

    # StationSet CRUD
    set_resp = encode_field_bytes(
        1,
        encode_field_string(1, "set-1")
        + encode_field_string(2, "Kids")
        + encode_field_bytes(3, encode_field_string(1, "st-a")),
    )
    with patch.object(client, "grpc_unary", return_value=set_resp) as m:
        created = settings.create_station_set(client, "g1", "Kids", ["st-a"])
    assert created["id"] == "set-1"
    assert created["name"] == "Kids"
    assert created["station_ids"] == ["st-a"]
    c_outer = _as_dict(m.call_args.args[1])
    assert c_outer[2] == [b"Kids"]
    assert _as_dict(c_outer[4][0])[1] == [b"st-a"]  # type: ignore[arg-type]

    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-upd")) as m:
        settings.update_station_set(client, "g1", "set-1", name="Kids Room", station_ids=["st-a", "st-b"])
    u_outer = _as_dict(m.call_args.args[1])
    assert u_outer[2] == [b"set-1"]
    assert u_outer[3] == [b"Kids Room"]
    assert _as_dict(u_outer[5][0])[1] == [b"name", b"members"]  # type: ignore[arg-type]

    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-del")) as m:
        settings.delete_station_set(client, "g1", "set-1")
    assert _as_dict(m.call_args.args[1])[2] == [b"set-1"]

    # SafeSearch content filtering (enum 1 = on, 2 = off)
    with patch.object(client, "grpc_unary", return_value=b"") as m:
        settings.set_content_filtering(client, "g1", ["set-1"], enabled=True, create=False)
    assert m.call_args.args[0] == settings.METHOD_UPDATE_CONTENT_FILTERING
    ss_outer = _as_dict(m.call_args.args[1])
    pol = _as_dict(ss_outer[2][0])  # type: ignore[arg-type]
    assert pol[2] == [b"set-1"]
    assert pol[3] == [1]
    assert _as_dict(ss_outer[3][0])[1] == [b"station_set_ids", b"safe_filtering_mode", b"domain_policies"]  # type: ignore[arg-type]

    with patch.object(client, "grpc_unary", return_value=b"") as m:
        settings.set_content_filtering(client, "g1", ["set-1"], enabled=False, create=True)
    assert m.call_args.args[0] == settings.METHOD_CREATE_CONTENT_FILTERING
    assert _as_dict(_as_dict(m.call_args.args[1])[2][0])[3] == [2]  # type: ignore[arg-type]

    # Family pause (#2 station_set_ids, #3 station_ids, #4 blocked, #5 Timestamp)
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-fp")) as m:
        settings.set_family_blocking(client, "g1", True, station_ids=["st-1"], station_set_ids=["set-1"], duration_minutes=30)
    fp_outer = _as_dict(m.call_args.args[1])
    assert fp_outer[2] == [b"set-1"]
    assert fp_outer[3] == [b"st-1"]
    assert fp_outer[4] == [1]
    assert _as_dict(fp_outer[5][0])[1][0] > int(time.time())  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="blocked=True"):
        settings.set_family_blocking(client, "g1", False, station_ids=["st-1"], duration_minutes=10)

    # Prioritize via gRPC
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-pr")) as m:
        settings.set_prioritized_station_grpc(client, "g1", "st-1", duration_hours=2)
    pr_outer = _as_dict(m.call_args.args[1])
    prio = _as_dict(pr_outer[2][0])  # type: ignore[arg-type]
    assert prio[3] == [b"st-1"]
    assert _as_dict(prio[1][0])[1][0] > int(time.time())  # type: ignore[arg-type]


def test_frontend_services_mesh_results_ppn_schedules_and_mesh_command():
    client = _make_client()

    # FrontendGroupsService/GetGroupOTAStatus
    ota_resp = (
        encode_field_varint(1, 1)
        + encode_field_string(4, "We're close")
        + encode_field_bytes(5, encode_field_varint(1, 5))
    )
    with patch.object(client, "grpc_unary", return_value=ota_resp):
        ota = settings.get_group_ota_status(client, "g1")
    assert ota["status"] == "NOT_REQUIRED"
    assert ota["subtitle"] == "We're close"
    assert ota["poll_interval"] == {"seconds": 5, "nanos": 0}

    # FrontendMetricsService/GetHistoricalUsageMetrics
    pt = encode_field_bytes(1, encode_field_varint(1, 1700000000)) + encode_field_varint(2, 100) + encode_field_varint(3, 500)
    day_bucket = encode_field_varint(1, 1_000_000_000) + encode_field_varint(2, 2_000_000_000) + encode_field_bytes(3, pt)
    spd_entry = encode_field_bytes(1, encode_field_varint(1, 1700000000)) + encode_field_varint(3, 450_000_000)
    usage_resp = encode_field_bytes(1, day_bucket) + encode_field_bytes(4, spd_entry)
    with patch.object(client, "grpc_unary", return_value=usage_resp) as m:
        usage = settings.get_historical_usage(client, "g1", "America/New_York", include_series=True)
    assert _as_dict(m.call_args.args[1])[2] == [b"America/New_York"]
    assert usage["usage"]["day"]["total_gb"] == 3.0
    assert usage["usage"]["day"]["points"][0]["rx_bytes"] == 500
    assert usage["speed_samples"]["day"][0]["speed_mbps"] == 450.0

    # FrontendMetricsService/GetStationHistoricalUsageMetrics
    st_val = encode_field_bytes(1, encode_field_varint(1, 500) + encode_field_varint(2, 1500))
    map_entry = encode_field_string(1, "st-1") + encode_field_bytes(2, st_val)
    with patch.object(client, "grpc_unary", return_value=encode_field_bytes(1, map_entry)):
        st_usage = settings.get_station_historical_usage(client, "g1", "UTC")
    assert st_usage["count"] == 1
    assert st_usage["stations"]["st-1"]["day"]["rx_bytes"] == 1500

    # FrontendSchedulingService/ListCurrentPauses
    p_entry = encode_field_string(1, "st-1") + encode_field_bytes(2, encode_field_varint(1, 2))
    with patch.object(client, "grpc_unary", return_value=encode_field_bytes(1, p_entry)):
        pauses = settings.list_current_pauses(client, "g1")
    assert pauses["count"] == 1
    assert pauses["pauses"]["st-1"]["reason"] == "SCHEDULE"

    # InsightsService/GetMeshSpeedTestResults
    mr_entry = (
        encode_field_bytes(1, encode_field_varint(1, 1700000000))
        + encode_field_string(2, "ap-2")
        + encode_field_varint(4, 103_000_000)
    )
    with patch.object(client, "grpc_unary", return_value=encode_field_bytes(1, mr_entry)):
        mr = settings.get_mesh_speedtest_results_grpc(client, "g1")
    assert mr["results"][0]["receive_mbps"] == 103.0

    # GetPpn & UpdatePpnStationExclusionRules
    ppn_resp = encode_field_bool(1, True) + encode_field_bytes(
        3, encode_field_string(1, "st-1") + encode_field_bool(2, True)
    )
    with patch.object(client, "grpc_unary", return_value=ppn_resp):
        ppn = settings.get_ppn(client, "g1")
    assert ppn["enabled"] is True
    assert ppn["station_rules"] == [{"station_id": "st-1", "excluded": True}]

    with patch.object(client, "grpc_unary", return_value=b"") as m:
        settings.update_ppn_station_exclusion_rules(client, "g1", exclude_station_ids=["st-1"], include_station_ids=["st-2"])
    ex_outer = _as_dict(m.call_args.args[1])
    assert ex_outer[2] == [b"st-1"]
    assert ex_outer[3] == [b"st-2"]

    # FamilyHubService Create/Update/DeleteBlockingSchedule (including midnight wrap)
    with patch.object(client, "grpc_unary", return_value=b"") as m:
        settings.create_blocking_schedule(
            client, "g1", ["set-1"], "Bedtime", ["fri"], "22:30", "07:00", "America/New_York"
        )
    cs_outer = _as_dict(m.call_args.args[1])
    pol = _as_dict(cs_outer[2][0])  # type: ignore[arg-type]
    assert pol[2] == [b"set-1"]
    sched = _as_dict(pol[3][0])  # type: ignore[arg-type]
    assert sched[1] == [b"Bedtime"]
    assert sched[2] == [b"America/New_York"]
    win = _as_dict(sched[3][0])  # type: ignore[arg-type]
    assert win[1] == [5]  # FRIDAY
    assert win[3] == [6]  # wraps to SATURDAY

    with patch.object(client, "grpc_unary", return_value=b"") as m:
        settings.update_blocking_schedule(
            client, "g1", "pol-1", ["set-1"], "Bedtime", ["mon"], "21:00", "23:00", "UTC"
        )
    up_outer = _as_dict(m.call_args.args[1])
    assert _as_dict(up_outer[2][0])[1] == [b"pol-1"]  # type: ignore[arg-type]
    assert 3 in up_outer  # FieldMask present

    with patch.object(client, "grpc_unary", return_value=b"") as m:
        settings.delete_blocking_schedule(client, "g1", "pol-1")
    assert _as_dict(m.call_args.args[1])[2] == [b"pol-1"]

    with pytest.raises(ValueError, match="identical"):
        settings.create_blocking_schedule(client, "g1", ["set-1"], "Bad", ["mon"], "10:00", "10:00")

    # MeshInteractionService/SendCommands (uses homegraph oauth scope)
    mc_resp = encode_field_bytes(
        1,
        encode_field_bytes(
            1,
            encode_field_bytes(
                3,
                encode_field_string(1, "example.Command") + encode_field_string(2, "AA=="),
            ),
        ),
    )
    with patch.object(client, "grpc_unary", return_value=mc_resp) as m:
        mc = settings.mesh_send_command(client, "struct-1", "device/1/cmd", "example.Command", b"\x01")
    assert m.call_args.kwargs["oauth_scope"] == settings.HOMEGRAPH_OAUTH_SCOPE
    assert mc["count"] == 1
    assert mc["responses"][0]["result"]["command_type"] == "example.Command"


def test_v040_hidden_rpcs_and_station_rename():
    client = _make_client()

    # DeletePrioritizedStation (bvtg: #1 group_id)
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-dp")) as m:
        res = settings.delete_prioritized_station_grpc(client, "g1")
    assert m.call_args.args[0] == settings.METHOD_DELETE_PRIORITIZED_STATION
    assert _as_dict(m.call_args.args[1])[1] == [b"g1"]
    assert res["operation_id"] == "op-dp"

    # EnableLocalSpeedTest (bvti: #1 root_ap_id)
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-el")) as m:
        res = settings.enable_local_speedtest(client, "ap-root")
    assert m.call_args.args[0] == settings.METHOD_ENABLE_LOCAL_SPEEDTEST
    assert _as_dict(m.call_args.args[1])[1] == [b"ap-root"]
    assert res["operation_id"] == "op-el"

    # StartMeshSpeedTest (bvtp: #1 leaf_ap_id, #2 root_ap_id)
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-sm")) as m:
        res = settings.start_mesh_speedtest_grpc(client, "ap-leaf", "ap-root")
    assert m.call_args.args[0] == settings.METHOD_START_MESH_SPEEDTEST
    sm_outer = _as_dict(m.call_args.args[1])
    assert sm_outer[1] == [b"ap-leaf"]
    assert sm_outer[2] == [b"ap-root"]
    assert res["operation_id"] == "op-sm"

    # run_mesh_speedtest_grpc 2-step flow + results
    mr_entry = (
        encode_field_bytes(1, encode_field_varint(1, 1700000000))
        + encode_field_string(2, "ap-leaf")
        + encode_field_varint(4, 250_000_000)
    )
    with (
        patch.object(
            client,
            "grpc_unary",
            side_effect=[
                _make_op_response("op-el"),
                _make_op_response("op-sm1"),
                encode_field_bytes(1, mr_entry),
            ],
        ) as m,
        patch.object(client, "wait_operation", return_value={"operationState": "DONE"}) as m_wait,
    ):
        run = settings.run_mesh_speedtest_grpc(client, "g1", "ap-root", ["ap-leaf"], wait=True)
    assert m.call_count == 3
    assert m_wait.call_count == 2
    assert run["results"]["results"][0]["receive_mbps"] == 250.0

    # run_mesh_speedtest_grpc dry-run
    dry = _make_client(dry_run=True)
    dry_run = settings.run_mesh_speedtest_grpc(dry, "g1", "ap-root", ["ap-l1", "ap-l2"], wait=True)
    assert dry_run["dry_run"] is True
    assert len(dry_run["steps"]) == 3
    assert dry_run["steps"][0]["method"] == settings.METHOD_ENABLE_LOCAL_SPEEDTEST
    assert dry_run["steps"][1]["method"] == settings.METHOD_START_MESH_SPEEDTEST
    assert dry_run["steps"][1]["request"]["leaf_ap_id"] == "ap-l1"

    with pytest.raises(ValueError, match="At least one leaf_ap_id"):
        settings.run_mesh_speedtest_grpc(client, "g1", "ap-root", [])

    # StartWanSpeedTest (bvtr: #1 group_id)
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-wan")) as m:
        res = settings.start_wan_speedtest_grpc(client, "g1")
    assert m.call_args.args[0] == settings.METHOD_START_WAN_SPEEDTEST
    assert _as_dict(m.call_args.args[1])[1] == [b"g1"]
    assert res["operation_id"] == "op-wan"

    # UpdateBridgeMode (bvtv: #1 ap_id, #2 bool is_bridged: True=bridge, False=NAT omitted)
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-br")) as m:
        settings.set_bridge_mode(client, "ap-root", True)
    assert m.call_args.args[0] == settings.METHOD_UPDATE_BRIDGE_MODE
    br_on = _as_dict(m.call_args.args[1])
    assert br_on[1] == [b"ap-root"]
    assert br_on[2] == [1]

    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-nat")) as m:
        settings.set_bridge_mode(client, "ap-root", False)
    br_off = _as_dict(m.call_args.args[1])
    assert br_off[1] == [b"ap-root"]
    assert 2 not in br_off  # proto3 omits false

    # UpdateMeshNetwork (bvuj: #1 group_id)
    with patch.object(client, "grpc_unary", return_value=_make_op_response("op-mu")) as m:
        res = settings.update_mesh_network(client, "g1")
    assert m.call_args.args[0] == settings.METHOD_UPDATE_MESH_NETWORK
    assert _as_dict(m.call_args.args[1])[1] == [b"g1"]
    assert res["operation_id"] == "op-mu"

    # UpdateStationName (bvwk: #1 group_id, #2 station_id, #3 name) -> empty bvwl
    with patch.object(client, "grpc_unary", return_value=b"") as m:
        res = settings.rename_station(client, "g1", "st-42", "Living Room TV")
    assert m.call_args.args[0] == settings.METHOD_UPDATE_STATION_NAME
    rn_outer = _as_dict(m.call_args.args[1])
    assert rn_outer[1] == [b"g1"]
    assert rn_outer[2] == [b"st-42"]
    assert rn_outer[3] == [b"Living Room TV"]
    assert res["ok"] is True
