"""Offline tests for `gwifi doctor` and `gwifi dns-watchdog`."""

from __future__ import annotations

import copy

from gwifi import dns_watchdog, doctor
from gwifi.web import demo as demo_data


def test_is_private_or_cgnat() -> None:
    assert doctor.is_private_or_cgnat("192.168.1.50")[0] is True
    assert doctor.is_private_or_cgnat("10.0.0.2")[0] is True
    assert doctor.is_private_or_cgnat("100.64.10.2")[0] is True
    assert doctor.is_private_or_cgnat("203.0.113.10")[0] is False


def test_doctor_demo_and_degraded_scenarios() -> None:
    healthy = doctor.run_doctor_live(None, demo_data.DEMO_GROUP_ID, offline=True, demo=True)
    assert healthy["score"] >= 90
    assert healthy["grade"] == "A"

    raw = demo_data.get_demo_snapshot()
    grp = copy.deepcopy(raw["groups"]["groups"][0])
    grp["groupSettings"]["wanSettings"]["upnpEnabled"] = True
    grp["groupSettings"]["wpa3Settings"]["enabled"] = False
    grp["groupSettings"]["lanSettings"]["portForwardingMappings"] = [
        {"ipAddress": "192.168.86.222", "wanStartPort": 8080, "wanEndPort": 8080, "lanStartPort": 8080, "protocol": "TCP"}
    ]
    status = {"wanConnectionStatus": "WAN_ONLINE", "apStatuses": [{"apId": demo_data.DEMO_ROOT_AP_ID, "apState": "AP_ONLINE"}, {"apId": demo_data.DEMO_LEAF_AP_ID, "apState": "AP_OFFLINE"}]}
    local_st = {"wan": {"localIpAddress": "10.0.0.5"}}
    mesh = {"results": [{"client_ap_id": demo_data.DEMO_LEAF_AP_ID, "timestamp_s": 100, "receive_mbps": 35.0}]}
    probes = {"1.1.1.1": {"server": "1.1.1.1", "ok": False, "latency_ms": None, "error": "timeout"}}

    report = doctor.run_doctor(
        grp, status, raw["stations"], local_status=local_st, mesh_results=mesh, dns_probes=probes, run_probes=False
    )
    by_id = {c["id"]: c for c in report["checks"]}
    assert by_id["double_nat"]["severity"] == "warn"
    assert by_id["dns_health"]["severity"] == "crit"
    assert by_id["mesh_backhaul"]["severity"] == "crit"
    assert by_id["security_upnp"]["severity"] == "warn"
    assert by_id["security_upnp"]["fix_action"]["endpoint"] == "/api/actions/toggle"
    assert by_id["security_wpa3"]["severity"] == "warn"
    assert by_id["port_forwards_hygiene"]["severity"] == "warn"
    assert by_id["ap_health"]["severity"] == "crit"
    assert report["score"] < 40


def test_dns_watchdog_hysteresis_state_machine() -> None:
    st = {"mode": "PRIMARY", "consecutive_failures": 0, "consecutive_successes": 0, "last_transition": None}
    # 2 failures should not flap when threshold=3
    st, act = dns_watchdog.evaluate_watchdog_step(st, False, fail_threshold=3, recover_threshold=2)
    assert act is None and st["mode"] == "PRIMARY"
    st, act = dns_watchdog.evaluate_watchdog_step(st, False, fail_threshold=3, recover_threshold=2)
    assert act is None and st["mode"] == "PRIMARY"
    # 3rd failure triggers FAILOVER
    st, act = dns_watchdog.evaluate_watchdog_step(st, False, fail_threshold=3, recover_threshold=2)
    assert act == "FAILOVER" and st["mode"] == "FALLBACK"
    # 1 success does not recover yet (threshold=2)
    st, act = dns_watchdog.evaluate_watchdog_step(st, True, fail_threshold=3, recover_threshold=2)
    assert act is None and st["mode"] == "FALLBACK"
    # 2nd success triggers RECOVER
    st, act = dns_watchdog.evaluate_watchdog_step(st, True, fail_threshold=3, recover_threshold=2)
    assert act == "RECOVER" and st["mode"] == "PRIMARY"
