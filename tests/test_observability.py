"""Offline tests for Prometheus exporter, Grafana dashboard, and event watchdog."""

from __future__ import annotations

import json
from pathlib import Path

from gwifi import exporter, watch
from gwifi.web import demo as demo_data


def test_prometheus_exporter_renders_valid_metrics() -> None:
    collector = exporter.MetricsCollector(demo=True)
    snap = collector.collect_once()
    assert snap["up"] is True
    text = collector.render()
    for metric in (
        "gwifi_up 1",
        "gwifi_wan_online 1",
        "gwifi_traffic_receive_bps",
        "gwifi_ap_online{",
        'gwifi_stations_total{state="connected"}',
        'gwifi_stations_by_band{band="ethernet"}',
        "gwifi_mesh_speed_bps{",
        'gwifi_feature_enabled{feature="wpa3"} 1',
    ):
        assert metric in text


def test_grafana_dashboard_json_is_valid() -> None:
    dash_path = Path(__file__).resolve().parent.parent / "docs" / "grafana" / "gwifi-dashboard.json"
    data = json.loads(dash_path.read_text(encoding="utf-8"))
    assert data["uid"] == "gwifi-mesh-overview"
    assert len(data["panels"]) >= 6


def test_watch_baseline_and_event_detection() -> None:
    raw = demo_data.get_demo_snapshot()
    grp = raw["groups"]["groups"][0]
    curr = watch.extract_watch_snapshot(grp, raw["status"], raw["stations"], mesh_results=demo_data.get_demo_mesh_results())

    # First run initializes baseline without spamming NEW_DEVICE
    assert watch.detect_events(None, curr) == []

    # Mutate snapshot to trigger WAN_OFFLINE, AP_OFFLINE, NEW_DEVICE, MESH_DEGRADED, FIRMWARE_CHANGED
    nxt = json.loads(json.dumps(curr))
    nxt["wan_online"] = False
    nxt["ap_states"][demo_data.DEMO_LEAF_AP_ID]["online"] = False
    nxt["ap_states"][demo_data.DEMO_ROOT_AP_ID]["firmware"] = "14999.0.1"
    nxt["known_stations"]["st-intruder-01"] = "Unknown Laptop"
    nxt["mesh_mbps"][demo_data.DEMO_LEAF_AP_ID] = 42.5

    events = watch.detect_events(curr, nxt, mesh_min_mbps=80.0)
    types = {e["type"] for e in events}
    assert {"WAN_OFFLINE", "AP_OFFLINE", "FIRMWARE_CHANGED", "NEW_DEVICE", "MESH_DEGRADED"} <= types

    # Webhook payload formatting across all formats
    for fmt in ("generic", "discord", "slack", "ntfy"):
        res = watch.send_webhook("https://example.invalid/hook", events, fmt=fmt, dry_run=True)
        assert res["dry_run"] is True
        assert res["event_count"] == len(events)
