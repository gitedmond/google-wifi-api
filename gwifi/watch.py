"""Stateful Google Wifi event watchdog with Discord / Slack / ntfy / JSON webhooks."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import requests

from . import settings
from .client import GoogleWifiClient
from .web import demo as demo_data

DEFAULT_WATCH_STATE_PATH = Path.home() / ".config" / "gwifi" / "watch_state.json"


def load_watch_state(path: Path | str = DEFAULT_WATCH_STATE_PATH) -> dict[str, Any] | None:
    p = Path(path)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def save_watch_state(state: dict[str, Any], path: Path | str = DEFAULT_WATCH_STATE_PATH) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return p


def extract_watch_snapshot(
    group: dict[str, Any],
    status: dict[str, Any],
    stations: list[dict[str, Any]],
    *,
    mesh_results: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Extract normalized state snapshot used for diff-based alerting."""
    wan_raw = status.get("wanConnectionStatus")
    wan_online = ("ONLINE" in wan_raw.upper()) if isinstance(wan_raw, str) else bool((wan_raw or {}).get("online"))

    ap_status_map = {
        str(a.get("apId")): str(a.get("apState") or "")
        for a in (status.get("apStatuses") or [])
        if a.get("apId")
    }
    ap_states: dict[str, dict[str, Any]] = {}
    for ap in (group.get("accessPoints") or []):
        aid = str(ap.get("id") or "")
        props = ap.get("accessPointProperties") or {}
        ap_set = (ap.get("accessPointSettings") or {}).get("accessPointOtherSettings") or {}
        name = str(ap_set.get("apName") or ap_set.get("roomName") or aid)
        raw_state = ap_status_map.get(aid, "AP_ONLINE" if props.get("isOnline") else "")
        ap_states[aid] = {
            "name": name,
            "online": "ONLINE" in raw_state.upper(),
            "firmware": str(props.get("firmwareVersion") or ""),
        }

    known_stations: dict[str, str] = {}
    for st in stations:
        sid = str(st.get("id") or "")
        if sid:
            known_stations[sid] = str(st.get("friendlyName") or st.get("curatedOuiName") or st.get("ipAddress") or sid)

    mesh_mbps: dict[str, float] = {}
    latest_ts: dict[str, int] = {}
    for entry in (mesh_results or {}).get("results") or []:
        cid = str(entry.get("client_ap_id") or "")
        ts = int(entry.get("timestamp_s") or 0)
        if not cid:
            continue
        if cid not in latest_ts or ts >= latest_ts[cid]:
            latest_ts[cid] = ts
            mbps = entry.get("receive_mbps")
            if mbps is None and entry.get("receive_bps") is not None:
                mbps = float(entry["receive_bps"]) / 1_000_000
            if mbps is not None:
                mesh_mbps[cid] = round(float(mbps), 2)

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "wan_online": wan_online,
        "ap_states": ap_states,
        "known_stations": known_stations,
        "mesh_mbps": mesh_mbps,
    }


def detect_events(
    prev_state: dict[str, Any] | None,
    curr_snapshot: dict[str, Any],
    *,
    mesh_min_mbps: float = 80.0,
) -> list[dict[str, Any]]:
    """Compare previous and current snapshots and emit structured alert events."""
    events: list[dict[str, Any]] = []
    ts = curr_snapshot.get("timestamp") or datetime.now(timezone.utc).isoformat(timespec="seconds")

    if prev_state is None:
        if not curr_snapshot.get("wan_online", True):
            events.append(
                {"type": "WAN_OFFLINE", "severity": "crit", "message": "Google Wifi WAN is offline.", "timestamp": ts}
            )
        for aid, info in (curr_snapshot.get("ap_states") or {}).items():
            if not info.get("online", True):
                events.append(
                    {
                        "type": "AP_OFFLINE",
                        "severity": "crit",
                        "message": f"Mesh point '{info.get('name', aid)}' is offline.",
                        "ap_id": aid,
                        "timestamp": ts,
                    }
                )
        return events

    prev_wan = bool(prev_state.get("wan_online", True))
    curr_wan = bool(curr_snapshot.get("wan_online", True))
    if prev_wan and not curr_wan:
        events.append({"type": "WAN_OFFLINE", "severity": "crit", "message": "Google Wifi WAN went offline.", "timestamp": ts})
    elif not prev_wan and curr_wan:
        events.append({"type": "WAN_RECOVERED", "severity": "info", "message": "Google Wifi WAN is back online.", "timestamp": ts})

    prev_aps = prev_state.get("ap_states") or {}
    for aid, info in (curr_snapshot.get("ap_states") or {}).items():
        name = info.get("name", aid)
        p_info = prev_aps.get(aid) or {}
        if p_info:
            if p_info.get("online", True) and not info.get("online", True):
                events.append(
                    {"type": "AP_OFFLINE", "severity": "crit", "message": f"Mesh point '{name}' went offline.", "ap_id": aid, "timestamp": ts}
                )
            elif not p_info.get("online", True) and info.get("online", True):
                events.append(
                    {"type": "AP_RECOVERED", "severity": "info", "message": f"Mesh point '{name}' is back online.", "ap_id": aid, "timestamp": ts}
                )
            old_fw = str(p_info.get("firmware") or "")
            new_fw = str(info.get("firmware") or "")
            if old_fw and new_fw and old_fw != new_fw:
                events.append(
                    {
                        "type": "FIRMWARE_CHANGED",
                        "severity": "info",
                        "message": f"Mesh point '{name}' firmware changed: {old_fw} -> {new_fw}.",
                        "ap_id": aid,
                        "timestamp": ts,
                    }
                )

    prev_stations = prev_state.get("known_stations") or {}
    for sid, label in sorted((curr_snapshot.get("known_stations") or {}).items()):
        if sid not in prev_stations:
            events.append(
                {
                    "type": "NEW_DEVICE",
                    "severity": "warn",
                    "message": f"New device joined network: {label} ({sid}).",
                    "station_id": sid,
                    "timestamp": ts,
                }
            )

    prev_mesh = prev_state.get("mesh_mbps") or {}
    for aid, mbps in sorted((curr_snapshot.get("mesh_mbps") or {}).items()):
        name = ((curr_snapshot.get("ap_states") or {}).get(aid) or {}).get("name", aid)
        prev_val = prev_mesh.get(aid)
        if mbps < mesh_min_mbps and (prev_val is None or float(prev_val) >= mesh_min_mbps):
            events.append(
                {
                    "type": "MESH_DEGRADED",
                    "severity": "warn",
                    "message": f"Mesh backhaul degraded on '{name}': {mbps:.1f} Mbps (threshold {mesh_min_mbps:.0f} Mbps).",
                    "ap_id": aid,
                    "mbps": mbps,
                    "timestamp": ts,
                }
            )

    return events


def format_webhook_payload(
    events: list[dict[str, Any]],
    fmt: Literal["generic", "discord", "slack", "ntfy"] = "generic",
) -> tuple[dict[str, Any] | str, dict[str, str]]:
    """Format alert events for generic JSON, Discord, Slack, or ntfy webhooks."""
    summary = "\n".join(f"[{ev['type']}] {ev['message']}" for ev in events)
    if fmt == "discord":
        color = 0xD93025 if any(e["severity"] == "crit" for e in events) else (0xF9AB00 if any(e["severity"] == "warn" for e in events) else 0x1E8E3E)
        return (
            {
                "embeds": [
                    {
                        "title": f"gwifi alert ({len(events)} event{'s' if len(events) != 1 else ''})",
                        "description": summary[:4000],
                        "color": color,
                    }
                ]
            },
            {"Content-Type": "application/json"},
        )
    if fmt == "slack":
        return ({"text": f"*gwifi alert*\n{summary}"}, {"Content-Type": "application/json"})
    if fmt == "ntfy":
        priority = "high" if any(e["severity"] == "crit" for e in events) else "default"
        return (
            summary,
            {"Title": "gwifi alert", "Priority": priority, "Tags": "wifi"},
        )
    return ({"source": "gwifi", "events": events}, {"Content-Type": "application/json"})


def send_webhook(
    url: str,
    events: list[dict[str, Any]],
    *,
    fmt: Literal["generic", "discord", "slack", "ntfy"] = "generic",
    dry_run: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Deliver formatted alert events to a webhook URL (or preview in dry_run)."""
    body, headers = format_webhook_payload(events, fmt)
    if dry_run or not url:
        return {"dry_run": True, "format": fmt, "event_count": len(events), "payload": body}
    if isinstance(body, str):
        resp = requests.post(url, data=body.encode("utf-8"), headers=headers, timeout=timeout)
    else:
        resp = requests.post(url, json=body, headers=headers, timeout=timeout)
    resp.raise_for_status()
    return {"dry_run": False, "format": fmt, "status_code": resp.status_code, "event_count": len(events)}


def run_watch(
    *,
    client: GoogleWifiClient | None,
    group_id: str,
    webhook_url: str = "",
    webhook_format: Literal["generic", "discord", "slack", "ntfy"] = "generic",
    interval: float = 60.0,
    mesh_min_mbps: float = 80.0,
    state_path: Path | str = DEFAULT_WATCH_STATE_PATH,
    once: bool = False,
    dry_run: bool = False,
    demo: bool = False,
) -> int:
    """Poll Google Wifi continuously (or once) and dispatch state-change alerts."""
    poll_s = max(15.0, float(interval))
    while True:
        prev = load_watch_state(state_path)
        if demo or client is None:
            raw = demo_data.get_demo_snapshot()
            grp = raw["groups"]["groups"][0]
            curr = extract_watch_snapshot(grp, raw["status"], raw["stations"], mesh_results=demo_data.get_demo_mesh_results())
        else:
            groups = client.get_groups().get("groups", [])
            grp = next((g for g in groups if g.get("id") == group_id), None)
            if not grp:
                raise ValueError(f"Group {group_id} not found.")
            status = client.get_status(group_id)
            stations = client.get_stations(group_id).get("stations", [])
            try:
                mesh_res = settings.get_mesh_speedtest_results_grpc(client, group_id)
            except Exception:
                mesh_res = None
            curr = extract_watch_snapshot(grp, status, stations, mesh_results=mesh_res)

        events = detect_events(prev, curr, mesh_min_mbps=mesh_min_mbps)
        if not dry_run:
            save_watch_state(curr, state_path)

        if events:
            result = send_webhook(webhook_url, events, fmt=webhook_format, dry_run=dry_run or not webhook_url)
            print(json.dumps({"events": events, "delivery": result}, indent=2), flush=True)
        elif once:
            print(json.dumps({"events": [], "status": "baseline_initialized" if prev is None else "no_changes"}), flush=True)

        if once:
            return 0
        try:
            time.sleep(poll_s)
        except KeyboardInterrupt:
            return 0
