"""Prometheus /metrics exporter for Google Wifi / Nest Wifi (stdlib HTTP server)."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import settings
from .auth import DEFAULT_CONFIG_PATH, load_config
from .client import GoogleWifiClient
from .web import demo as demo_data


def _esc_label(value: Any) -> str:
    return str("" if value is None else value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _norm_band(raw: Any) -> str:
    s = str(raw or "").upper()
    if "ETHERNET" in s or "WIRED" in s:
        return "ethernet"
    if "6" in s:
        return "6ghz"
    if "5" in s:
        return "5ghz"
    if "2" in s:
        return "2.4ghz"
    return "other"


def _fmt_labels(labels: dict[str, Any]) -> str:
    if not labels:
        return ""
    parts = [f'{k}="{_esc_label(v)}"' for k, v in labels.items()]
    return "{" + ",".join(parts) + "}"


def render_metrics(snapshot: dict[str, Any]) -> str:
    """Render a collected gwifi snapshot in Prometheus text exposition format 0.0.4."""
    lines: list[str] = []

    def add_metric(name: str, mtype: str, help_text: str, samples: list[tuple[dict[str, Any], float | int]]) -> None:
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {mtype}")
        for lbls, val in samples:
            lines.append(f"{name}{_fmt_labels(lbls)} {val}")

    add_metric("gwifi_up", "gauge", "Whether the last poll against Google Wifi succeeded (1=yes, 0=no).", [({}, 1 if snapshot.get("up") else 0)])
    add_metric("gwifi_scrape_duration_seconds", "gauge", "Duration of the last Google Wifi API poll in seconds.", [({}, round(float(snapshot.get("duration_s", 0.0)), 4))])
    add_metric("gwifi_scrape_errors_total", "counter", "Total number of failed Google Wifi API polls.", [({}, int(snapshot.get("errors_total", 0)))])

    if not snapshot.get("up"):
        return "\n".join(lines) + "\n"

    add_metric("gwifi_wan_online", "gauge", "Whether WAN internet connectivity is online (1=online, 0=offline).", [({}, 1 if snapshot.get("wan_online") else 0)])
    add_metric("gwifi_traffic_receive_bps", "gauge", "Realtime group receive throughput in bits per second.", [({}, float(snapshot.get("rx_bps", 0.0)))])
    add_metric("gwifi_traffic_transmit_bps", "gauge", "Realtime group transmit throughput in bits per second.", [({}, float(snapshot.get("tx_bps", 0.0)))])

    ap_samples = [
        (
            {
                "ap_id": ap["id"],
                "ap_name": ap.get("name", ""),
                "role": ap.get("role", "leaf"),
                "hardware_type": ap.get("hardware_type", ""),
                "firmware": ap.get("firmware", ""),
            },
            1 if ap.get("online") else 0,
        )
        for ap in (snapshot.get("aps") or [])
    ]
    if ap_samples:
        add_metric("gwifi_ap_online", "gauge", "Whether each mesh access point is online (1=online, 0=offline).", ap_samples)

    st_counts = snapshot.get("station_counts") or {"connected": 0, "disconnected": 0, "paused": 0}
    add_metric(
        "gwifi_stations_total",
        "gauge",
        "Count of stations by state.",
        [({"state": k}, int(st_counts.get(k, 0))) for k in ("connected", "disconnected", "paused")],
    )

    band_counts = snapshot.get("band_counts") or {}
    add_metric(
        "gwifi_stations_by_band",
        "gauge",
        "Count of connected stations by wireless band or Ethernet.",
        [({"band": b}, int(band_counts.get(b, 0))) for b in ("2.4ghz", "5ghz", "6ghz", "ethernet", "other")],
    )

    mesh_samples = [
        ({"ap_id": m["ap_id"], "ap_name": m.get("ap_name", "")}, float(m.get("receive_bps", 0.0)))
        for m in (snapshot.get("mesh_speeds") or [])
    ]
    if mesh_samples:
        add_metric("gwifi_mesh_speed_bps", "gauge", "Latest mesh backhaul receive speed per leaf access point in bps.", mesh_samples)

    features = snapshot.get("features") or {}
    add_metric(
        "gwifi_feature_enabled",
        "gauge",
        "Whether each Google Wifi feature is enabled (1=on, 0=off).",
        [({"feature": k}, 1 if features.get(k) else 0) for k in ("ipv6", "upnp", "wpa3", "guest_wifi")],
    )

    return "\n".join(lines) + "\n"


def build_metrics_snapshot(
    group: dict[str, Any],
    status: dict[str, Any],
    stations: list[dict[str, Any]],
    metrics: dict[str, Any],
    *,
    pauses: dict[str, Any] | None = None,
    mesh_results: dict[str, Any] | None = None,
    duration_s: float = 0.0,
    errors_total: int = 0,
) -> dict[str, Any]:
    """Normalize raw Google Wifi payloads into a low-cardinality exporter snapshot."""
    wan_raw = status.get("wanConnectionStatus")
    wan_online = ("ONLINE" in wan_raw.upper()) if isinstance(wan_raw, str) else bool((wan_raw or {}).get("online"))

    ap_state_map = {
        str(a.get("apId")): str(a.get("apState") or "")
        for a in (status.get("apStatuses") or [])
        if a.get("apId")
    }
    ap_names: dict[str, str] = {}
    aps: list[dict[str, Any]] = []
    for ap in (group.get("accessPoints") or []):
        aid = str(ap.get("id") or "")
        props = ap.get("accessPointProperties") or {}
        ap_set = (ap.get("accessPointSettings") or {}).get("accessPointOtherSettings") or {}
        name = str(ap_set.get("apName") or ap_set.get("roomName") or aid)
        ap_names[aid] = name
        state_str = ap_state_map.get(aid, "AP_ONLINE" if props.get("isOnline") else "")
        online = "ONLINE" in state_str.upper()
        aps.append(
            {
                "id": aid,
                "name": name,
                "role": "root" if props.get("isGroupRoot") else "leaf",
                "hardware_type": str(props.get("hardwareType") or ""),
                "firmware": str(props.get("firmwareVersion") or ""),
                "online": online,
            }
        )

    paused_ids = set((pauses or {}).keys())
    connected = 0
    disconnected = 0
    band_counts = {"2.4ghz": 0, "5ghz": 0, "6ghz": 0, "ethernet": 0, "other": 0}
    for st in stations:
        if st.get("connected"):
            connected += 1
            band_counts[_norm_band(st.get("wirelessBand"))] += 1
        else:
            disconnected += 1

    latest_mesh: dict[str, dict[str, Any]] = {}
    for entry in (mesh_results or {}).get("results") or []:
        cid = str(entry.get("client_ap_id") or "")
        if not cid:
            continue
        ts = int(entry.get("timestamp_s") or 0)
        if cid not in latest_mesh or ts >= int(latest_mesh[cid].get("timestamp_s") or 0):
            latest_mesh[cid] = entry
    mesh_speeds = [
        {
            "ap_id": cid,
            "ap_name": ap_names.get(cid, cid),
            "receive_bps": float(e.get("receive_bps") or (float(e.get("receive_mbps") or 0.0) * 1_000_000)),
        }
        for cid, e in sorted(latest_mesh.items())
    ]

    traffic = metrics.get("groupTraffic") or {}
    gs = group.get("groupSettings") or {}
    wan_cfg = gs.get("wanSettings") or {}
    return {
        "up": True,
        "duration_s": duration_s,
        "errors_total": errors_total,
        "wan_online": wan_online,
        "rx_bps": float(traffic.get("receiveSpeedBps") or 0.0),
        "tx_bps": float(traffic.get("transmitSpeedBps") or 0.0),
        "aps": aps,
        "station_counts": {"connected": connected, "disconnected": disconnected, "paused": len(paused_ids)},
        "band_counts": band_counts,
        "mesh_speeds": mesh_speeds,
        "features": {
            "ipv6": bool(wan_cfg.get("ipv6Enabled", False)),
            "upnp": bool(wan_cfg.get("upnpEnabled", False)),
            "wpa3": bool((gs.get("wpa3Settings") or {}).get("enabled", False)),
            "guest_wifi": bool((gs.get("guestWirelessSettings") or {}).get("enabled", False)),
        },
    }


class MetricsCollector:
    """Thread-safe background poller caching Google Wifi metrics for Prometheus scrapes."""

    def __init__(
        self,
        *,
        config_path: Path | str = DEFAULT_CONFIG_PATH,
        group_id: str | None = None,
        interval: float = 30.0,
        mesh_interval: float = 300.0,
        demo: bool = False,
    ) -> None:
        self.config_path = Path(config_path)
        self.group_id = group_id
        self.interval = max(10.0, float(interval))
        self.mesh_interval = max(60.0, float(mesh_interval))
        self.demo = demo
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._errors_total = 0
        self._last_mesh_ts = 0.0
        self._last_mesh: dict[str, Any] = {}
        self._snapshot: dict[str, Any] = {"up": False, "duration_s": 0.0, "errors_total": 0}
        self._thread: threading.Thread | None = None

    def collect_once(self) -> dict[str, Any]:
        started = time.monotonic()
        try:
            if self.demo:
                snap_raw = demo_data.get_demo_snapshot()
                grp = snap_raw["groups"]["groups"][0]
                snap = build_metrics_snapshot(
                    grp,
                    snap_raw["status"],
                    snap_raw["stations"],
                    snap_raw["metrics"],
                    mesh_results=demo_data.get_demo_mesh_results(),
                    duration_s=time.monotonic() - started,
                    errors_total=self._errors_total,
                )
            else:
                cfg = load_config(self.config_path)
                client = GoogleWifiClient(
                    email=cfg["email"],
                    master_token=cfg["master_token"],
                    android_id=cfg["android_id"],
                )
                groups = client.get_groups().get("groups", [])
                gid = self.group_id or cfg.get("group_id") or (groups[0]["id"] if groups else "")
                grp = next((g for g in groups if g.get("id") == gid), None)
                if not grp:
                    raise ValueError(f"Group {gid} not found.")
                status = client.get_status(gid)
                stations = client.get_stations(gid).get("stations", [])
                metrics = client.get_realtime_metrics(gid)
                try:
                    pauses = settings.list_current_pauses(client, gid).get("pauses", {})
                except Exception:
                    pauses = {}
                now = time.monotonic()
                if now - self._last_mesh_ts >= self.mesh_interval:
                    try:
                        self._last_mesh = settings.get_mesh_speedtest_results_grpc(client, gid)
                        self._last_mesh_ts = now
                    except Exception:
                        pass
                snap = build_metrics_snapshot(
                    grp,
                    status,
                    stations,
                    metrics,
                    pauses=pauses,
                    mesh_results=self._last_mesh,
                    duration_s=time.monotonic() - started,
                    errors_total=self._errors_total,
                )
            with self._lock:
                self._snapshot = snap
            return snap
        except Exception:
            self._errors_total += 1
            with self._lock:
                self._snapshot = {
                    **self._snapshot,
                    "up": False,
                    "duration_s": time.monotonic() - started,
                    "errors_total": self._errors_total,
                }
                return dict(self._snapshot)

    def render(self) -> str:
        with self._lock:
            snap = dict(self._snapshot)
        return render_metrics(snap)

    def start(self) -> None:
        self.collect_once()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.collect_once()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)


def serve_exporter(
    *,
    host: str = "127.0.0.1",
    port: int = 9876,
    interval: float = 30.0,
    config_path: Path | str = DEFAULT_CONFIG_PATH,
    group_id: str | None = None,
    demo: bool = False,
) -> int:
    """Run the Prometheus /metrics HTTP exporter until interrupted."""
    collector = MetricsCollector(
        config_path=config_path,
        group_id=group_id,
        interval=interval,
        demo=demo,
    )
    collector.start()

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                body = b'{"ok": true}\n'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.split("?", 1)[0] == "/metrics":
                body = collector.render().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    httpd = ThreadingHTTPServer((host, int(port)), _Handler)
    print(f"gwifi Prometheus exporter listening on http://{host}:{port}/metrics (interval={collector.interval:.0f}s, demo={demo})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        collector.stop()
    return 0
