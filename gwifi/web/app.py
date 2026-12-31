"""FastAPI application serving the local gwifi web dashboard and REST API."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Callable, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .. import __version__, doctor, iac, local, settings
from ..auth import (
    DEFAULT_CONFIG_PATH,
    GoogleWifiError,
    exchange_oauth_token,
    generate_android_id,
    load_config,
    save_config,
)
from ..client import GoogleWifiClient, redact_sensitive
from . import demo as demo_data

STATIC_DIR = Path(__file__).resolve().parent / "static"


class AuthExchangeRequest(BaseModel):
    email: str
    oauth_token: str
    android_id: str | None = None


class DnsActionRequest(BaseModel):
    mode: Literal["auto", "automatic", "isp", "custom"]
    ipv4_servers: list[str] = Field(default_factory=list)
    ipv6_servers: list[str] = Field(default_factory=list)
    dry_run: bool = True
    wait: bool = False


class PortForwardAddRequest(BaseModel):
    ip: str = ""
    wan_start: int
    wan_end: int | None = None
    lan_start: int | None = None
    protocol: Literal["tcp", "udp", "both", "tcp_udp"] = "tcp"
    ipv6: bool = False
    station_id: str = ""
    dry_run: bool = True
    wait: bool = False


class PortForwardDeleteRequest(BaseModel):
    station_id: str
    start_port: int
    end_port: int | None = None
    lan_start: int | None = None
    protocol: Literal["tcp", "udp", "both", "tcp_udp"] = "tcp"
    ipv6: bool = False
    dry_run: bool = True
    wait: bool = False


class StaticIpActionRequest(BaseModel):
    station_id: str
    ip_address: str | None = None
    remove: bool = False
    dry_run: bool = True
    wait: bool = False


class ToggleActionRequest(BaseModel):
    setting: Literal["ipv6", "upnp", "wpa3", "bandwidth_160mhz", "bridge_mode", "guest_psk_visibility"]
    enabled: bool
    ap_id: str | None = None
    dry_run: bool = True
    wait: bool = False


class PrivacyActionRequest(BaseModel):
    cloud_services: bool | None = None
    anonymous_stats: bool | None = None
    nlos_stats: bool | None = None
    dry_run: bool = True
    wait: bool = False


class WifiActionRequest(BaseModel):
    ssid: str
    psk: str
    dry_run: bool = True
    wait: bool = False


class GuestWifiActionRequest(BaseModel):
    enabled: bool
    ssid: str = ""
    psk: str = ""
    shared_station_ids: list[str] = Field(default_factory=list)
    dry_run: bool = True
    wait: bool = False


class LanActionRequest(BaseModel):
    ip_address: str
    netmask: str
    dhcp_pool_begin: str
    dhcp_pool_end: str
    dry_run: bool = True
    wait: bool = False


class WanActionRequest(BaseModel):
    mode: Literal["dhcp", "pppoe", "static"]
    router_ip: str | None = None
    username: str = ""
    password: str = ""
    ip_address: str = ""
    netmask: str = ""
    gateway: str = ""
    dry_run: bool = True


class PauseActionRequest(BaseModel):
    station_id: str
    paused: bool
    minutes: int | None = None
    dry_run: bool = True
    wait: bool = False


class PrioritizeActionRequest(BaseModel):
    station_id: str | None = None
    hours: int = 1
    clear: bool = False
    dry_run: bool = True
    wait: bool = False


class RenameActionRequest(BaseModel):
    station_id: str
    name: str
    dry_run: bool = True


class LightingActionRequest(BaseModel):
    ap_id: str
    intensity: int
    automatic: bool = False
    dry_run: bool = True


class RebootActionRequest(BaseModel):
    ap_id: str | None = None
    dry_run: bool = True


class SpeedtestActionRequest(BaseModel):
    kind: Literal["wan", "mesh", "device"] = "wan"
    ap_id: str | None = None
    root_ap_id: str | None = None
    station_ids: list[str] = Field(default_factory=list)
    dry_run: bool = True
    wait: bool = False


class LabelsActionRequest(BaseModel):
    action: Literal["create", "update", "delete"]
    id: str | None = None
    name: str | None = None
    station_ids: list[str] | None = None
    dry_run: bool = True
    wait: bool = False


class PlanActionRequest(BaseModel):
    yaml_text: str
    prune: bool = False


class ApplyActionRequest(BaseModel):
    yaml_text: str
    prune: bool = False
    dry_run: bool = True
    wait: bool = False


class PrefActionRequest(BaseModel):
    selector: str | int
    category: str | int
    enabled: bool
    dry_run: bool = True


class SafeSearchActionRequest(BaseModel):
    label_ids: list[str]
    enabled: bool
    create: bool = False
    dry_run: bool = True


class ScheduleActionRequest(BaseModel):
    action: Literal["create", "update", "delete"]
    policy_id: str | None = None
    label_ids: list[str] = Field(default_factory=list)
    name: str = ""
    days: list[str] = Field(default_factory=list)
    start: str = ""
    end: str = ""
    timezone: str = "UTC"
    dry_run: bool = True


def _has_credentials(cfg: dict[str, Any]) -> bool:
    return all(bool(cfg.get(k)) for k in ("email", "master_token", "android_id"))


def create_app(
    *,
    config_path: Path | str = DEFAULT_CONFIG_PATH,
    group_id: str | None = None,
    demo: bool = False,
    auth_token: str | None = None,
) -> FastAPI:
    cfg_path = Path(config_path)
    required_token = (auth_token if auth_token is not None else os.environ.get("GWIFI_UI_TOKEN", "")).strip()

    app = FastAPI(title="gwifi Local Control Panel", version=__version__)

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def require_ui_token(
        x_gwifi_token: str | None = Header(default=None, alias="X-GWIFI-Token"),
    ) -> None:
        if not required_token:
            return
        if x_gwifi_token != required_token:
            raise HTTPException(status_code=401, detail="Missing or invalid X-GWIFI-Token header")

    def load_cfg() -> dict[str, Any]:
        return load_config(cfg_path)

    def make_client(*, dry_run: bool = False) -> tuple[GoogleWifiClient, dict[str, Any]]:
        cfg = load_cfg()
        if demo or (dry_run and not _has_credentials(cfg)):
            return GoogleWifiClient("", "", "", dry_run=True), cfg
        if not _has_credentials(cfg):
            raise HTTPException(
                status_code=400,
                detail="gwifi is not signed in yet. Complete the sign-in wizard or run 'gwifi auth'.",
            )
        return (
            GoogleWifiClient(
                email=cfg["email"],
                master_token=cfg["master_token"],
                android_id=cfg["android_id"],
                dry_run=dry_run,
            ),
            cfg,
        )

    def resolve_gid(client: GoogleWifiClient, cfg: dict[str, Any], *, allow_placeholder: bool = False) -> str:
        if group_id:
            return str(group_id)
        if demo:
            return demo_data.DEMO_GROUP_ID
        if cfg.get("group_id"):
            return str(cfg["group_id"])
        if allow_placeholder:
            return "<group_id>"
        groups = client.get_groups().get("groups", [])
        if not groups:
            raise HTTPException(status_code=404, detail="No Google Wifi groups found on this account.")
        return str(groups[0]["id"])

    def find_group(client: GoogleWifiClient, gid: str) -> dict[str, Any]:
        if demo:
            return demo_data.DEMO_GROUPS["groups"][0]
        groups = client.get_groups().get("groups", [])
        target = next((g for g in groups if g.get("id") == gid), None)
        if not target:
            raise HTTPException(status_code=404, detail=f"Group {gid} not found.")
        return target

    def resolve_root_ap(client: GoogleWifiClient, gid: str, *, allow_placeholder: bool = False) -> str:
        if demo:
            return demo_data.DEMO_ROOT_AP_ID
        if allow_placeholder:
            return "<root_ap_id>"
        target = find_group(client, gid)
        aps = target.get("accessPoints") or []
        root = next(
            (a for a in aps if (a.get("accessPointProperties") or {}).get("isGroupRoot")),
            aps[0] if aps else None,
        )
        if not root:
            raise HTTPException(status_code=404, detail="No access points found in group.")
        return str(root["id"])

    def resolve_leaf_aps(client: GoogleWifiClient, gid: str, *, allow_placeholder: bool = False) -> list[str]:
        if demo:
            return [demo_data.DEMO_LEAF_AP_ID]
        if allow_placeholder:
            return ["<leaf_ap_id>"]
        target = find_group(client, gid)
        aps = target.get("accessPoints") or []
        return [
            str(a["id"])
            for a in aps
            if not (a.get("accessPointProperties") or {}).get("isGroupRoot")
        ]

    def run_safe(fn: Callable[[], Any]) -> Any:
        try:
            return redact_sensitive(fn())
        except HTTPException:
            raise
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except GoogleWifiError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(str(STATIC_DIR / "index.html"), headers={"Cache-Control": "no-cache"})

    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        cfg = load_cfg()
        return {
            "ok": True,
            "version": __version__,
            "configured": demo or _has_credentials(cfg),
            "demo": demo,
            "auth_required": bool(required_token),
            "group_id": group_id or (demo_data.DEMO_GROUP_ID if demo else cfg.get("group_id") or None),
            "email": None if demo else (cfg.get("email") or None),
        }

    @app.post("/api/auth/signout", dependencies=[Depends(require_ui_token)])
    def api_auth_signout() -> dict[str, Any]:
        if demo:
            return {"ok": True, "demo": True}
        if cfg_path.exists():
            cfg_path.unlink()
        return {"ok": True, "signed_out": True}

    @app.post("/api/auth/exchange", dependencies=[Depends(require_ui_token)])
    def api_auth_exchange(req: AuthExchangeRequest) -> dict[str, Any]:
        if demo:
            return {"ok": True, "demo": True, "group_id": demo_data.DEMO_GROUP_ID, "groups_count": 1}
        email = req.email.strip()
        if not email or not req.oauth_token.strip():
            raise HTTPException(status_code=400, detail="Email and oauth_token are required.")
        android_id = (req.android_id or "").strip() or generate_android_id()
        try:
            master_token = exchange_oauth_token(email, req.oauth_token.strip(), android_id)
            client = GoogleWifiClient(email=email, master_token=master_token, android_id=android_id)
            groups = client.get_groups().get("groups", [])
            if not groups:
                raise HTTPException(status_code=400, detail="Authenticated, but no Google Wifi groups were returned.")
            gid = str(groups[0].get("id", ""))
            save_config(
                {"email": email, "android_id": android_id, "master_token": master_token, "group_id": gid},
                cfg_path,
            )
            return {"ok": True, "group_id": gid, "groups_count": len(groups)}
        except HTTPException:
            raise
        except GoogleWifiError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/overview", dependencies=[Depends(require_ui_token)])
    def api_overview() -> dict[str, Any]:
        if demo:
            snap = demo_data.get_demo_snapshot()
            return {"group_id": demo_data.DEMO_GROUP_ID, "demo": True, **snap}

        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=False)
            gid = resolve_gid(client, cfg)
            groups = client.get_groups()
            status = client.get_status(gid)
            metrics = client.get_realtime_metrics(gid)
            local_info: dict[str, Any] | None = None
            try:
                target = next((g for g in groups.get("groups", []) if g.get("id") == gid), None)
                lan_ip = (
                    ((target or {}).get("groupSettings") or {}).get("lanSettings", {}).get("ipAddress")
                    or local.DEFAULT_ROUTER_IP
                )
                local_info = local.get_local_status(str(lan_ip), timeout=3, redact=True)
            except Exception:
                local_info = None
            return {
                "group_id": gid,
                "demo": False,
                "groups": groups,
                "status": status,
                "metrics": metrics,
                "local_status": local_info,
            }

        return run_safe(_work)

    @app.get("/api/devices", dependencies=[Depends(require_ui_token)])
    def api_devices(macs: bool = Query(default=False)) -> dict[str, Any]:
        if demo:
            return {"stations": demo_data.get_demo_snapshot()["stations"], "pauses": {}, "static_ips": {"st-nas-01": "192.168.86.20", "st-dns-01": "192.168.86.53"}}

        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=False)
            gid = resolve_gid(client, cfg)
            stations = client.get_stations(gid).get("stations", [])
            if macs and stations:
                ids = [s["id"] for s in stations if s.get("id")]
                mac_map = {
                    e["stationId"]: e.get("macAddress", "")
                    for e in client.get_station_macs(gid, ids)
                    if e.get("stationId")
                }
                for st in stations:
                    st["macAddress"] = mac_map.get(st.get("id", ""), "")
            try:
                pauses = settings.list_current_pauses(client, gid).get("pauses", {})
            except Exception:
                pauses = {}
            target = find_group(client, gid)
            gs = target.get("groupSettings") or {}
            lan_cfg = gs.get("lanSettings") or {}
            mappings = lan_cfg.get("staticIpMappings") or gs.get("staticIpAssignments") or []
            static_ips = {
                item.get("stationId"): item.get("ipAddress")
                for item in mappings
                if item.get("stationId")
            }
            return {"stations": stations, "pauses": pauses, "static_ips": static_ips}

        return run_safe(_work)

    @app.get("/api/usage", dependencies=[Depends(require_ui_token)])
    def api_usage(
        period: Literal["day", "week", "month"] | None = Query(default=None),
        by_device: bool = Query(default=False),
        timezone: str = Query(default="UTC"),
    ) -> dict[str, Any]:
        if demo:
            data = demo_data.get_demo_usage()
            if period:
                return {"period": period, "usage": data["usage"].get(period)}
            return data

        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=False)
            gid = resolve_gid(client, cfg)
            if by_device:
                data = settings.get_station_historical_usage(client, gid, timezone=timezone)
                if period:
                    return {
                        "period": period,
                        "stations": {
                            sid: {period: buckets[period]}
                            for sid, buckets in data.get("stations", {}).items()
                            if period in buckets
                        },
                    }
                return data
            data = settings.get_historical_usage(client, gid, timezone=timezone)
            if period:
                return {"period": period, "usage": data.get("usage", {}).get(period)}
            return data

        return run_safe(_work)

    @app.get("/api/pauses", dependencies=[Depends(require_ui_token)])
    def api_pauses() -> dict[str, Any]:
        if demo:
            return {"pauses": {}, "count": 0}
        return run_safe(lambda: (lambda c, cfg: settings.list_current_pauses(c, resolve_gid(c, cfg)))(*make_client()))

    @app.get("/api/mesh-results", dependencies=[Depends(require_ui_token)])
    def api_mesh_results() -> dict[str, Any]:
        if demo:
            return demo_data.get_demo_mesh_results()
        return run_safe(
            lambda: (lambda c, cfg: settings.get_mesh_speedtest_results_grpc(c, resolve_gid(c, cfg)))(*make_client())
        )

    @app.get("/api/firmware/ota", dependencies=[Depends(require_ui_token)])
    def api_firmware_ota() -> dict[str, Any]:
        if demo:
            return {"status_code": 1, "status": "NOT_REQUIRED", "title": "Up to date", "subtitle": "14150.376.32"}
        return run_safe(lambda: (lambda c, cfg: settings.get_group_ota_status(c, resolve_gid(c, cfg)))(*make_client()))

    @app.get("/api/ppn", dependencies=[Depends(require_ui_token)])
    def api_ppn() -> dict[str, Any]:
        if demo:
            return {"enabled": False, "station_rules": []}
        return run_safe(lambda: (lambda c, cfg: settings.get_ppn(c, resolve_gid(c, cfg)))(*make_client()))

    @app.get("/api/local-status", dependencies=[Depends(require_ui_token)])
    def api_local_status(ip: str = Query(default=local.DEFAULT_ROUTER_IP)) -> dict[str, Any]:
        if demo:
            return demo_data.get_demo_snapshot()["local_status"]
        return run_safe(lambda: local.get_local_status(router_ip=ip, timeout=5, redact=True))

    @app.get("/api/doctor", dependencies=[Depends(require_ui_token)])
    def api_doctor(offline: bool = Query(default=False)) -> dict[str, Any]:
        if demo:
            return doctor.run_doctor_live(None, demo_data.DEMO_GROUP_ID, offline=True, demo=True)
        return run_safe(lambda: (lambda c, cfg: doctor.run_doctor_live(c, resolve_gid(c, cfg), offline=offline))(*make_client()))

    @app.get("/api/export", dependencies=[Depends(require_ui_token)])
    def api_export() -> dict[str, Any]:
        if demo:
            raw = demo_data.get_demo_snapshot()
            st = iac.export_group_state(raw["groups"]["groups"][0], raw["stations"], group_id=demo_data.DEMO_GROUP_ID)
            return {"state": st, "yaml": iac.dump_yaml(st)}

        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=False)
            gid = resolve_gid(client, cfg)
            st = iac.export_state(client, gid)
            return {"state": st, "yaml": iac.dump_yaml(st)}

        return run_safe(_work)

    @app.post("/api/plan", dependencies=[Depends(require_ui_token)])
    def api_plan(req: PlanActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            desired = iac.load_state_text(req.yaml_text)
            if demo:
                raw = demo_data.get_demo_snapshot()
                cur = iac.export_group_state(raw["groups"]["groups"][0], raw["stations"], include_metadata=False, group_id=demo_data.DEMO_GROUP_ID)
            else:
                client, cfg = make_client(dry_run=False)
                gid = resolve_gid(client, cfg)
                cur = iac.export_state(client, gid, include_metadata=False)
            plan = iac.compute_plan(cur, desired, prune=req.prune)
            return {**plan, "formatted": iac.format_plan(plan)}

        return run_safe(_work)

    @app.post("/api/apply", dependencies=[Depends(require_ui_token)])
    def api_apply(req: ApplyActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            desired = iac.load_state_text(req.yaml_text)
            if demo:
                raw = demo_data.get_demo_snapshot()
                cur = iac.export_group_state(raw["groups"]["groups"][0], raw["stations"], include_metadata=False, group_id=demo_data.DEMO_GROUP_ID)
                plan = iac.compute_plan(cur, desired, prune=req.prune)
                dry_client = GoogleWifiClient("", "", "", dry_run=True)
                return iac.apply_plan(dry_client, demo_data.DEMO_GROUP_ID, plan, dry_run=True, wait=req.wait)
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            read_client = client if not client.dry_run else make_client(dry_run=False)[0]
            cur = iac.export_state(read_client, gid, include_metadata=False)
            plan = iac.compute_plan(cur, desired, prune=req.prune)
            return iac.apply_plan(client, gid, plan, dry_run=req.dry_run, wait=req.wait)

        return run_safe(_work)

    # --- Actions (every write supports dry_run) ---

    @app.post("/api/actions/dns", dependencies=[Depends(require_ui_token)])
    def action_dns(req: DnsActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            return settings.set_dns(
                client, gid, req.mode, ipv4_servers=req.ipv4_servers, ipv6_servers=req.ipv6_servers, wait=req.wait
            )

        return run_safe(_work)

    @app.post("/api/actions/port-forward", dependencies=[Depends(require_ui_token)])
    def action_port_forward_add(req: PortForwardAddRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            end_port = req.wan_end if req.wan_end is not None else req.wan_start
            if req.ipv6:
                return settings.add_exposed_port_ipv6(
                    client, gid, req.station_id, req.wan_start, end_port, req.protocol, wait=req.wait
                )
            lan_port = req.lan_start if req.lan_start is not None else req.wan_start
            return settings.add_port_forward(
                client, gid, req.ip, req.wan_start, end_port, lan_port, req.protocol, wait=req.wait
            )

        return run_safe(_work)

    @app.delete("/api/actions/port-forward", dependencies=[Depends(require_ui_token)])
    def action_port_forward_delete(req: PortForwardDeleteRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            end_port = req.end_port if req.end_port is not None else req.start_port
            lan_port = req.lan_start if req.lan_start is not None else (0 if req.ipv6 else req.start_port)
            return settings.delete_port_forward(
                client,
                gid,
                req.station_id,
                req.start_port,
                end_port,
                req.protocol,
                lan_start=lan_port,
                ipv6=req.ipv6,
                wait=req.wait,
            )

        return run_safe(_work)

    @app.post("/api/actions/static-ip", dependencies=[Depends(require_ui_token)])
    def action_static_ip(req: StaticIpActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            return settings.set_static_ip(
                client,
                gid,
                req.station_id,
                ip_address=None if req.remove else req.ip_address,
                remove=req.remove,
                wait=req.wait,
            )

        return run_safe(_work)

    @app.post("/api/actions/toggle", dependencies=[Depends(require_ui_token)])
    def action_toggle(req: ToggleActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            if req.setting == "ipv6":
                return settings.set_ipv6(client, gid, req.enabled, wait=req.wait)
            if req.setting == "upnp":
                return settings.set_upnp(client, gid, req.enabled, wait=req.wait)
            if req.setting == "wpa3":
                return settings.set_wpa3(client, gid, req.enabled)
            if req.setting == "bandwidth_160mhz":
                return settings.set_160mhz_bandwidth(client, gid, req.enabled)
            if req.setting == "guest_psk_visibility":
                return settings.set_guest_psk_visibility(client, gid, req.enabled)
            ap_id = req.ap_id or resolve_root_ap(client, gid, allow_placeholder=req.dry_run)
            return settings.set_bridge_mode(client, ap_id, req.enabled, wait=req.wait)

        return run_safe(_work)

    @app.post("/api/actions/privacy", dependencies=[Depends(require_ui_token)])
    def action_privacy(req: PrivacyActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            return settings.set_data_collection(
                client,
                gid,
                cloud_services=req.cloud_services,
                anonymous_stats=req.anonymous_stats,
                nlos_stats=req.nlos_stats,
                wait=req.wait,
            )

        return run_safe(_work)

    @app.post("/api/actions/wifi", dependencies=[Depends(require_ui_token)])
    def action_wifi(req: WifiActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            return settings.set_primary_wifi(client, gid, req.ssid, req.psk, wait=req.wait)

        return run_safe(_work)

    @app.post("/api/actions/guest-wifi", dependencies=[Depends(require_ui_token)])
    def action_guest_wifi(req: GuestWifiActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            return settings.set_guest_wifi(
                client,
                gid,
                req.enabled,
                ssid=req.ssid,
                psk=req.psk,
                shared_station_ids=req.shared_station_ids,
                wait=req.wait,
            )

        return run_safe(_work)

    @app.post("/api/actions/lan", dependencies=[Depends(require_ui_token)])
    def action_lan(req: LanActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            return settings.set_lan_addresses(
                client, gid, req.ip_address, req.netmask, req.dhcp_pool_begin, req.dhcp_pool_end, wait=req.wait
            )

        return run_safe(_work)

    @app.post("/api/actions/wan", dependencies=[Depends(require_ui_token)])
    def action_wan(req: WanActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            router_ip = req.router_ip
            token: str | None = None
            if req.dry_run or demo:
                router_ip = router_ip or local.DEFAULT_ROUTER_IP
            else:
                client, cfg = make_client(dry_run=False)
                gid = resolve_gid(client, cfg)
                resolved_ip, resolved_tok = local.resolve_root_ap_local_info(client, gid)
                router_ip = router_ip or resolved_ip
                token = resolved_tok
            return local.set_wan_config(
                router_ip or local.DEFAULT_ROUTER_IP,
                req.mode,
                local_auth_token=token,
                username=req.username,
                password=req.password,
                ip_address=req.ip_address,
                netmask=req.netmask,
                gateway=req.gateway,
                dry_run=req.dry_run or demo,
            )

        return run_safe(_work)

    @app.post("/api/actions/device/pause", dependencies=[Depends(require_ui_token)])
    def action_pause(req: PauseActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            if req.minutes:
                return settings.set_family_blocking(
                    client,
                    gid,
                    req.paused,
                    station_ids=[req.station_id],
                    duration_minutes=req.minutes,
                    wait=req.wait,
                )
            return client.set_station_blocking(gid, req.station_id, blocked=req.paused)

        return run_safe(_work)

    @app.post("/api/actions/device/prioritize", dependencies=[Depends(require_ui_token)])
    def action_prioritize(req: PrioritizeActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            if req.clear:
                return settings.delete_prioritized_station_grpc(client, gid, wait=req.wait)
            if not req.station_id:
                raise ValueError("station_id is required when clear=False")
            return settings.set_prioritized_station_grpc(
                client, gid, req.station_id, duration_hours=req.hours, wait=req.wait
            )

        return run_safe(_work)

    @app.post("/api/actions/device/rename", dependencies=[Depends(require_ui_token)])
    def action_rename(req: RenameActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            return settings.rename_station(client, gid, req.station_id, req.name)

        return run_safe(_work)

    @app.post("/api/actions/lighting", dependencies=[Depends(require_ui_token)])
    def action_lighting(req: LightingActionRequest) -> dict[str, Any]:
        return run_safe(
            lambda: make_client(dry_run=req.dry_run)[0].set_ap_lighting(
                req.ap_id, req.intensity, automatic=req.automatic
            )
        )

    @app.post("/api/actions/reboot", dependencies=[Depends(require_ui_token)])
    def action_reboot(req: RebootActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            if req.ap_id:
                return client.reboot_ap(req.ap_id)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            return client.reboot_group(gid)

        return run_safe(_work)

    @app.post("/api/actions/speedtest", dependencies=[Depends(require_ui_token)])
    def action_speedtest(req: SpeedtestActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            if req.kind == "wan":
                if req.dry_run or demo:
                    return settings.start_wan_speedtest_grpc(client, gid, wait=req.wait)
                return client.run_wan_speedtest(gid)
            if req.kind == "mesh":
                root_id = req.root_ap_id or resolve_root_ap(client, gid, allow_placeholder=req.dry_run)
                leaves = [req.ap_id] if req.ap_id else resolve_leaf_aps(client, gid, allow_placeholder=req.dry_run)
                return settings.run_mesh_speedtest_grpc(client, gid, root_id, leaves, wait=req.wait)
            return settings.start_wifiblaster_speedtest(client, gid, req.station_ids, wait=req.wait)

        return run_safe(_work)

    @app.post("/api/actions/labels", dependencies=[Depends(require_ui_token)])
    def action_labels(req: LabelsActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            if req.action == "create":
                return settings.create_station_set(client, gid, req.name or "", req.station_ids or [])
            if req.action == "update":
                return settings.update_station_set(
                    client, gid, req.id or "", name=req.name, station_ids=req.station_ids, wait=req.wait
                )
            return settings.delete_station_set(client, gid, req.id or "", wait=req.wait)

        return run_safe(_work)

    @app.post("/api/actions/safe-search", dependencies=[Depends(require_ui_token)])
    def action_safe_search(req: SafeSearchActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            return settings.set_content_filtering(client, gid, req.label_ids, req.enabled, create=req.create)

        return run_safe(_work)

    @app.post("/api/actions/schedule", dependencies=[Depends(require_ui_token)])
    def action_schedule(req: ScheduleActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            if req.action == "create":
                return settings.create_blocking_schedule(
                    client, gid, req.label_ids, req.name, req.days, req.start, req.end, timezone=req.timezone
                )
            if req.action == "update":
                return settings.update_blocking_schedule(
                    client,
                    gid,
                    req.policy_id or "",
                    req.label_ids,
                    req.name,
                    req.days,
                    req.start,
                    req.end,
                    timezone=req.timezone,
                )
            return settings.delete_blocking_schedule(client, gid, req.policy_id or "")

        return run_safe(_work)

    @app.get("/api/prefs", dependencies=[Depends(require_ui_token)])
    def api_prefs(selector: str = Query(default="all")) -> dict[str, Any]:
        if demo:
            return demo_data.get_demo_preferences(selector)

        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=False)
            gid = resolve_gid(client, cfg)
            if selector == "all":
                return {sel: settings.get_user_preferences(client, gid, sel) for sel in settings.PREF_SELECTORS}
            return settings.get_user_preferences(client, gid, selector)

        return run_safe(_work)

    @app.post("/api/actions/prefs", dependencies=[Depends(require_ui_token)])
    def action_prefs(req: PrefActionRequest) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            client, cfg = make_client(dry_run=req.dry_run)
            gid = resolve_gid(client, cfg, allow_placeholder=req.dry_run)
            return settings.set_user_preference(client, gid, req.selector, req.category, req.enabled)

        return run_safe(_work)

    return app
