"""MCP server wrapping gwifi for AI assistants (dry_run=True by default on all writes)."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Literal, Sequence

from . import doctor, iac, local, settings
from .auth import DEFAULT_CONFIG_PATH, GoogleWifiAuthError, GoogleWifiError, load_config
from .client import GoogleWifiClient, redact_sensitive

try:
    from mcp.server.mcpserver import MCPServer as _MCPServerCls
except ImportError:  # pragma: no cover - fallback for mcp 1.x
    from mcp.server.fastmcp import FastMCP as _MCPServerCls  # type: ignore[no-redef]


def _has_creds(cfg: dict[str, Any]) -> bool:
    return all(bool(cfg.get(k)) for k in ("email", "master_token", "android_id"))


def create_mcp_server(
    *,
    config_path: Path | str = DEFAULT_CONFIG_PATH,
    default_group_id: str | None = None,
) -> Any:
    """Create and configure the gwifi MCP server with read and dry-run-safe write tools."""
    cfg_path = Path(config_path)
    mcp = _MCPServerCls(
        name="gwifi",
        instructions=(
            "Manage Google Wifi / Nest Wifi networks via gwifi. "
            "Every mutating tool defaults to dry_run=True — always preview first and "
            "confirm with the user before passing dry_run=False."
        ),
    )

    def _build_client(*, dry_run: bool = False) -> tuple[GoogleWifiClient, dict[str, Any]]:
        cfg = load_config(cfg_path)
        if dry_run and not _has_creds(cfg):
            return GoogleWifiClient("", "", "", dry_run=True), cfg
        if not _has_creds(cfg):
            raise GoogleWifiAuthError(
                f"Missing credentials in {cfg_path}. Instruct the user to run 'gwifi auth'."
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

    def _resolve_gid(
        client: GoogleWifiClient,
        cfg: dict[str, Any],
        group_id: str | None,
        *,
        allow_placeholder: bool = False,
    ) -> str:
        gid = group_id or default_group_id or cfg.get("group_id")
        if gid:
            return str(gid)
        if allow_placeholder:
            return "<group_id>"
        groups = client.get_groups().get("groups", [])
        if not groups:
            raise GoogleWifiError("No Google Wifi groups found on this account.")
        return str(groups[0]["id"])

    def _resolve_root_ap(client: GoogleWifiClient, gid: str, *, allow_placeholder: bool = False) -> str:
        if allow_placeholder:
            return "<root_ap_id>"
        groups = client.get_groups().get("groups", [])
        target = next((g for g in groups if g.get("id") == gid), None)
        if not target:
            raise GoogleWifiError(f"Group {gid} not found.")
        aps = target.get("accessPoints") or []
        root = next(
            (a for a in aps if (a.get("accessPointProperties") or {}).get("isGroupRoot")),
            aps[0] if aps else None,
        )
        if not root:
            raise GoogleWifiError("No access points found in group.")
        return str(root["id"])

    def _resolve_leaf_aps(client: GoogleWifiClient, gid: str, *, allow_placeholder: bool = False) -> list[str]:
        if allow_placeholder:
            return ["<leaf_ap_id>"]
        groups = client.get_groups().get("groups", [])
        target = next((g for g in groups if g.get("id") == gid), None)
        if not target:
            raise GoogleWifiError(f"Group {gid} not found.")
        aps = target.get("accessPoints") or []
        return [
            str(a["id"])
            for a in aps
            if not (a.get("accessPointProperties") or {}).get("isGroupRoot")
        ]

    # --- Read tools ---

    @mcp.tool(description="Show Google Wifi WAN and mesh access point status.")
    def gwifi_status(group_id: str | None = None) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        return redact_sensitive(client.get_status(gid))

    @mcp.tool(description="List Google Wifi groups and redacted network settings.")
    def gwifi_groups() -> dict[str, Any]:
        client, _ = _build_client(dry_run=False)
        return redact_sensitive(client.get_groups())

    @mcp.tool(description="List connected client stations (optionally resolve MAC addresses).")
    def gwifi_devices(include_macs: bool = False, group_id: str | None = None) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        stations = client.get_stations(gid).get("stations", [])
        if include_macs and stations:
            ids = [s["id"] for s in stations if s.get("id")]
            mac_map = {
                e["stationId"]: e.get("macAddress", "")
                for e in client.get_station_macs(gid, ids)
                if e.get("stationId")
            }
            for s in stations:
                s["macAddress"] = mac_map.get(s.get("id", ""), "")
        return redact_sensitive({"stations": stations})

    @mcp.tool(description="Get realtime network throughput metrics.")
    def gwifi_metrics(group_id: str | None = None) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        return redact_sensitive(client.get_realtime_metrics(gid))

    @mcp.tool(description="Fetch 1d/7d/30d historical bandwidth usage (network or per-device).")
    def gwifi_usage(
        period: Literal["day", "week", "month"] | None = None,
        by_device: bool = False,
        timezone: str = "UTC",
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        if by_device:
            data = settings.get_station_historical_usage(client, gid, timezone=timezone)
            if period:
                data = {
                    "period": period,
                    "stations": {
                        sid: {period: b[period]}
                        for sid, b in data.get("stations", {}).items()
                        if period in b
                    },
                }
            return redact_sensitive(data)
        data = settings.get_historical_usage(client, gid, timezone=timezone)
        if period:
            data = {"period": period, "usage": data.get("usage", {}).get(period)}
        return redact_sensitive(data)

    @mcp.tool(description="List currently paused devices.")
    def gwifi_pauses(group_id: str | None = None) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        return redact_sensitive(settings.list_current_pauses(client, gid))

    @mcp.tool(description="Fetch historical mesh backhaul speed test results.")
    def gwifi_mesh_results(group_id: str | None = None) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        return redact_sensitive(settings.get_mesh_speedtest_results_grpc(client, gid))

    @mcp.tool(description="Fetch group firmware OTA status.")
    def gwifi_firmware_status(group_id: str | None = None) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        return redact_sensitive(settings.get_group_ota_status(client, gid))

    @mcp.tool(description="Fetch PPN (VPN) status and station exclusion rules.")
    def gwifi_ppn_status(group_id: str | None = None) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        return redact_sensitive(settings.get_ppn(client, gid))

    @mcp.tool(description="Read local router /api/v1/status directly over LAN (redacted).")
    def gwifi_local_status(router_ip: str = local.DEFAULT_ROUTER_IP) -> dict[str, Any]:
        return redact_sensitive(local.get_local_status(router_ip=router_ip, timeout=5, redact=True))

    # --- Write tools (ALL default to dry_run=True) ---

    @mcp.tool(description="Update DNS mode and optional custom DNS servers. Defaults to dry_run=True.")
    def gwifi_set_dns(
        mode: Literal["auto", "automatic", "isp", "custom"],
        ipv4_servers: list[str] | None = None,
        ipv6_servers: list[str] | None = None,
        wait: bool = False,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        return redact_sensitive(
            settings.set_dns(client, gid, mode, ipv4_servers=ipv4_servers, ipv6_servers=ipv6_servers, wait=wait)
        )

    @mcp.tool(description="Add an IPv4 port forward or IPv6 exposed port. Defaults to dry_run=True.")
    def gwifi_add_port_forward(
        wan_start: int,
        protocol: Literal["tcp", "udp", "both", "tcp_udp"] = "tcp",
        ip_address: str = "",
        wan_end: int | None = None,
        lan_start: int | None = None,
        ipv6: bool = False,
        station_id: str = "",
        wait: bool = False,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        we = wan_end if wan_end is not None else wan_start
        if ipv6:
            return redact_sensitive(
                settings.add_exposed_port_ipv6(client, gid, station_id, wan_start, we, protocol, wait=wait)
            )
        ls = lan_start if lan_start is not None else wan_start
        return redact_sensitive(
            settings.add_port_forward(client, gid, ip_address, wan_start, we, ls, protocol, wait=wait)
        )

    @mcp.tool(description="Delete an IPv4 or IPv6 port forwarding rule. Defaults to dry_run=True.")
    def gwifi_delete_port_forward(
        station_id: str,
        start_port: int,
        protocol: Literal["tcp", "udp", "both", "tcp_udp"] = "tcp",
        end_port: int | None = None,
        lan_start: int = 0,
        ipv6: bool = False,
        wait: bool = False,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        ep = end_port if end_port is not None else start_port
        return redact_sensitive(
            settings.delete_port_forward(
                client, gid, station_id, start_port, ep, protocol, lan_start=lan_start, ipv6=ipv6, wait=wait
            )
        )

    @mcp.tool(description="Set or remove a static DHCP IP reservation. Defaults to dry_run=True.")
    def gwifi_set_static_ip(
        station_id: str,
        ip_address: str | None = None,
        remove: bool = False,
        wait: bool = False,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        return redact_sensitive(
            settings.set_static_ip(client, gid, station_id, ip_address=None if remove else ip_address, remove=remove, wait=wait)
        )

    @mcp.tool(
        description="Toggle ipv6, upnp, wpa3, bandwidth_160mhz, bridge_mode, or guest_psk_visibility. Defaults to dry_run=True."
    )
    def gwifi_set_toggle(
        setting: Literal["ipv6", "upnp", "wpa3", "bandwidth_160mhz", "bridge_mode", "guest_psk_visibility"],
        enabled: bool,
        ap_id: str | None = None,
        wait: bool = False,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        if setting == "ipv6":
            return redact_sensitive(settings.set_ipv6(client, gid, enabled, wait=wait))
        if setting == "upnp":
            return redact_sensitive(settings.set_upnp(client, gid, enabled, wait=wait))
        if setting == "wpa3":
            return redact_sensitive(settings.set_wpa3(client, gid, enabled))
        if setting == "bandwidth_160mhz":
            return redact_sensitive(settings.set_160mhz_bandwidth(client, gid, enabled))
        if setting == "guest_psk_visibility":
            return redact_sensitive(settings.set_guest_psk_visibility(client, gid, enabled))
        target_ap = ap_id or _resolve_root_ap(client, gid, allow_placeholder=dry_run)
        return redact_sensitive(settings.set_bridge_mode(client, target_ap, enabled, wait=wait))

    @mcp.tool(description="Pause or resume a connected device (optional timer). Defaults to dry_run=True.")
    def gwifi_pause_device(
        station_id: str,
        paused: bool,
        duration_minutes: int | None = None,
        wait: bool = False,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        if duration_minutes:
            return redact_sensitive(
                settings.set_family_blocking(
                    client, gid, paused, station_ids=[station_id], duration_minutes=duration_minutes, wait=wait
                )
            )
        return redact_sensitive(client.set_station_blocking(gid, station_id, blocked=paused))

    @mcp.tool(description="Prioritize a device for 1-6 hours or clear prioritization. Defaults to dry_run=True.")
    def gwifi_prioritize_device(
        station_id: str | None = None,
        hours: int = 1,
        clear: bool = False,
        wait: bool = False,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        if clear:
            return redact_sensitive(settings.delete_prioritized_station_grpc(client, gid, wait=wait))
        if not station_id:
            raise ValueError("station_id is required when clear=False")
        return redact_sensitive(settings.set_prioritized_station_grpc(client, gid, station_id, duration_hours=hours, wait=wait))

    @mcp.tool(description="Rename a connected client device. Defaults to dry_run=True.")
    def gwifi_rename_device(
        station_id: str,
        name: str,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        return redact_sensitive(settings.rename_station(client, gid, station_id, name))

    @mcp.tool(description="Enable, disable, or configure Guest Wi-Fi. Defaults to dry_run=True.")
    def gwifi_set_guest_wifi(
        enabled: bool,
        ssid: str = "",
        psk: str = "",
        shared_station_ids: list[str] | None = None,
        wait: bool = False,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        return redact_sensitive(
            settings.set_guest_wifi(client, gid, enabled, ssid=ssid, psk=psk, shared_station_ids=shared_station_ids, wait=wait)
        )

    @mcp.tool(description="Update Cloud Services and diagnostic opt-ins. Defaults to dry_run=True.")
    def gwifi_set_privacy(
        cloud_services: bool | None = None,
        anonymous_stats: bool | None = None,
        nlos_stats: bool | None = None,
        wait: bool = False,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        return redact_sensitive(
            settings.set_data_collection(
                client,
                gid,
                cloud_services=cloud_services,
                anonymous_stats=anonymous_stats,
                nlos_stats=nlos_stats,
                wait=wait,
            )
        )

    @mcp.tool(description="Set access point LED intensity (0-100). Defaults to dry_run=True.")
    def gwifi_set_lighting(
        ap_id: str,
        intensity: int,
        automatic: bool = False,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        client, _ = _build_client(dry_run=dry_run)
        return redact_sensitive(client.set_ap_lighting(ap_id, intensity, automatic=automatic))

    @mcp.tool(description="Configure local router WAN mode (dhcp, pppoe, static) over :8443. Defaults to dry_run=True.")
    def gwifi_set_wan_config(
        mode: Literal["dhcp", "pppoe", "static"],
        router_ip: str | None = None,
        username: str = "",
        password: str = "",
        ip_address: str = "",
        netmask: str = "",
        gateway: str = "",
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        target_ip = router_ip
        token: str | None = None
        if dry_run:
            target_ip = target_ip or local.DEFAULT_ROUTER_IP
        else:
            client, cfg = _build_client(dry_run=False)
            gid = _resolve_gid(client, cfg, group_id)
            resolved_ip, resolved_tok = local.resolve_root_ap_local_info(client, gid)
            target_ip = target_ip or resolved_ip
            token = resolved_tok
        return redact_sensitive(
            local.set_wan_config(
                target_ip or local.DEFAULT_ROUTER_IP,
                mode,
                local_auth_token=token,
                username=username,
                password=password,
                ip_address=ip_address,
                netmask=netmask,
                gateway=gateway,
                dry_run=dry_run,
            )
        )

    @mcp.tool(description="Run a WAN speed test. Defaults to dry_run=True.")
    def gwifi_run_speedtest(
        wait: bool = True,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        if dry_run:
            return redact_sensitive(settings.start_wan_speedtest_grpc(client, gid, wait=wait))
        return redact_sensitive(client.run_wan_speedtest(gid))

    @mcp.tool(description="Run Google Home's 2-step gRPC mesh speed test. Defaults to dry_run=True.")
    def gwifi_run_meshtest(
        leaf_ap_id: str | None = None,
        root_ap_id: str | None = None,
        wait: bool = True,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        root = root_ap_id or _resolve_root_ap(client, gid, allow_placeholder=dry_run)
        leaves = [leaf_ap_id] if leaf_ap_id else _resolve_leaf_aps(client, gid, allow_placeholder=dry_run)
        return redact_sensitive(settings.run_mesh_speedtest_grpc(client, gid, root, leaves, wait=wait))

    @mcp.tool(description="Reboot the mesh network or a single AP. Defaults to dry_run=True.")
    def gwifi_reboot(
        ap_id: str | None = None,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        if ap_id:
            return redact_sensitive(client.reboot_ap(ap_id))
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        return redact_sensitive(client.reboot_group(gid))

    @mcp.tool(description="Run deterministic Google Wifi health and security audit (`gwifi doctor`).")
    def gwifi_doctor(
        offline: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        return redact_sensitive(doctor.run_doctor_live(client, gid, offline=offline))

    @mcp.tool(description="Export declarative, secret-free Google Wifi configuration as YAML.")
    def gwifi_export_config(group_id: str | None = None) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        state = iac.export_state(client, gid)
        return redact_sensitive({"state": state, "yaml": iac.dump_yaml(state)})

    @mcp.tool(description="Compute drift plan comparing desired YAML config against live Google Wifi state.")
    def gwifi_plan_config(
        yaml_text: str,
        prune: bool = False,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        desired = iac.load_state_text(yaml_text)
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        current = iac.export_state(client, gid, include_metadata=False)
        plan = iac.compute_plan(current, desired, prune=prune)
        return redact_sensitive({**plan, "formatted": iac.format_plan(plan)})

    @mcp.tool(description="Apply a declarative YAML config in dependency order. Defaults to dry_run=True.")
    def gwifi_apply_config(
        yaml_text: str,
        prune: bool = False,
        dry_run: bool = True,
        wait: bool = False,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        desired = iac.load_state_text(yaml_text)
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        if dry_run and not _has_creds(cfg):
            current: dict[str, Any] = {"schema_version": iac.SCHEMA_VERSION}
        else:
            read_client = client if not client.dry_run else _build_client(dry_run=False)[0]
            current = iac.export_state(read_client, gid, include_metadata=False)
        plan = iac.compute_plan(current, desired, prune=prune)
        return redact_sensitive(iac.apply_plan(client, gid, plan, dry_run=dry_run, wait=wait))

    @mcp.tool(description="Read Home Graph Wi-Fi user preferences (qos, labs, channel, notifications, isp-access, afc, or all).")
    def gwifi_get_preferences(
        selector: str = "all",
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=False)
        gid = _resolve_gid(client, cfg, group_id)
        if selector == "all":
            return redact_sensitive(
                {sel: settings.get_user_preferences(client, gid, sel) for sel in settings.PREF_SELECTORS}
            )
        return redact_sensitive(settings.get_user_preferences(client, gid, selector))

    @mcp.tool(description="Toggle a Home Graph Wi-Fi user preference (e.g. QoS, notifications, labs). Defaults to dry_run=True.")
    def gwifi_set_preference(
        selector: str,
        category: str,
        enabled: bool,
        dry_run: bool = True,
        group_id: str | None = None,
    ) -> dict[str, Any]:
        client, cfg = _build_client(dry_run=dry_run)
        gid = _resolve_gid(client, cfg, group_id, allow_placeholder=dry_run)
        return redact_sensitive(settings.set_user_preference(client, gid, selector, category, enabled))

    return mcp


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gwifi-mcp", description="MCP server for Google Wifi / Nest Wifi")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="Path to gwifi config JSON")
    parser.add_argument("--group", default=None, help="Override default Google Wifi group ID")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="MCP transport protocol (default: stdio)",
    )
    args = parser.parse_args(argv)
    server = create_mcp_server(config_path=args.config, default_group_id=args.group)
    server.run(transport=args.transport)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
