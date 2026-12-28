"""Command-line interface for gwifi."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .auth import (
    DEFAULT_CONFIG_PATH,
    GoogleWifiAuthError,
    GoogleWifiError,
    exchange_oauth_token,
    generate_android_id,
    load_config,
    save_config,
)
from . import settings
from .client import GoogleWifiClient, redact_sensitive


def _parse_port_spec(spec: str) -> tuple[int, int]:
    text = spec.strip()
    if "-" in text:
        parts = text.split("-", 1)
        return int(parts[0].strip()), int(parts[1].strip())
    port = int(text)
    return port, port


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2))


def _build_client(args: argparse.Namespace, *, dry_run: bool = False) -> tuple[GoogleWifiClient, dict[str, Any]]:
    cfg = load_config(args.config)
    if dry_run and not all(cfg.get(k) for k in ("email", "master_token", "android_id")):
        client = GoogleWifiClient(
            email="",
            master_token="",
            android_id="",
            dry_run=True,
        )
        return client, cfg

    missing = [k for k in ("email", "master_token", "android_id") if not cfg.get(k)]
    if missing:
        raise GoogleWifiAuthError(
            f"Missing config fields ({', '.join(missing)}). Run 'python -m gwifi auth' first."
        )
    client = GoogleWifiClient(
        email=cfg["email"],
        master_token=cfg["master_token"],
        android_id=cfg["android_id"],
        dry_run=dry_run,
    )
    return client, cfg


def _resolve_group_id(
    args: argparse.Namespace,
    cfg: dict[str, Any],
    client: GoogleWifiClient,
    *,
    allow_placeholder: bool = False,
) -> str:
    group_id = getattr(args, "group", None) or cfg.get("group_id")
    if group_id:
        return str(group_id)
    if allow_placeholder:
        return "<group_id>"
    groups = client.get_groups().get("groups", [])
    if not groups:
        raise GoogleWifiError("No Google Wifi groups found on this account.")
    return str(groups[0]["id"])


def cmd_auth(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    email = args.email or cfg.get("email") or input("Google account email (Wi-Fi owner): ").strip()
    if not email:
        raise GoogleWifiAuthError("Email is required.")

    android_id = args.android_id or cfg.get("android_id") or generate_android_id()

    if cfg.get("master_token") and not args.force and not args.oauth_token:
        master_token = cfg["master_token"]
        print("Reusing saved master token (pass --force to re-authenticate).")
    else:
        oauth_token = args.oauth_token
        if not oauth_token:
            print("1. Open https://accounts.google.com/EmbeddedSetup in a browser.")
            print(f"2. Sign in with {email} and click 'I agree' (the page may hang).")
            print("3. Open DevTools -> Application -> Cookies -> copy 'oauth_token' (oauth2_4/...).")
            oauth_token = getpass.getpass("Paste oauth_token (input hidden): ").strip()
        master_token = exchange_oauth_token(email, oauth_token, android_id)

    client = GoogleWifiClient(email=email, master_token=master_token, android_id=android_id)
    groups = client.get_groups().get("groups", [])
    if not groups:
        raise GoogleWifiError("Authenticated, but no Google Wifi groups were returned.")

    selected = groups[0]
    new_cfg = {
        "email": email,
        "android_id": android_id,
        "master_token": master_token,
        "group_id": selected.get("id", ""),
    }
    saved_path = save_config(new_cfg, args.config)
    print(f"Saved credentials to {saved_path}")
    print(f"Discovered {len(groups)} group(s). Default group_id: {new_cfg['group_id']}")
    return 0


def cmd_groups(args: argparse.Namespace) -> int:
    client, _ = _build_client(args)
    data = client.get_groups()
    if args.raw:
        _print_json(data if args.no_redact else redact_sensitive(data))
        return 0

    for g in data.get("groups", []):
        gs = g.get("groupSettings") or {}
        lan = gs.get("lanSettings") or {}
        wlan = gs.get("wlanSettings") or {}
        aps = g.get("accessPoints") or []
        print(
            f"Group: {g.get('id')} | SSID: {wlan.get('privateSsid', '?')} | "
            f"LAN: {lan.get('ipAddress', '?')} | APs: {len(aps)}"
        )
        for ap in aps:
            props = ap.get("accessPointProperties") or {}
            ap_name = (
                (ap.get("accessPointSettings") or {})
                .get("accessPointOtherSettings", {})
                .get("apName", "unnamed")
            )
            role = "root" if props.get("isGroupRoot") else "leaf"
            print(
                f"  - {ap.get('id')} | {ap_name} ({role}) | "
                f"IP: {props.get('ipAddress', '?')} | FW: {props.get('firmwareVersion', '?')}"
            )
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args)
    gid = _resolve_group_id(args, cfg, client)
    data = client.get_status(gid)
    _print_json(data)
    return 0


def cmd_devices(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args)
    gid = _resolve_group_id(args, cfg, client)
    stations = client.get_stations(gid).get("stations", [])
    mac_map: dict[str, str] = {}
    if args.macs and stations:
        ids = [s["id"] for s in stations if s.get("id")]
        for entry in client.get_station_macs(gid, ids):
            if entry.get("stationId"):
                mac_map[entry["stationId"]] = entry.get("macAddress", "")
    if args.json:
        if mac_map:
            for s in stations:
                s["macAddress"] = mac_map.get(s.get("id", ""), "")
        _print_json({"stations": stations})
        return 0
    for s in stations:
        sid = s.get("id", "?")
        mac = f" | MAC: {mac_map[sid]}" if sid in mac_map else ""
        print(
            f"{sid} | {s.get('friendlyName') or 'unnamed'} | "
            f"IP: {s.get('ipAddress', '?')} | "
            f"connected={s.get('connected')} | band={s.get('wirelessBand', '?')}{mac}"
        )
    return 0


def cmd_metrics(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args)
    gid = _resolve_group_id(args, cfg, client)
    _print_json(client.get_realtime_metrics(gid))
    return 0


def cmd_speedtest(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args)
    gid = _resolve_group_id(args, cfg, client)
    _print_json(client.run_wan_speedtest(gid))
    return 0


def cmd_meshtest(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args)
    gid = _resolve_group_id(args, cfg, client)
    ap_id = args.ap
    if not ap_id:
        groups = client.get_groups().get("groups", [])
        target = next((g for g in groups if g.get("id") == gid), None)
        if not target:
            raise GoogleWifiError(f"Group {gid} not found.")
        aps = target.get("accessPoints", [])
        leaf = next(
            (a for a in aps if not (a.get("accessPointProperties") or {}).get("isGroupRoot")),
            aps[0] if aps else None,
        )
        if not leaf:
            raise GoogleWifiError("No access points found for mesh test.")
        ap_id = leaf["id"]
    _print_json(client.run_mesh_speedtest(ap_id, gid))
    return 0


def cmd_reboot(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    if args.ap:
        _print_json(client.reboot_ap(args.ap))
        return 0
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(client.reboot_group(gid))
    return 0


def cmd_pause(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(client.set_station_blocking(gid, args.station_id, blocked=args.on))
    return 0


def cmd_prioritize(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if args.clear:
        _print_json(client.clear_prioritization(gid))
        return 0
    if not args.station_id:
        raise GoogleWifiError("station_id is required unless --clear is passed.")
    _print_json(client.prioritize_station(gid, args.station_id, duration_hours=args.hours))
    return 0


def cmd_lighting(args: argparse.Namespace) -> int:
    client, _ = _build_client(args, dry_run=args.dry_run)
    _print_json(client.set_ap_lighting(args.ap_id, args.intensity, automatic=args.auto))
    return 0


def cmd_dns(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(
        settings.set_dns(
            client,
            gid,
            args.mode,
            ipv4_servers=args.servers,
            ipv6_servers=args.ipv6_servers,
            wait=args.wait,
        )
    )
    return 0


def cmd_port_forward(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if args.pf_action == "add":
        ws, we = _parse_port_spec(args.wan_port)
        ls = args.lan_port if args.lan_port is not None else ws
        _print_json(
            settings.add_port_forward(
                client,
                gid,
                args.ip,
                ws,
                we,
                ls,
                args.proto,
                wait=args.wait,
            )
        )
        return 0
    if args.pf_action == "add-ipv6":
        sp, ep = _parse_port_spec(args.port)
        _print_json(
            settings.add_exposed_port_ipv6(
                client,
                gid,
                args.station,
                sp,
                ep,
                args.proto,
                wait=args.wait,
            )
        )
        return 0
    if args.pf_action == "delete":
        sp, ep = _parse_port_spec(args.wan_port)
        ls = args.lan_port if args.lan_port is not None else (0 if args.ipv6 else sp)
        _print_json(
            settings.delete_port_forward(
                client,
                gid,
                args.station,
                sp,
                ep,
                args.proto,
                lan_start=ls,
                ipv6=args.ipv6,
                wait=args.wait,
            )
        )
        return 0
    raise ValueError(f"Unknown port-forward action: {args.pf_action}")


def cmd_static_ip(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(
        settings.set_static_ip(
            client,
            gid,
            args.station,
            ip_address=None if args.remove else args.ip,
            remove=args.remove,
            wait=args.wait,
        )
    )
    return 0


def cmd_ipv6(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(settings.set_ipv6(client, gid, enabled=args.on, wait=args.wait))
    return 0


def cmd_upnp(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(settings.set_upnp(client, gid, enabled=args.on, wait=args.wait))
    return 0


def cmd_lan(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(
        settings.set_lan_addresses(
            client,
            gid,
            args.ip,
            args.netmask,
            args.dhcp_start,
            args.dhcp_end,
            wait=args.wait,
        )
    )
    return 0


def cmd_wpa3(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(settings.set_wpa3(client, gid, enabled=args.on))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gwifi",
        description="CLI for Google Wifi / Nest Wifi via googlehomefoyer-pa.googleapis.com/v2",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help=f"Path to gwifi config JSON (default: {DEFAULT_CONFIG_PATH})",
    )
    parser.add_argument("--group", help="Override target Google Wifi group ID")

    sub = parser.add_subparsers(dest="command", required=True)

    p_auth = sub.add_parser("auth", help="Authenticate once via EmbeddedSetup oauth_token")
    p_auth.add_argument("--email", help="Google account email (Wi-Fi owner)")
    p_auth.add_argument("--oauth-token", help="One-time EmbeddedSetup oauth_token cookie")
    p_auth.add_argument("--android-id", help="16-hex Android ID (auto-generated if omitted)")
    p_auth.add_argument("--force", action="store_true", help="Re-exchange master token")
    p_auth.set_defaults(func=cmd_auth)

    p_groups = sub.add_parser("groups", help="List Google Wifi groups or dump raw JSON")
    p_groups.add_argument("--raw", action="store_true", help="Print full GET /v2/groups JSON")
    p_groups.add_argument(
        "--no-redact",
        action="store_true",
        help="Do not redact PSKs/tokens/emails in --raw output",
    )
    p_groups.set_defaults(func=cmd_groups)

    p_status = sub.add_parser("status", help="Show WAN and access point status")
    p_status.set_defaults(func=cmd_status)

    p_dev = sub.add_parser("devices", help="List connected stations")
    p_dev.add_argument("--macs", action="store_true", help="Resolve station MAC addresses")
    p_dev.add_argument("--json", action="store_true", help="Output JSON")
    p_dev.set_defaults(func=cmd_devices)

    p_metrics = sub.add_parser("metrics", help="Show realtime network throughput metrics")
    p_metrics.set_defaults(func=cmd_metrics)

    p_speed = sub.add_parser("speedtest", help="Run a WAN speed test")
    p_speed.set_defaults(func=cmd_speedtest)

    p_mesh = sub.add_parser("meshtest", help="Run a mesh speed test")
    p_mesh.add_argument("--ap", help="Specific leaf access point ID")
    p_mesh.set_defaults(func=cmd_meshtest)

    p_reboot = sub.add_parser("reboot", help="Reboot whole network or one access point")
    p_reboot.add_argument("--ap", help="Reboot only this access point ID")
    p_reboot.add_argument("--dry-run", action="store_true", help="Print request without sending")
    p_reboot.set_defaults(func=cmd_reboot)

    p_pause = sub.add_parser("pause", help="Pause or unpause a station")
    p_pause.add_argument("station_id", help="Target station ID")
    state = p_pause.add_mutually_exclusive_group(required=True)
    state.add_argument("--on", action="store_true", help="Pause (block) station")
    state.add_argument("--off", action="store_true", help="Unpause (unblock) station")
    p_pause.add_argument("--dry-run", action="store_true", help="Print request without sending")
    p_pause.set_defaults(func=cmd_pause)

    p_prio = sub.add_parser("prioritize", help="Prioritize a station or clear prioritization")
    p_prio.add_argument("station_id", nargs="?", help="Target station ID")
    p_prio.add_argument("--hours", type=int, default=1, help="Duration in hours (1..6)")
    p_prio.add_argument("--clear", action="store_true", help="Clear current prioritization")
    p_prio.add_argument("--dry-run", action="store_true", help="Print request without sending")
    p_prio.set_defaults(func=cmd_prioritize)

    p_light = sub.add_parser("lighting", help="Set access point LED intensity")
    p_light.add_argument("ap_id", help="Target access point ID")
    p_light.add_argument("--intensity", type=int, required=True, help="Brightness 0..100")
    p_light.add_argument("--auto", action="store_true", help="Enable automatic brightness")
    p_light.add_argument("--dry-run", action="store_true", help="Print request without sending")
    p_light.set_defaults(func=cmd_lighting)

    p_dns = sub.add_parser("dns", help="Update DNS configuration (gRPC UpdateDns)")
    p_dns.add_argument("--mode", required=True, choices=["auto", "automatic", "isp", "custom"])
    p_dns.add_argument("--servers", nargs="+", default=None, help="Custom IPv4 DNS server(s)")
    p_dns.add_argument("--ipv6-servers", nargs="+", default=None, help="Custom IPv6 DNS server(s)")
    p_dns.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_dns.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_dns.set_defaults(func=cmd_dns)

    p_pf = sub.add_parser("port-forward", help="Manage port forwarding rules (gRPC)")
    pf_sub = p_pf.add_subparsers(dest="pf_action", required=True)

    p_pf_add = pf_sub.add_parser("add", help="Add an IPv4 port forwarding rule")
    p_pf_add.add_argument("--ip", required=True, help="Target LAN IPv4 address")
    p_pf_add.add_argument("--wan-port", required=True, help="External port or range (e.g. 51820 or 8000-8010)")
    p_pf_add.add_argument("--lan-port", type=int, default=None, help="Internal start port (defaults to wan start)")
    p_pf_add.add_argument("--proto", required=True, choices=["tcp", "udp", "both", "tcp_udp"])
    p_pf_add.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_pf_add.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_pf_add.set_defaults(func=cmd_port_forward)

    p_pf_v6 = pf_sub.add_parser("add-ipv6", help="Add an IPv6 exposed port rule")
    p_pf_v6.add_argument("--station", required=True, help="Target station ID")
    p_pf_v6.add_argument("--port", required=True, help="Port or range (e.g. 51820 or 8000-8010)")
    p_pf_v6.add_argument("--proto", required=True, choices=["tcp", "udp", "both", "tcp_udp"])
    p_pf_v6.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_pf_v6.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_pf_v6.set_defaults(func=cmd_port_forward)

    p_pf_del = pf_sub.add_parser("delete", help="Delete an IPv4 or IPv6 port forwarding rule")
    p_pf_del.add_argument("--station", required=True, help="Target station ID")
    p_pf_del.add_argument("--wan-port", required=True, help="External port or range (e.g. 51820 or 8000-8010)")
    p_pf_del.add_argument("--lan-port", type=int, default=None, help="Internal start port (IPv4 only)")
    p_pf_del.add_argument("--proto", required=True, choices=["tcp", "udp", "both", "tcp_udp"])
    p_pf_del.add_argument("--ipv6", action="store_true", help="Delete an IPv6 exposed port rule")
    p_pf_del.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_pf_del.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_pf_del.set_defaults(func=cmd_port_forward)

    p_sip = sub.add_parser("static-ip", help="Manage DHCP static IP reservation (gRPC)")
    p_sip.add_argument("--station", required=True, help="Target station ID")
    sip_mode = p_sip.add_mutually_exclusive_group(required=True)
    sip_mode.add_argument("--ip", help="Static IPv4 address to assign")
    sip_mode.add_argument("--remove", action="store_true", help="Remove existing reservation")
    p_sip.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_sip.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_sip.set_defaults(func=cmd_static_ip)

    p_v6 = sub.add_parser("ipv6", help="Enable or disable IPv6 (gRPC UpdateIpv6Config)")
    v6_mode = p_v6.add_mutually_exclusive_group(required=True)
    v6_mode.add_argument("--on", action="store_true")
    v6_mode.add_argument("--off", action="store_true")
    p_v6.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_v6.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_v6.set_defaults(func=cmd_ipv6)

    p_upnp = sub.add_parser("upnp", help="Enable or disable UPnP (gRPC UpdateUpnpConfig)")
    upnp_mode = p_upnp.add_mutually_exclusive_group(required=True)
    upnp_mode.add_argument("--on", action="store_true")
    upnp_mode.add_argument("--off", action="store_true")
    p_upnp.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_upnp.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_upnp.set_defaults(func=cmd_upnp)

    p_lan = sub.add_parser("lan", help="Update LAN IP, netmask, and DHCP pool (gRPC)")
    p_lan.add_argument("--ip", required=True, help="Router LAN IPv4 address")
    p_lan.add_argument("--netmask", required=True, help="LAN IPv4 netmask")
    p_lan.add_argument("--dhcp-start", required=True, help="DHCP pool start IPv4")
    p_lan.add_argument("--dhcp-end", required=True, help="DHCP pool end IPv4")
    p_lan.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_lan.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_lan.set_defaults(func=cmd_lan)

    p_wpa3 = sub.add_parser("wpa3", help="Enable or disable WPA3 (gRPC UpdateWpa3)")
    wpa3_mode = p_wpa3.add_mutually_exclusive_group(required=True)
    wpa3_mode.add_argument("--on", action="store_true")
    wpa3_mode.add_argument("--off", action="store_true")
    p_wpa3.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_wpa3.set_defaults(func=cmd_wpa3)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (GoogleWifiError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130
