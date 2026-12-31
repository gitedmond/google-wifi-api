"""Command-line interface for gwifi."""

from __future__ import annotations

import argparse
import base64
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
from . import dns_watchdog, doctor, exporter, iac, local, reservation, schema_diff, settings, watch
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


def cmd_export(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=False)
    gid = _resolve_group_id(args, cfg, client)
    state = iac.export_state(client, gid, include_metadata=not args.no_metadata)
    output = json.dumps(state, indent=2) if args.format == "json" else iac.dump_yaml(state)
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"Exported declarative config to {args.output}")
    else:
        print(output, end="" if output.endswith("\n") else "\n")
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    desired = iac.load_state_file(args.file)
    client, cfg = _build_client(args, dry_run=False)
    gid = _resolve_group_id(args, cfg, client)
    current = iac.export_state(client, gid, include_metadata=False)
    plan = iac.compute_plan(current, desired, prune=args.prune)
    if args.json:
        _print_json(plan)
    else:
        print(iac.format_plan(plan))
    if args.exit_code and plan["has_changes"]:
        return 2
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    desired = iac.load_state_file(args.file)
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if args.dry_run and not all(cfg.get(k) for k in ("email", "master_token", "android_id")):
        current: dict[str, Any] = {"schema_version": iac.SCHEMA_VERSION}
    else:
        read_client = client if not client.dry_run else _build_client(args, dry_run=False)[0]
        current = iac.export_state(read_client, gid, include_metadata=False)
    plan = iac.compute_plan(current, desired, prune=args.prune)
    if not plan["has_changes"]:
        print("No changes. Router configuration matches desired state.")
        return 0
    if not args.json:
        print(iac.format_plan(plan))
    if not args.dry_run and not args.yes:
        reply = input("\nApply these changes to your Google Wifi network? [y/N]: ").strip().lower()
        if reply not in ("y", "yes"):
            print("Cancelled.")
            return 130
    result = iac.apply_plan(client, gid, plan, dry_run=args.dry_run, wait=args.wait)
    if args.json:
        _print_json(result)
    else:
        print(f"\n{'Previewed' if result['dry_run'] else 'Applied'} {result['applied']} change(s).")
    return 0


def cmd_exporter(args: argparse.Namespace) -> int:
    return exporter.serve_exporter(
        host=args.host,
        port=args.port,
        interval=args.interval,
        config_path=args.config,
        group_id=args.group,
        demo=args.demo,
    )


def cmd_watch(args: argparse.Namespace) -> int:
    if args.demo:
        client = None
        gid = "demo-group-0001"
    else:
        client, cfg = _build_client(args, dry_run=False)
        gid = _resolve_group_id(args, cfg, client)
    return watch.run_watch(
        client=client,
        group_id=gid,
        webhook_url=args.webhook or "",
        webhook_format=args.format,
        interval=args.interval,
        mesh_min_mbps=args.mesh_min_mbps,
        state_path=args.state_file,
        once=args.once,
        dry_run=args.dry_run,
        demo=args.demo,
    )


def cmd_doctor(args: argparse.Namespace) -> int:
    if args.demo:
        report = doctor.run_doctor_live(None, "demo-group-0001", offline=True, demo=True)
    else:
        client, cfg = _build_client(args, dry_run=False)
        gid = _resolve_group_id(args, cfg, client)
        report = doctor.run_doctor_live(client, gid, offline=args.offline, demo=False)

    if args.json:
        _print_json(report)
    else:
        print(f"gwifi doctor — Health Score: {report['score']}/100 (Grade {report['grade']})")
        c = report["counts"]
        print(f"Checks: {c['pass']} pass, {c['info']} info, {c['warn']} warn, {c['crit']} crit\n")
        for chk in report["checks"]:
            tag = chk["severity"].upper().ljust(4)
            print(f"[{tag}] {chk['title']}: {chk['summary']}")
            if chk.get("recommendation"):
                print(f"       -> {chk['recommendation']}")
            fix = chk.get("fix_action")
            if fix and fix.get("cli"):
                print(f"       fix: {fix['cli']}")
    if args.fix:
        fixable = [chk for chk in report["checks"] if chk.get("fix_action") and chk["severity"] in ("warn", "crit")]
        if not fixable:
            print("\nNo automatic fixes needed.")
            return 0
        print("\nSuggested fix commands:")
        for chk in fixable:
            print(f"  - {chk['title']}: {chk['fix_action']['cli']}")
    return 0


def cmd_dns_watchdog(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    return dns_watchdog.run_dns_watchdog(
        client=client,
        group_id=gid,
        primary_servers=args.primary,
        fallback_servers=args.fallback,
        probe_domain=args.probe_domain,
        interval=args.interval,
        fail_threshold=args.fail_threshold,
        recover_threshold=args.recover_threshold,
        state_path=args.state_file,
        webhook_url=args.webhook or "",
        webhook_format=args.webhook_format,
        dry_run=args.dry_run,
        once=args.once,
    )


def cmd_schema_diff(args: argparse.Namespace) -> int:
    rendered, code = schema_diff.run_schema_diff(
        args.old,
        args.new,
        contract_path=args.contract,
        fmt=args.format,
        fail_on_breaking=args.fail_on_breaking,
    )
    print(rendered, end="" if rendered.endswith("\n") else "\n")
    return code


def _print_pref_section(res: dict[str, Any]) -> None:
    sel = res.get("selector")
    sid = res.get("selector_id")
    if not res.get("supported", True):
        print(f"=== {sel} ({sid}) — UNSUPPORTED on this hardware ===")
        if res.get("error"):
            print(f"  {res['error']}")
        return
    print(f"=== {sel} ({sid}) ===")
    items = res.get("items") or []
    if not items:
        print("  (no toggle items returned)")
        return
    for it in items:
        state_str = "ON " if it.get("enabled") is True else ("OFF" if it.get("enabled") is False else str(it.get("value_type")))
        alias = it.get("alias") or str(it.get("category_id"))
        print(f"  [{state_str}] {alias} (id={it['category_id']}): {it.get('title') or ''}")


def cmd_prefs(args: argparse.Namespace) -> int:
    if args.prefs_action == "get":
        client, cfg = _build_client(args, dry_run=args.dry_run)
        gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
        targets = list(settings.PREF_SELECTORS.keys()) if args.selector == "all" else [args.selector]
        results: dict[str, Any] = {}
        for sel in targets:
            results[sel] = settings.get_user_preferences(client, gid, sel)
        if args.json or args.dry_run:
            out = results if args.selector == "all" else results[targets[0]]
            if not args.raw and isinstance(out, dict):
                out = redact_sensitive(out)
            _print_json(out)
        else:
            for res in results.values():
                _print_pref_section(res)
        return 0

    # set
    enabled = bool(args.on)
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    res = settings.set_user_preference(client, gid, args.selector, args.category, enabled)
    _print_json(redact_sensitive(res))
    return 0


def cmd_qos(args: argparse.Namespace) -> int:
    updates = []
    for flag, key in (
        ("video_conferencing", "video_conferencing"),
        ("gaming", "gaming"),
        ("voip", "voip"),
    ):
        val = getattr(args, flag, None)
        if val is not None:
            updates.append((key, val == "on"))
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if not updates:
        res = settings.get_user_preferences(client, gid, "qos")
        if args.json or args.dry_run:
            _print_json(redact_sensitive(res))
        else:
            _print_pref_section(res)
        return 0
    out = [settings.set_qos_activity(client, gid, key, on) for key, on in updates]
    _print_json(redact_sensitive(out[0] if len(out) == 1 else {"results": out}))
    return 0


def cmd_notifications(args: argparse.Namespace) -> int:
    updates = []
    for flag, key in (
        ("new_device", "notify_new_device"),
        ("guest_new_device", "notify_new_device_guest"),
        ("psk_mismatch", "notify_psk_mismatch"),
        ("offline", "notify_offline"),
    ):
        val = getattr(args, flag, None)
        if val is not None:
            updates.append((key, val == "on"))
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if not updates:
        res = settings.get_user_preferences(client, gid, "notifications")
        if args.json or args.dry_run:
            _print_json(redact_sensitive(res))
        else:
            _print_pref_section(res)
        return 0
    out = [settings.set_user_preference(client, gid, "notifications", key, on) for key, on in updates]
    _print_json(redact_sensitive(out[0] if len(out) == 1 else {"results": out}))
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
    if getattr(args, "grpc", False):
        client, cfg = _build_client(args, dry_run=args.dry_run)
        gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
        _print_json(settings.start_wan_speedtest_grpc(client, gid, wait=args.wait))
        return 0
    client, cfg = _build_client(args)
    gid = _resolve_group_id(args, cfg, client)
    _print_json(client.run_wan_speedtest(gid))
    return 0


def cmd_meshtest(args: argparse.Namespace) -> int:
    if getattr(args, "grpc", False):
        client, cfg = _build_client(args, dry_run=args.dry_run)
        gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
        if args.dry_run:
            root_ap_id = args.root_ap or "<root_ap_id>"
            leaf_ap_ids = [args.ap] if args.ap else ["<leaf_ap_id>"]
        else:
            root_ap_id = args.root_ap
            leaf_ap_ids = [args.ap] if args.ap else []
            if not root_ap_id or not leaf_ap_ids:
                groups = client.get_groups().get("groups", [])
                target = next((g for g in groups if g.get("id") == gid), None)
                if not target:
                    raise GoogleWifiError(f"Group {gid} not found.")
                aps = target.get("accessPoints", [])
                if not root_ap_id:
                    root = next(
                        (a for a in aps if (a.get("accessPointProperties") or {}).get("isGroupRoot")),
                        aps[0] if aps else None,
                    )
                    if not root:
                        raise GoogleWifiError("No root access point found for mesh test.")
                    root_ap_id = str(root["id"])
                if not leaf_ap_ids:
                    leaf_ap_ids = [
                        str(a["id"])
                        for a in aps
                        if not (a.get("accessPointProperties") or {}).get("isGroupRoot")
                    ]
                    if not leaf_ap_ids:
                        raise GoogleWifiError("No leaf access points found for mesh test.")
        _print_json(
            settings.run_mesh_speedtest_grpc(
                client, gid, root_ap_id, leaf_ap_ids, wait=args.wait
            )
        )
        return 0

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


def _parse_on_off(value: str | None) -> bool | None:
    if value is None:
        return None
    return value == "on"


def cmd_prioritize(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if args.clear:
        if getattr(args, "grpc", False):
            _print_json(settings.delete_prioritized_station_grpc(client, gid, wait=args.wait))
            return 0
        _print_json(client.clear_prioritization(gid))
        return 0
    if not args.station_id:
        raise GoogleWifiError("station_id is required unless --clear is passed.")
    if getattr(args, "grpc", False):
        _print_json(
            settings.set_prioritized_station_grpc(
                client, gid, args.station_id, duration_hours=args.hours, wait=args.wait
            )
        )
        return 0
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


def cmd_reserve_ip(args: argparse.Namespace) -> int:
    client, _ = _build_client(args)
    try:
        # The saved default group is only the first one that `auth` saw, so it is not used here.
        result = reservation.reserve_ip(client, args.group, args.station, args.ip, apply=args.apply)
    except KeyboardInterrupt:
        if not args.apply:
            raise
        print("Interrupted: the reservation may already have been sent. Preview again to check.", file=sys.stderr)
        return 3
    _print_json(result)
    return 3 if result["status"] == "unconfirmed" else 0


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


def cmd_bandwidth_160mhz(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(settings.set_160mhz_bandwidth(client, gid, enabled=args.on))
    return 0


def cmd_wifi(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    psk = args.psk
    if psk is None:
        psk = getpass.getpass("New primary Wi-Fi password (8..63 ASCII chars, input hidden): ")
    _print_json(settings.set_primary_wifi(client, gid, args.ssid, psk, wait=args.wait))
    return 0


def cmd_guest_wifi(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if args.guest_action == "set":
        _print_json(
            settings.set_guest_wifi(
                client,
                gid,
                enabled=args.on,
                ssid=args.ssid or "",
                psk=args.psk or "",
                shared_station_ids=args.share_stations,
                wait=args.wait,
            )
        )
        return 0
    if args.guest_action == "psk-visibility":
        _print_json(settings.set_guest_psk_visibility(client, gid, visible=args.show))
        return 0
    raise ValueError(f"Unknown guest-wifi action: {args.guest_action}")


def cmd_psks(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(settings.get_wifi_psks(client, gid, redact=not args.no_redact))
    return 0


def cmd_device_speedtest(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if args.ds_action == "run":
        _print_json(
            settings.start_wifiblaster_speedtest(client, gid, args.stations, wait=args.wait)
        )
        return 0
    if args.ds_action == "results":
        _print_json(settings.get_wifiblaster_results(client, gid, latest_only=not args.all))
        return 0
    raise ValueError(f"Unknown device-speedtest action: {args.ds_action}")


def cmd_privacy(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(
        settings.set_data_collection(
            client,
            gid,
            cloud_services=_parse_on_off(args.cloud_services),
            anonymous_stats=_parse_on_off(args.anonymous_stats),
            nlos_stats=_parse_on_off(args.nlos_stats),
            wait=args.wait,
        )
    )
    return 0


def cmd_labels(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if args.label_action == "create":
        _print_json(settings.create_station_set(client, gid, args.name, args.stations))
        return 0
    if args.label_action == "update":
        _print_json(
            settings.update_station_set(
                client,
                gid,
                args.id,
                name=args.name,
                station_ids=args.stations,
                wait=args.wait,
            )
        )
        return 0
    if args.label_action == "delete":
        _print_json(settings.delete_station_set(client, gid, args.id, wait=args.wait))
        return 0
    raise ValueError(f"Unknown labels action: {args.label_action}")


def cmd_safe_search(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(
        settings.set_content_filtering(
            client,
            gid,
            args.labels,
            enabled=args.on,
            create=args.create,
        )
    )
    return 0


def cmd_family_pause(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(
        settings.set_family_blocking(
            client,
            gid,
            blocked=args.on,
            station_ids=args.stations,
            station_set_ids=args.labels,
            duration_minutes=args.minutes,
            wait=args.wait,
        )
    )
    return 0


def cmd_firmware(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if args.fw_action == "status":
        _print_json(settings.get_ap_software_status(client, args.version, args.model))
        return 0
    if args.fw_action == "ota-status":
        _print_json(settings.get_group_ota_status(client, gid))
        return 0
    if args.fw_action == "reboot-when-ready":
        _print_json(settings.reboot_when_update_ready(client, gid))
        return 0
    raise ValueError(f"Unknown firmware action: {args.fw_action}")


def cmd_usage(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if args.by_device:
        data = settings.get_station_historical_usage(
            client, gid, timezone=args.timezone, include_series=args.series
        )
    else:
        data = settings.get_historical_usage(
            client, gid, timezone=args.timezone, include_series=args.series
        )
    if args.period and isinstance(data, dict) and not data.get("dry_run"):
        if args.by_device:
            filtered = {
                sid: {args.period: buckets[args.period]}
                for sid, buckets in data.get("stations", {}).items()
                if args.period in buckets
            }
            data = {"period": args.period, "stations": filtered, "count": len(filtered)}
        else:
            bucket = data.get("usage", {}).get(args.period)
            out: dict[str, Any] = {"period": args.period, "usage": bucket}
            if args.series and "speed_samples" in data:
                out["speed_samples"] = data["speed_samples"].get(args.period, [])
            data = out
    _print_json(data)
    return 0


def cmd_pauses(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(settings.list_current_pauses(client, gid))
    return 0


def cmd_mesh_results(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(settings.get_mesh_speedtest_results_grpc(client, gid))
    return 0


def cmd_ppn(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if args.ppn_action == "status":
        _print_json(settings.get_ppn(client, gid))
        return 0
    if args.ppn_action == "exclude":
        _print_json(
            settings.update_ppn_station_exclusion_rules(
                client, gid, exclude_station_ids=args.stations
            )
        )
        return 0
    if args.ppn_action == "include":
        _print_json(
            settings.update_ppn_station_exclusion_rules(
                client, gid, include_station_ids=args.stations
            )
        )
        return 0
    raise ValueError(f"Unknown ppn action: {args.ppn_action}")


def cmd_schedule(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    if args.sched_action == "create":
        _print_json(
            settings.create_blocking_schedule(
                client,
                gid,
                args.labels,
                args.name,
                args.days,
                args.start,
                args.end,
                timezone=args.timezone,
            )
        )
        return 0
    if args.sched_action == "update":
        _print_json(
            settings.update_blocking_schedule(
                client,
                gid,
                args.id,
                args.labels,
                args.name,
                args.days,
                args.start,
                args.end,
                timezone=args.timezone,
            )
        )
        return 0
    if args.sched_action == "delete":
        _print_json(settings.delete_blocking_schedule(client, gid, args.id))
        return 0
    raise ValueError(f"Unknown schedule action: {args.sched_action}")


def cmd_mesh_command(args: argparse.Namespace) -> int:
    client, _ = _build_client(args, dry_run=args.dry_run)
    payload_bytes = base64.b64decode(args.payload_base64) if args.payload_base64 else b""
    _print_json(
        settings.mesh_send_command(
            client,
            args.structure,
            args.target_path,
            args.command_type,
            payload_bytes=payload_bytes,
        )
    )
    return 0


def cmd_rename_device(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(settings.rename_station(client, gid, args.station, args.name))
    return 0


def cmd_bridge_mode(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    ap_id = args.ap
    if not ap_id:
        if args.dry_run:
            ap_id = "<ap_id>"
        else:
            gid = _resolve_group_id(args, cfg, client)
            groups = client.get_groups().get("groups", [])
            target = next((g for g in groups if g.get("id") == gid), None)
            if not target:
                raise GoogleWifiError(f"Group {gid} not found.")
            aps = target.get("accessPoints", [])
            root = next(
                (a for a in aps if (a.get("accessPointProperties") or {}).get("isGroupRoot")),
                aps[0] if aps else None,
            )
            if not root:
                raise GoogleWifiError("No access points found for bridge mode.")
            ap_id = str(root["id"])
    _print_json(settings.set_bridge_mode(client, ap_id, enabled=args.on, wait=args.wait))
    return 0


def cmd_mesh_update(args: argparse.Namespace) -> int:
    client, cfg = _build_client(args, dry_run=args.dry_run)
    gid = _resolve_group_id(args, cfg, client, allow_placeholder=args.dry_run)
    _print_json(settings.update_mesh_network(client, gid, wait=args.wait))
    return 0


def cmd_local_status(args: argparse.Namespace) -> int:
    _print_json(
        local.get_local_status(
            router_ip=args.ip,
            local_auth_token=args.token,
            use_https=args.https,
            redact=not args.no_redact,
        )
    )
    return 0


def cmd_wan(args: argparse.Namespace) -> int:
    router_ip = args.ip
    token = args.token
    if args.dry_run:
        router_ip = router_ip or local.DEFAULT_ROUTER_IP
    elif not token or not router_ip:
        client, cfg = _build_client(args)
        gid = _resolve_group_id(args, cfg, client)
        resolved_ip, resolved_token = local.resolve_root_ap_local_info(client, gid)
        router_ip = router_ip or resolved_ip
        token = token or resolved_token

    if args.wan_action == "dhcp":
        _print_json(
            local.set_wan_config(
                router_ip,
                "dhcp",
                local_auth_token=token,
                dry_run=args.dry_run,
            )
        )
        return 0
    if args.wan_action == "pppoe":
        password = args.password
        if password is None:
            password = getpass.getpass("PPPoE password (input hidden): ")
        _print_json(
            local.set_wan_config(
                router_ip,
                "pppoe",
                local_auth_token=token,
                username=args.username,
                password=password,
                dry_run=args.dry_run,
            )
        )
        return 0
    if args.wan_action == "static":
        _print_json(
            local.set_wan_config(
                router_ip,
                "static",
                local_auth_token=token,
                ip_address=args.wan_ip,
                netmask=args.netmask,
                gateway=args.gateway,
                dry_run=args.dry_run,
            )
        )
        return 0
    raise ValueError(f"Unknown wan action: {args.wan_action}")


def cmd_ui(args: argparse.Namespace) -> int:
    try:
        import uvicorn
        from .web.app import create_app
    except ImportError as exc:
        raise GoogleWifiError(
            'Web UI dependencies are not installed. Run: pip install "gwifi[web]"'
        ) from exc

    app = create_app(
        config_path=args.config,
        group_id=args.group,
        demo=args.demo,
        auth_token=args.token,
    )
    url = f"http://{args.host}:{args.port}"
    print(f"Starting gwifi Web Dashboard at {url}")
    if not args.no_browser:
        import threading
        import webbrowser

        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def cmd_desktop(args: argparse.Namespace) -> int:
    try:
        from .desktop import launch_desktop
    except ImportError as exc:
        raise GoogleWifiError(
            'Desktop dependencies are not installed. Run: pip install "gwifi[desktop]"'
        ) from exc

    return launch_desktop(
        config_path=args.config,
        group_id=args.group,
        demo=args.demo,
        check_only=args.check,
        check_file=args.check_file,
    )


def cmd_mcp(args: argparse.Namespace) -> int:
    try:
        from .mcp_server import create_mcp_server
    except ImportError as exc:
        raise GoogleWifiError(
            'MCP dependencies are not installed. Run: pip install "gwifi[mcp]"'
        ) from exc

    server = create_mcp_server(config_path=args.config, default_group_id=args.group)
    server.run(transport=args.transport)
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
    p_speed.add_argument("--grpc", action="store_true", help="Use gRPC StartWanSpeedTest")
    p_speed.add_argument("--wait", action="store_true", help="Poll operation until DONE (with --grpc)")
    p_speed.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending (with --grpc)")
    p_speed.set_defaults(func=cmd_speedtest)

    p_mesh = sub.add_parser("meshtest", help="Run a mesh speed test")
    p_mesh.add_argument("--ap", help="Specific leaf access point ID")
    p_mesh.add_argument("--root-ap", help="Root access point ID (with --grpc)")
    p_mesh.add_argument("--grpc", action="store_true", help="Use gRPC EnableLocalSpeedTest + StartMeshSpeedTest")
    p_mesh.add_argument("--wait", action="store_true", help="Poll operations until DONE (with --grpc)")
    p_mesh.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending (with --grpc)")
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
    p_prio.add_argument("--grpc", action="store_true", help="Use gRPC UpdatePrioritizedStation")
    p_prio.add_argument("--wait", action="store_true", help="Poll operation until DONE (with --grpc)")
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

    p_rip = sub.add_parser(
        "reserve-ip",
        help="Preview or create one DHCP reservation without replacing another",
        allow_abbrev=False,  # a shortened --apply must not send anything
    )
    p_rip.add_argument("--station", required=True, help="Exact station ID (see `gwifi devices --json`)")
    p_rip.add_argument("--ip", help="IPv4 address to reserve (default: the station's current address)")
    p_rip.add_argument("--apply", action="store_true", help="Request the reservation once, then read it back")
    p_rip.set_defaults(func=cmd_reserve_ip)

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

    p_160 = sub.add_parser(
        "bandwidth-160mhz",
        help="Enable or disable 160 MHz 5 GHz channel width (gRPC UpdateSpectrumConfig)",
    )
    bw_mode = p_160.add_mutually_exclusive_group(required=True)
    bw_mode.add_argument("--on", action="store_true")
    bw_mode.add_argument("--off", action="store_true")
    p_160.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_160.set_defaults(func=cmd_bandwidth_160mhz)

    p_wifi = sub.add_parser(
        "wifi",
        help="Update primary Wi-Fi SSID and password (gRPC UpdatePrimaryWirelessConfig)",
    )
    p_wifi.add_argument("--ssid", required=True, help="New primary Wi-Fi SSID (1..32 UTF-8 bytes)")
    p_wifi.add_argument("--psk", default=None, help="New Wi-Fi password (prompts hidden if omitted)")
    p_wifi.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_wifi.add_argument("--dry-run", action="store_true", help="Print redacted gRPC payload without sending")
    p_wifi.set_defaults(func=cmd_wifi)

    p_guest = sub.add_parser("guest-wifi", help="Configure Guest Wi-Fi and PSK visibility (gRPC)")
    g_sub = p_guest.add_subparsers(dest="guest_action", required=True)

    p_g_set = g_sub.add_parser("set", help="Enable/disable Guest Wi-Fi, set SSID/PSK, and share devices")
    g_mode = p_g_set.add_mutually_exclusive_group(required=True)
    g_mode.add_argument("--on", action="store_true", help="Enable Guest Wi-Fi")
    g_mode.add_argument("--off", action="store_true", help="Disable Guest Wi-Fi")
    p_g_set.add_argument("--ssid", default="", help="Guest Wi-Fi SSID (required when --on)")
    p_g_set.add_argument("--psk", default="", help="Guest Wi-Fi password (optional; 8..63 ASCII chars)")
    p_g_set.add_argument(
        "--share-stations",
        nargs="+",
        default=None,
        help="Station IDs to share with Guest Wi-Fi clients (e.g. Cast/printers)",
    )
    p_g_set.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_g_set.add_argument("--dry-run", action="store_true", help="Print redacted gRPC payload without sending")
    p_g_set.set_defaults(func=cmd_guest_wifi)

    p_g_vis = g_sub.add_parser("psk-visibility", help="Show or hide Guest Wi-Fi PSK on Nest displays")
    gv_mode = p_g_vis.add_mutually_exclusive_group(required=True)
    gv_mode.add_argument("--show", action="store_true")
    gv_mode.add_argument("--hide", action="store_true")
    p_g_vis.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_g_vis.set_defaults(func=cmd_guest_wifi)

    p_psks = sub.add_parser("psks", help="Retrieve primary and guest Wi-Fi passwords (gRPC GetPsks)")
    p_psks.add_argument("--no-redact", action="store_true", help="Show plaintext passwords instead of <REDACTED>")
    p_psks.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_psks.set_defaults(func=cmd_psks)

    p_ds = sub.add_parser("device-speedtest", help="Run or read per-device Wi-Fi speed tests (Wifiblaster gRPC)")
    ds_sub = p_ds.add_subparsers(dest="ds_action", required=True)

    p_ds_run = ds_sub.add_parser("run", help="Start a Wi-Fi speed test for specific station(s)")
    p_ds_run.add_argument("--stations", nargs="+", required=True, help="Station ID(s) to test")
    p_ds_run.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_ds_run.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_ds_run.set_defaults(func=cmd_device_speedtest)

    p_ds_res = ds_sub.add_parser("results", help="Fetch per-device Wi-Fi speed test results")
    p_ds_res.add_argument("--all", action="store_true", help="Return full history instead of latest only")
    p_ds_res.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_ds_res.set_defaults(func=cmd_device_speedtest)

    p_priv = sub.add_parser("privacy", help="Update Cloud Services & diagnostic opt-ins (gRPC UpdateDataCollection)")
    p_priv.add_argument("--cloud-services", choices=["on", "off"], default=None, help="Google Wifi Cloud Services")
    p_priv.add_argument("--anonymous-stats", choices=["on", "off"], default=None, help="Anonymous usage stats")
    p_priv.add_argument("--nlos-stats", choices=["on", "off"], default=None, help="NLOS / RF diagnostic stats")
    p_priv.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_priv.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_priv.set_defaults(func=cmd_privacy)

    p_lbl = sub.add_parser("labels", help="Create, update, or delete Family Wi-Fi device groups/labels (gRPC)")
    lbl_sub = p_lbl.add_subparsers(dest="label_action", required=True)

    p_lbl_c = lbl_sub.add_parser("create", help="Create a Family Wi-Fi device label")
    p_lbl_c.add_argument("--name", required=True, help="Label name (e.g. Kids)")
    p_lbl_c.add_argument("--stations", nargs="*", default=[], help="Initial station IDs")
    p_lbl_c.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_lbl_c.set_defaults(func=cmd_labels)

    p_lbl_u = lbl_sub.add_parser("update", help="Rename or update members of a Family Wi-Fi label")
    p_lbl_u.add_argument("--id", required=True, help="Station set / label ID")
    p_lbl_u.add_argument("--name", default=None, help="New label name")
    p_lbl_u.add_argument("--stations", nargs="*", default=None, help="Replacement list of station IDs")
    p_lbl_u.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_lbl_u.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_lbl_u.set_defaults(func=cmd_labels)

    p_lbl_d = lbl_sub.add_parser("delete", help="Delete a Family Wi-Fi label")
    p_lbl_d.add_argument("--id", required=True, help="Station set / label ID")
    p_lbl_d.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_lbl_d.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_lbl_d.set_defaults(func=cmd_labels)

    p_ss = sub.add_parser("safe-search", help="Toggle SafeSearch / adult content filtering for labels (gRPC)")
    p_ss.add_argument("--labels", nargs="+", required=True, help="Target Family Wi-Fi label / station-set ID(s)")
    ss_mode = p_ss.add_mutually_exclusive_group(required=True)
    ss_mode.add_argument("--on", action="store_true", help="Enable SafeSearch / adult site blocking")
    ss_mode.add_argument("--off", action="store_true", help="Disable SafeSearch / adult site blocking")
    p_ss.add_argument("--create", action="store_true", help="Use CreateContentFilteringPolicies (first-time policy)")
    p_ss.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_ss.set_defaults(func=cmd_safe_search)

    p_fp = sub.add_parser("family-pause", help="Pause/unpause stations or labels with optional timer (gRPC)")
    fp_mode = p_fp.add_mutually_exclusive_group(required=True)
    fp_mode.add_argument("--on", action="store_true", help="Pause internet access")
    fp_mode.add_argument("--off", action="store_true", help="Resume internet access")
    p_fp.add_argument("--stations", nargs="+", default=None, help="Target station ID(s)")
    p_fp.add_argument("--labels", nargs="+", default=None, help="Target Family Wi-Fi label ID(s)")
    p_fp.add_argument("--minutes", type=int, default=None, help="Optional auto-resume duration in minutes")
    p_fp.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_fp.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_fp.set_defaults(func=cmd_family_pause)

    p_fw = sub.add_parser("firmware", help="Check AP firmware update status or reboot when ready (gRPC)")
    fw_sub = p_fw.add_subparsers(dest="fw_action", required=True)

    p_fw_s = fw_sub.add_parser("status", help="Check if a firmware update is required (ap_version + model_id)")
    p_fw_s.add_argument("--version", required=True, help="AP software version (e.g. 14150.376.32)")
    p_fw_s.add_argument("--model", required=True, help="AP model ID (e.g. BREEZE)")
    p_fw_s.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_fw_s.set_defaults(func=cmd_firmware)

    p_fw_ota = fw_sub.add_parser("ota-status", help="Get group OTA update status (FrontendGroupsService)")
    p_fw_ota.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_fw_ota.set_defaults(func=cmd_firmware)

    p_fw_r = fw_sub.add_parser("reboot-when-ready", help="Reboot network when firmware update is ready")
    p_fw_r.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_fw_r.set_defaults(func=cmd_firmware)

    p_usage = sub.add_parser(
        "usage", help="Fetch 1d/7d/30d historical bandwidth usage (FrontendMetricsService gRPC)"
    )
    p_usage.add_argument("--by-device", action="store_true", help="Break down usage per station")
    p_usage.add_argument("--period", choices=["day", "week", "month"], default=None, help="Filter to one period")
    p_usage.add_argument("--timezone", default="UTC", help="IANA timezone ID (default: UTC)")
    p_usage.add_argument("--series", action="store_true", help="Include timestamped data points")
    p_usage.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_usage.set_defaults(func=cmd_usage)

    p_pauses = sub.add_parser("pauses", help="List currently paused stations (FrontendSchedulingService gRPC)")
    p_pauses.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_pauses.set_defaults(func=cmd_pauses)

    p_mr = sub.add_parser("mesh-results", help="Fetch historical mesh speed test results (gRPC)")
    p_mr.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_mr.set_defaults(func=cmd_mesh_results)

    p_ppn = sub.add_parser("ppn", help="Inspect or manage PPN (VPN) station exclusion rules (gRPC)")
    ppn_sub = p_ppn.add_subparsers(dest="ppn_action", required=True)

    p_ppn_s = ppn_sub.add_parser("status", help="Show PPN status and per-station exclusion rules")
    p_ppn_s.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_ppn_s.set_defaults(func=cmd_ppn)

    p_ppn_ex = ppn_sub.add_parser("exclude", help="Exclude station(s) from PPN")
    p_ppn_ex.add_argument("--stations", nargs="+", required=True, help="Station ID(s) to exclude")
    p_ppn_ex.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_ppn_ex.set_defaults(func=cmd_ppn)

    p_ppn_in = ppn_sub.add_parser("include", help="Remove station(s) from PPN exclusion list")
    p_ppn_in.add_argument("--stations", nargs="+", required=True, help="Station ID(s) to include")
    p_ppn_in.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_ppn_in.set_defaults(func=cmd_ppn)

    p_sched = sub.add_parser("schedule", help="Manage Family Wi-Fi recurring pause schedules (gRPC)")
    sc_sub = p_sched.add_subparsers(dest="sched_action", required=True)

    p_sc_c = sc_sub.add_parser("create", help="Create a recurring pause schedule")
    p_sc_c.add_argument("--labels", nargs="+", required=True, help="Family Wi-Fi label ID(s)")
    p_sc_c.add_argument("--name", required=True, help="Schedule name (e.g. Bedtime)")
    p_sc_c.add_argument("--days", nargs="+", required=True, help="Days (mon tue wed thu fri sat sun)")
    p_sc_c.add_argument("--start", required=True, help="Start time HH:MM (24h)")
    p_sc_c.add_argument("--end", required=True, help="End time HH:MM (24h)")
    p_sc_c.add_argument("--timezone", default="UTC", help="IANA timezone ID (default: UTC)")
    p_sc_c.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_sc_c.set_defaults(func=cmd_schedule)

    p_sc_u = sc_sub.add_parser("update", help="Update an existing recurring pause schedule")
    p_sc_u.add_argument("--id", required=True, help="Schedule policy ID")
    p_sc_u.add_argument("--labels", nargs="+", required=True, help="Family Wi-Fi label ID(s)")
    p_sc_u.add_argument("--name", required=True, help="Schedule name")
    p_sc_u.add_argument("--days", nargs="+", required=True, help="Days (mon tue wed thu fri sat sun)")
    p_sc_u.add_argument("--start", required=True, help="Start time HH:MM (24h)")
    p_sc_u.add_argument("--end", required=True, help="End time HH:MM (24h)")
    p_sc_u.add_argument("--timezone", default="UTC", help="IANA timezone ID (default: UTC)")
    p_sc_u.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_sc_u.set_defaults(func=cmd_schedule)

    p_sc_d = sc_sub.add_parser("delete", help="Delete a recurring pause schedule")
    p_sc_d.add_argument("--id", required=True, help="Schedule policy ID")
    p_sc_d.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_sc_d.set_defaults(func=cmd_schedule)

    p_mc = sub.add_parser(
        "mesh-command",
        help="Send a Home Graph / Matter trait command (MeshInteractionService/SendCommands, homegraph scope)",
    )
    p_mc.add_argument("--structure", required=True, help="Home Graph structure ID")
    p_mc.add_argument("--target-path", required=True, help="Target device/trait command path")
    p_mc.add_argument("--command-type", required=True, help="Protobuf command type URL (without or with type.googleapis.com/)")
    p_mc.add_argument("--payload-base64", default="", help="Optional base64-encoded command payload")
    p_mc.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_mc.set_defaults(func=cmd_mesh_command)

    p_ren = sub.add_parser("rename-device", help="Rename a connected client device (gRPC UpdateStationName)")
    p_ren.add_argument("--station", required=True, help="Target station ID")
    p_ren.add_argument("--name", required=True, help="New friendly device name")
    p_ren.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_ren.set_defaults(func=cmd_rename_device)

    p_br = sub.add_parser(
        "bridge-mode",
        help="Switch a standalone root AP between Bridge Mode and NAT (gRPC UpdateBridgeMode)",
    )
    br_mode = p_br.add_mutually_exclusive_group(required=True)
    br_mode.add_argument("--on", action="store_true", help="Enable Bridge Mode")
    br_mode.add_argument("--off", action="store_true", help="Disable Bridge Mode (standard NAT)")
    p_br.add_argument("--ap", default=None, help="Root AP ID (auto-detected if omitted)")
    p_br.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_br.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_br.set_defaults(func=cmd_bridge_mode)

    p_mu = sub.add_parser("mesh-update", help="Trigger mesh network config update (gRPC UpdateMeshNetwork)")
    p_mu.add_argument("--wait", action="store_true", help="Poll operation until DONE")
    p_mu.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_mu.set_defaults(func=cmd_mesh_update)

    p_ls = sub.add_parser("local-status", help="Read local router /api/v1/status directly over LAN")
    p_ls.add_argument("--ip", default=local.DEFAULT_ROUTER_IP, help=f"Router LAN IP (default: {local.DEFAULT_ROUTER_IP})")
    p_ls.add_argument("--https", action="store_true", help="Use HTTPS port 8443 instead of HTTP port 80")
    p_ls.add_argument("--token", default=None, help="Optional cast-local-authorization-token (implies --https)")
    p_ls.add_argument("--no-redact", action="store_true", help="Do not redact sensitive keys in output")
    p_ls.set_defaults(func=cmd_local_status)

    p_wan = sub.add_parser("wan", help="Configure local router WAN mode via POST /api/v1/wan-configuration")
    wan_sub = p_wan.add_subparsers(dest="wan_action", required=True)

    p_w_dhcp = wan_sub.add_parser("dhcp", help="Set WAN mode to DHCP")
    p_w_dhcp.add_argument("--ip", default=None, help="Router LAN IP (auto-resolved if omitted)")
    p_w_dhcp.add_argument("--token", default=None, help="cast-local-authorization-token (auto-resolved if omitted)")
    p_w_dhcp.add_argument("--dry-run", action="store_true", help="Print redacted request without sending")
    p_w_dhcp.set_defaults(func=cmd_wan)

    p_w_pppoe = wan_sub.add_parser("pppoe", help="Set WAN mode to PPPoE")
    p_w_pppoe.add_argument("--ip", default=None, help="Router LAN IP (auto-resolved if omitted)")
    p_w_pppoe.add_argument("--token", default=None, help="cast-local-authorization-token (auto-resolved if omitted)")
    p_w_pppoe.add_argument("--username", required=True, help="PPPoE username")
    p_w_pppoe.add_argument("--password", default=None, help="PPPoE password (prompts hidden if omitted)")
    p_w_pppoe.add_argument("--dry-run", action="store_true", help="Print redacted request without sending")
    p_w_pppoe.set_defaults(func=cmd_wan)

    p_w_static = wan_sub.add_parser("static", help="Set WAN mode to Static IPv4")
    p_w_static.add_argument("--ip", default=None, help="Router LAN IP (auto-resolved if omitted)")
    p_w_static.add_argument("--token", default=None, help="cast-local-authorization-token (auto-resolved if omitted)")
    p_w_static.add_argument("--wan-ip", required=True, help="Static WAN IPv4 address")
    p_w_static.add_argument("--netmask", required=True, help="Static WAN IPv4 netmask")
    p_w_static.add_argument("--gateway", required=True, help="Static WAN gateway IPv4 address")
    p_w_static.add_argument("--dry-run", action="store_true", help="Print redacted request without sending")
    p_w_static.set_defaults(func=cmd_wan)

    p_ui = sub.add_parser("ui", help="Launch the local FastAPI web dashboard (requires gwifi[web])")
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787)")
    p_ui.add_argument("--demo", action="store_true", help="Run with placeholder demo data")
    p_ui.add_argument("--token", default=None, help="Optional X-GWIFI-Token header required on API calls")
    p_ui.add_argument("--no-browser", action="store_true", help="Do not open a browser window automatically")
    p_ui.set_defaults(func=cmd_ui)

    p_desk = sub.add_parser("desktop", help="Launch the standalone desktop window (requires gwifi[desktop])")
    p_desk.add_argument("--demo", action="store_true", help="Run with placeholder demo data")
    p_desk.add_argument("--check", action="store_true", help="Boot local backend, verify /api/health, and exit")
    p_desk.add_argument("--check-file", type=Path, default=None, help="Write /api/health JSON to file and exit")
    p_desk.set_defaults(func=cmd_desktop)

    p_mcp = sub.add_parser("mcp", help="Run the gwifi MCP server for AI assistants (requires gwifi[mcp])")
    p_mcp.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="MCP transport protocol (default: stdio)",
    )
    p_mcp.set_defaults(func=cmd_mcp)

    # --- v1.0.0: IaC, Observability, Doctor, DNS Watchdog, Schema Diff ---

    p_exp = sub.add_parser("export", help="Export declarative secret-free router config to YAML/JSON")
    p_exp.add_argument("-o", "--output", type=Path, default=None, help="Output file path (prints to stdout if omitted)")
    p_exp.add_argument("--format", choices=["yaml", "json"], default="yaml", help="Output format (default: yaml)")
    p_exp.add_argument("--no-metadata", action="store_true", help="Omit export timestamp and version metadata")
    p_exp.set_defaults(func=cmd_export)

    p_plan = sub.add_parser("plan", help="Diff desired network.yaml against live Google Wifi state")
    p_plan.add_argument("-f", "--file", type=Path, required=True, help="Path to desired YAML/JSON config file")
    p_plan.add_argument("--prune", action="store_true", help="Show deletions for unmanaged list items")
    p_plan.add_argument("--exit-code", action="store_true", help="Return exit code 2 when drift is detected")
    p_plan.add_argument("--json", action="store_true", help="Output raw plan JSON")
    p_plan.set_defaults(func=cmd_plan)

    p_apply = sub.add_parser("apply", help="Apply a declarative network.yaml config in dependency order")
    p_apply.add_argument("-f", "--file", type=Path, required=True, help="Path to desired YAML/JSON config file")
    p_apply.add_argument("--prune", action="store_true", help="Delete unmanaged list items")
    p_apply.add_argument("--dry-run", action="store_true", help="Preview payloads without modifying the router")
    p_apply.add_argument("--wait", action="store_true", help="Wait for async operations to complete")
    p_apply.add_argument("--yes", "-y", action="store_true", help="Skip confirmation prompt")
    p_apply.add_argument("--json", action="store_true", help="Output JSON result")
    p_apply.set_defaults(func=cmd_apply)

    p_prom = sub.add_parser("exporter", help="Run Prometheus /metrics HTTP exporter")
    p_prom.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_prom.add_argument("--port", type=int, default=9876, help="Bind port (default: 9876)")
    p_prom.add_argument("--interval", type=float, default=30.0, help="Background poll interval seconds (min: 10)")
    p_prom.add_argument("--demo", action="store_true", help="Serve synthetic demo metrics")
    p_prom.set_defaults(func=cmd_exporter)

    p_watch = sub.add_parser("watch", help="Watch Google Wifi events and send webhook alerts")
    p_watch.add_argument("--webhook", default="", help="Webhook URL (Discord/Slack/ntfy/generic)")
    p_watch.add_argument("--format", choices=["generic", "discord", "slack", "ntfy"], default="generic", help="Webhook format")
    p_watch.add_argument("--interval", type=float, default=60.0, help="Poll interval seconds (min: 15)")
    p_watch.add_argument("--mesh-min-mbps", type=float, default=80.0, help="Alert threshold for leaf mesh speed")
    p_watch.add_argument("--state-file", type=Path, default=watch.DEFAULT_WATCH_STATE_PATH, help="Baseline state JSON path")
    p_watch.add_argument("--once", action="store_true", help="Poll once and exit")
    p_watch.add_argument("--dry-run", action="store_true", help="Do not persist state or POST webhooks")
    p_watch.add_argument("--demo", action="store_true", help="Use synthetic demo data")
    p_watch.set_defaults(func=cmd_watch)

    p_doc = sub.add_parser("doctor", help="Run deterministic Google Wifi health and security audit")
    p_doc.add_argument("--offline", action="store_true", help="Skip local router and UDP DNS latency probes")
    p_doc.add_argument("--fix", action="store_true", help="List recommended fix commands for warnings/errors")
    p_doc.add_argument("--json", action="store_true", help="Output structured JSON report")
    p_doc.add_argument("--demo", action="store_true", help="Run audit on synthetic demo data")
    p_doc.set_defaults(func=cmd_doctor)

    p_dw = sub.add_parser("dns-watchdog", help="Monitor local DNS (Pi-hole/AdGuard) with automatic failover")
    p_dw.add_argument("--primary", nargs="+", required=True, help="Primary DNS IPv4 server(s) to probe")
    p_dw.add_argument("--fallback", nargs="+", default=["1.1.1.1", "1.0.0.1"], help="Fallback DNS IPv4 server(s)")
    p_dw.add_argument("--probe-domain", default="google.com", help="Domain to query over UDP/53")
    p_dw.add_argument("--interval", type=float, default=30.0, help="Probe interval seconds (min: 5)")
    p_dw.add_argument("--fail-threshold", type=int, default=3, help="Consecutive failures before failover")
    p_dw.add_argument("--recover-threshold", type=int, default=3, help="Consecutive successes before recovery")
    p_dw.add_argument("--state-file", type=Path, default=dns_watchdog.DEFAULT_DNS_WATCHDOG_STATE_PATH, help="State file path")
    p_dw.add_argument("--webhook", default="", help="Optional webhook URL on failover/recovery")
    p_dw.add_argument("--webhook-format", choices=["generic", "discord", "slack", "ntfy"], default="generic")
    p_dw.add_argument("--once", action="store_true", help="Run a single probe iteration and exit")
    p_dw.add_argument("--dry-run", action="store_true", help="Never modify router DNS or persist state")
    p_dw.set_defaults(func=cmd_dns_watchdog)

    p_sd = sub.add_parser("schema-diff", help="Diff two APK schema snapshots and verify RPC contract")
    p_sd.add_argument("old", type=Path, help="Baseline schema extraction JSON")
    p_sd.add_argument("new", type=Path, help="New schema extraction JSON")
    p_sd.add_argument("--contract", type=Path, default=schema_diff.DEFAULT_CONTRACT_PATH, help="RPC contract JSON path")
    p_sd.add_argument("--format", choices=["md", "json"], default="md", help="Output format (default: md)")
    p_sd.add_argument("--fail-on-breaking", action="store_true", help="Exit 2 when breaking changes are detected")
    p_sd.set_defaults(func=cmd_schema_diff)

    # --- Home Graph User Preferences (UsersService/{Get,Set}UserPreferences) ---

    p_prefs = sub.add_parser(
        "prefs",
        help="Read or update Home Graph Wi-Fi user preferences (QoS, Labs, Channel, Notifications, ISP Access, AFC)",
    )
    prefs_sub = p_prefs.add_subparsers(dest="prefs_action", required=True)

    p_pg = prefs_sub.add_parser("get", help="Read Home Graph preference tree(s) (read-only)")
    p_pg.add_argument(
        "selector",
        nargs="?",
        default="all",
        help="Selector alias (qos, labs, channel, notifications, isp-access, afc, all) or integer bcla ID",
    )
    p_pg.add_argument("--json", action="store_true", help="Output JSON")
    p_pg.add_argument("--raw", action="store_true", help="Do not redact output JSON")
    p_pg.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_pg.set_defaults(func=cmd_prefs)

    p_ps = prefs_sub.add_parser("set", help="Set a Home Graph preference toggle (UsersService/SetUserPreferences)")
    p_ps.add_argument("--selector", required=True, help="Selector alias or integer bcla ID")
    p_ps.add_argument("--category", required=True, help="Category alias or integer bckz ID")
    ps_mode = p_ps.add_mutually_exclusive_group(required=True)
    ps_mode.add_argument("--on", action="store_true", help="Enable preference")
    ps_mode.add_argument("--off", action="store_true", help="Disable preference")
    p_ps.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_ps.set_defaults(func=cmd_prefs)

    p_qos = sub.add_parser("qos", help="Inspect or toggle Preferred Activities QoS (Video Conferencing, Gaming, VoIP)")
    p_qos.add_argument("--video-conferencing", choices=["on", "off"], default=None)
    p_qos.add_argument("--gaming", choices=["on", "off"], default=None)
    p_qos.add_argument("--voip", choices=["on", "off"], default=None)
    p_qos.add_argument("--json", action="store_true", help="Output JSON")
    p_qos.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_qos.set_defaults(func=cmd_qos)

    p_notif = sub.add_parser("notifications", help="Inspect or toggle Google Wifi push notification preferences")
    p_notif.add_argument("--new-device", choices=["on", "off"], default=None)
    p_notif.add_argument("--guest-new-device", choices=["on", "off"], default=None)
    p_notif.add_argument("--psk-mismatch", choices=["on", "off"], default=None)
    p_notif.add_argument("--offline", choices=["on", "off"], default=None)
    p_notif.add_argument("--json", action="store_true", help="Output JSON")
    p_notif.add_argument("--dry-run", action="store_true", help="Print gRPC payload without sending")
    p_notif.set_defaults(func=cmd_notifications)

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
