"""Deterministic network health auditor (`gwifi doctor`) with 1-click fix plans."""

from __future__ import annotations

import ipaddress
import random
import socket
import struct
import time
from typing import Any

from . import local, settings
from .client import GoogleWifiClient
from .web import demo as demo_data

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_IPV6_ULA_NET = ipaddress.ip_network("fc00::/7")


def is_private_or_cgnat(ip: str) -> tuple[bool, str]:
    """Return (True, reason) if an IPv4/IPv6 WAN address indicates Double NAT or CGNAT."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False, ""
    if addr.version == 4:
        if addr in _CGNAT_NET:
            return True, "Carrier-Grade NAT (100.64.0.0/10)"
        if any(addr in net for net in _RFC1918_NETS):
            return True, "Private RFC1918 WAN address (Double NAT)"
        return False, ""
    if addr in _IPV6_ULA_NET:
        return True, "Unique Local IPv6 address (fc00::/7)"
    return False, ""


def _build_dns_query(domain: str, txid: int) -> bytes:
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.strip(".").split(".") if part)
    return header + labels + b"\x00" + struct.pack(">HH", 1, 1)


def probe_dns_udp(server_ip: str, domain: str = "google.com", timeout: float = 2.0) -> dict[str, Any]:
    """Send a single RFC1035 UDP DNS A-record query and measure round-trip latency."""
    txid = random.randint(0, 0xFFFF)
    query = _build_dns_query(domain, txid)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.perf_counter()
    try:
        sock.sendto(query, (str(server_ip).strip(), 53))
        data, _ = sock.recvfrom(512)
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        if len(data) < 4:
            return {"server": server_ip, "ok": False, "latency_ms": latency_ms, "rcode": None, "error": "Short DNS reply"}
        resp_txid, flags = struct.unpack(">HH", data[:4])
        rcode = flags & 0x000F
        if resp_txid != txid:
            return {"server": server_ip, "ok": False, "latency_ms": latency_ms, "rcode": rcode, "error": "Transaction ID mismatch"}
        return {
            "server": server_ip,
            "ok": rcode == 0,
            "latency_ms": latency_ms,
            "rcode": rcode,
            "error": None if rcode == 0 else f"DNS RCODE {rcode}",
        }
    except Exception as exc:
        return {"server": server_ip, "ok": False, "latency_ms": None, "rcode": None, "error": str(exc)}
    finally:
        sock.close()


def _make_check(
    check_id: str,
    category: str,
    title: str,
    severity: str,
    summary: str,
    recommendation: str = "",
    fix_action: dict[str, Any] | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": check_id,
        "category": category,
        "title": title,
        "severity": severity,
        "summary": summary,
        "recommendation": recommendation,
    }
    if fix_action:
        item["fix_action"] = fix_action
    return item


def run_doctor(
    group: dict[str, Any],
    status: dict[str, Any],
    stations: list[dict[str, Any]],
    *,
    local_status: dict[str, Any] | None = None,
    mesh_results: dict[str, Any] | None = None,
    ota_status: dict[str, Any] | None = None,
    dns_probes: dict[str, dict[str, Any]] | None = None,
    run_probes: bool = False,
) -> dict[str, Any]:
    """Run deterministic Google Wifi health checks and return score, grade, and fix actions."""
    checks: list[dict[str, Any]] = []
    gs = group.get("groupSettings") or {}
    wan_cfg = gs.get("wanSettings") or {}
    lan_cfg = gs.get("lanSettings") or {}
    dns_cfg = wan_cfg.get("dnsConfig") or gs.get("dnsSettings") or {}

    # 1. WAN Online
    wan_raw = status.get("wanConnectionStatus")
    wan_online = ("ONLINE" in wan_raw.upper()) if isinstance(wan_raw, str) else bool((wan_raw or {}).get("online"))
    if wan_online:
        checks.append(_make_check("wan_online", "connectivity", "Internet (WAN)", "pass", "Primary WAN connection is online."))
    else:
        checks.append(
            _make_check(
                "wan_online",
                "connectivity",
                "Internet (WAN)",
                "crit",
                "Primary WAN connection reports offline.",
                "Verify modem link/power or reboot the primary router.",
                {"label": "Reboot network", "endpoint": "/api/actions/reboot", "payload": {}, "cli": "gwifi reboot"},
            )
        )

    # 2. Double NAT / CGNAT
    wan_ip = str(((local_status or {}).get("wan") or {}).get("localIpAddress") or "").strip()
    if wan_ip:
        flagged, reason = is_private_or_cgnat(wan_ip)
        if flagged:
            checks.append(
                _make_check(
                    "double_nat",
                    "connectivity",
                    "Double NAT / CGNAT",
                    "warn",
                    f"WAN interface has {wan_ip} ({reason}).",
                    "Put your ISP modem/gateway into bridge or IP passthrough mode if you need inbound port forwarding.",
                )
            )
        else:
            checks.append(_make_check("double_nat", "connectivity", "Double NAT / CGNAT", "pass", f"Public WAN IP detected ({wan_ip})."))
    else:
        checks.append(
            _make_check(
                "double_nat",
                "connectivity",
                "Double NAT / CGNAT",
                "info",
                "Local router WAN IP unavailable (LAN unreachable or skipped).",
            )
        )

    # 3. DNS Health & Latency
    dns_mode = str(dns_cfg.get("dnsMode") or "AUTO").upper()
    servers = [str(s) for s in (dns_cfg.get("servers") or dns_cfg.get("ipv4Servers") or []) if s]
    probes = dict(dns_probes or {})
    if run_probes:
        targets = list(dict.fromkeys(servers + ["1.1.1.1", "8.8.8.8"]))
        for srv in targets:
            if srv not in probes and ":" not in srv:
                probes[srv] = probe_dns_udp(srv)

    if "CUSTOM" in dns_mode and servers:
        failing = [s for s in servers if s in probes and not probes[s].get("ok")]
        slow = [s for s in servers if s in probes and probes[s].get("ok") and float(probes[s].get("latency_ms") or 0) > 60.0]
        if failing:
            checks.append(
                _make_check(
                    "dns_health",
                    "dns",
                    "DNS Servers",
                    "crit",
                    f"Custom DNS server(s) unreachable: {', '.join(failing)}.",
                    "Restore your local DNS server or switch temporarily to Cloudflare 1.1.1.1 / 1.0.0.1.",
                    {
                        "label": "Fail over to 1.1.1.1",
                        "endpoint": "/api/actions/dns",
                        "payload": {"mode": "custom", "ipv4_servers": ["1.1.1.1", "1.0.0.1"]},
                        "cli": "gwifi dns --mode custom --servers 1.1.1.1 1.0.0.1 --wait",
                    },
                )
            )
        elif slow:
            checks.append(
                _make_check(
                    "dns_health",
                    "dns",
                    "DNS Servers",
                    "warn",
                    f"Custom DNS server(s) responding slowly (>60 ms): {', '.join(slow)}.",
                    "Consider benchmarking local resolver upstream or switching to 1.1.1.1 / 1.0.0.1.",
                )
            )
        else:
            lat_info = ", ".join(
                f"{s} ({probes[s]['latency_ms']} ms)" if s in probes and probes[s].get("latency_ms") is not None else s
                for s in servers
            )
            checks.append(_make_check("dns_health", "dns", "DNS Servers", "pass", f"Custom DNS configured: {lat_info}."))
    else:
        checks.append(
            _make_check(
                "dns_health",
                "dns",
                "DNS Servers",
                "info",
                f"Using {dns_mode.title()} (ISP/Google) DNS.",
                "Setting fast custom DNS (e.g. 1.1.1.1 / 1.0.0.1 or AdGuard/Pi-hole) can improve lookup latency and filtering.",
                {
                    "label": "Use 1.1.1.1 / 1.0.0.1",
                    "endpoint": "/api/actions/dns",
                    "payload": {"mode": "custom", "ipv4_servers": ["1.1.1.1", "1.0.0.1"]},
                    "cli": "gwifi dns --mode custom --servers 1.1.1.1 1.0.0.1 --wait",
                },
            )
        )

    # 4. Mesh Backhaul Speeds
    latest_mesh: dict[str, float] = {}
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
                latest_mesh[cid] = float(mbps)

    if latest_mesh:
        min_mbps = min(latest_mesh.values())
        if min_mbps < 50.0:
            checks.append(
                _make_check(
                    "mesh_backhaul",
                    "mesh",
                    "Mesh Backhaul",
                    "crit",
                    f"Weak mesh backhaul detected (lowest: {min_mbps:.1f} Mbps).",
                    "Move the leaf point closer to the primary router or wire it via Ethernet backhaul.",
                )
            )
        elif min_mbps < 100.0:
            checks.append(
                _make_check(
                    "mesh_backhaul",
                    "mesh",
                    "Mesh Backhaul",
                    "warn",
                    f"Moderate mesh backhaul (lowest: {min_mbps:.1f} Mbps).",
                    "Consider repositioning mesh points for stronger 5 GHz link quality.",
                )
            )
        else:
            checks.append(_make_check("mesh_backhaul", "mesh", "Mesh Backhaul", "pass", f"Strong mesh backhaul (lowest: {min_mbps:.1f} Mbps)."))
    else:
        checks.append(
            _make_check(
                "mesh_backhaul",
                "mesh",
                "Mesh Backhaul",
                "info",
                "No recent mesh backhaul speed test results found.",
                "Run `gwifi meshtest --grpc --wait` to measure inter-point throughput.",
            )
        )

    # 5. Security Posture (UPnP & WPA3)
    if wan_cfg.get("upnpEnabled"):
        checks.append(
            _make_check(
                "security_upnp",
                "security",
                "UPnP Exposure",
                "warn",
                "UPnP is enabled — any LAN device can open inbound router ports automatically.",
                "Disable UPnP and use explicit port forwards unless needed by gaming consoles.",
                {
                    "label": "Disable UPnP",
                    "endpoint": "/api/actions/toggle",
                    "payload": {"setting": "upnp", "enabled": False},
                    "cli": "gwifi upnp --off --wait",
                },
            )
        )
    else:
        checks.append(_make_check("security_upnp", "security", "UPnP Exposure", "pass", "UPnP is disabled."))

    if (gs.get("wpa3Settings") or {}).get("enabled"):
        checks.append(_make_check("security_wpa3", "security", "WPA3 Security", "pass", "WPA3 transition mode is enabled."))
    else:
        checks.append(
            _make_check(
                "security_wpa3",
                "security",
                "WPA3 Security",
                "warn",
                "WPA3 is currently disabled.",
                "Enable WPA3 for stronger Wi-Fi encryption (compatible with most modern devices).",
                {
                    "label": "Enable WPA3",
                    "endpoint": "/api/actions/toggle",
                    "payload": {"setting": "wpa3", "enabled": True},
                    "cli": "gwifi wpa3 --on",
                },
            )
        )

    # 6. Port Forward Hygiene
    static_map = {
        str(m.get("stationId")): str(m.get("ipAddress"))
        for m in (lan_cfg.get("staticIpMappings") or gs.get("staticIpAssignments") or [])
        if m.get("stationId") and m.get("ipAddress")
    }
    reserved_ips = set(static_map.values())
    station_ids = {str(s.get("id")) for s in stations if s.get("id")}
    pfs = list(lan_cfg.get("portForwardingMappings") or gs.get("portForwardingMappings") or [])
    unreserved = [
        pf for pf in pfs if pf.get("ipAddress") and str(pf.get("ipAddress")) not in reserved_ips
    ]
    orphaned = [
        pf for pf in pfs if pf.get("stationId") and str(pf.get("stationId")) not in station_ids
    ]
    if orphaned:
        checks.append(
            _make_check(
                "port_forwards_hygiene",
                "security",
                "Port Forward Hygiene",
                "warn",
                f"{len(orphaned)} port forward(s) reference an unknown/removed station.",
                "Review and prune stale port forwards using `gwifi export` / `gwifi plan --prune`.",
            )
        )
    elif unreserved:
        checks.append(
            _make_check(
                "port_forwards_hygiene",
                "security",
                "Port Forward Hygiene",
                "warn",
                f"{len(unreserved)} IPv4 port forward(s) point to dynamic (unreserved) IPs.",
                "Assign static DHCP reservations so forwarded ports do not break after lease renewals.",
            )
        )
    else:
        checks.append(
            _make_check(
                "port_forwards_hygiene",
                "security",
                "Port Forward Hygiene",
                "pass",
                f"{len(pfs)} port forward rule(s) checked — all clean." if pfs else "No active port forwards.",
            )
        )

    # 7. AP Availability, Firmware Consistency, and 2.4 GHz Crowding
    aps = group.get("accessPoints") or []
    reports = status.get("apStatuses") or []
    if not isinstance(aps, list):
        aps = []
    if not isinstance(reports, list):
        reports = []

    def point_id(item: Any, key: str) -> str:
        value = item.get(key) if isinstance(item, dict) else None
        return value if isinstance(value, str) and value.strip() else ""

    point_ids = {point_id(ap, "id") for ap in aps}
    online, offline_aps = set(), set()
    for report in reports:
        aid = point_id(report, "apId")
        if not aid or aid not in point_ids:
            continue
        state = str(report.get("apState") or "").upper()
        if state in {"AP_OFFLINE", "OFFLINE"}:
            offline_aps.add(aid)
        elif state in {"AP_ONLINE", "ONLINE"}:
            online.add(aid)

    # Only one positive report per configured point can establish mesh health.
    complete = bool(aps) and len(online) == len(reports) == len(aps)
    versions = [
        point_id(ap.get("accessPointProperties"), "firmwareVersion")
        for ap in aps if isinstance(ap, dict)
    ]
    fws = set(versions) - {""}

    if offline_aps:
        checks.append(
            _make_check(
                "ap_health",
                "mesh",
                "Access Point Health",
                "crit",
                f"{len(offline_aps)} mesh access point(s) offline.",
                "Check power and placement of offline point(s).",
            )
        )
    elif not complete:
        checks.append(
            _make_check(
                "ap_health",
                "mesh",
                "Access Point Health",
                "warn",
                "Mesh inventory or status is incomplete or ambiguous.",
                "Check the access points in Google Home before assuming they are online.",
            )
        )
    elif len(fws) > 1:
        checks.append(
            _make_check(
                "ap_health",
                "mesh",
                "Access Point Firmware",
                "warn",
                f"Mismatched firmware versions across mesh points: {', '.join(sorted(fws))}.",
                "Wait for rollout or check OTA status with `gwifi firmware ota-status`.",
            )
        )
    elif ota_status and str(ota_status.get("status", "")).upper() not in ("", "NOT_REQUIRED", "UP_TO_DATE"):
        checks.append(
            _make_check(
                "ap_health",
                "mesh",
                "Access Point Firmware",
                "info",
                f"Firmware update status: {ota_status.get('title') or ota_status.get('status')}.",
            )
        )
    else:
        suffix = " with consistent firmware" if all(versions) else ""
        checks.append(_make_check("ap_health", "mesh", "Access Point Health", "pass", f"All {len(aps)} mesh point(s) online{suffix}."))

    wireless = [s for s in stations if s.get("connected") and "ETHERNET" not in str(s.get("wirelessBand") or "").upper()]
    on_24 = [s for s in wireless if "2" in str(s.get("wirelessBand") or "")]
    if len(wireless) >= 4 and (len(on_24) / len(wireless)) > 0.5:
        checks.append(
            _make_check(
                "band_distribution",
                "wifi",
                "2.4 GHz Band Crowding",
                "warn",
                f"{len(on_24)} of {len(wireless)} active wireless devices are on 2.4 GHz.",
                "Check mesh point placement so dual-band clients roam cleanly onto 5 GHz / 6 GHz.",
            )
        )
    else:
        checks.append(
            _make_check(
                "band_distribution",
                "wifi",
                "Wireless Band Balance",
                "pass",
                f"{len(on_24)} of {len(wireless)} active wireless device(s) on 2.4 GHz.",
            )
        )

    penalties = {"crit": 25, "warn": 10, "info": 3, "pass": 0}
    score = max(0, min(100, 100 - sum(penalties.get(c["severity"], 0) for c in checks)))
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    counts = {sev: sum(1 for c in checks if c["severity"] == sev) for sev in ("pass", "info", "warn", "crit")}

    return {
        "score": score,
        "grade": grade,
        "counts": counts,
        "checks": checks,
        "dns_probes": probes,
    }


def run_doctor_live(
    client: GoogleWifiClient | None,
    group_id: str,
    *,
    offline: bool = False,
    demo: bool = False,
) -> dict[str, Any]:
    """Fetch live (or demo) router state and execute `run_doctor`."""
    if demo or client is None:
        raw = demo_data.get_demo_snapshot()
        return run_doctor(
            raw["groups"]["groups"][0],
            raw["status"],
            raw["stations"],
            local_status=raw["local_status"],
            mesh_results=demo_data.get_demo_mesh_results(),
            ota_status={"status": "NOT_REQUIRED", "title": "Up to date"},
            run_probes=False,
        )

    groups = client.get_groups().get("groups", [])
    grp = next((g for g in groups if g.get("id") == group_id), None)
    if not grp:
        raise ValueError(f"Group {group_id} not found.")
    status = client.get_status(group_id)
    stations = client.get_stations(group_id).get("stations", [])

    local_info: dict[str, Any] | None = None
    if not offline:
        try:
            lan_ip = ((grp.get("groupSettings") or {}).get("lanSettings") or {}).get("ipAddress") or local.DEFAULT_ROUTER_IP
            local_info = local.get_local_status(str(lan_ip), timeout=3, redact=True)
        except Exception:
            local_info = None

    try:
        mesh_res = settings.get_mesh_speedtest_results_grpc(client, group_id)
    except Exception:
        mesh_res = None
    try:
        ota = settings.get_group_ota_status(client, group_id)
    except Exception:
        ota = None

    return run_doctor(
        grp,
        status,
        stations,
        local_status=local_info,
        mesh_results=mesh_res,
        ota_status=ota,
        run_probes=not offline,
    )
