"""Declarative IaC backup, restore, and drift detection for Google Wifi / Nest Wifi."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import yaml

from . import __version__, settings
from .client import GoogleWifiClient, redact_sensitive

SCHEMA_VERSION = 1
MANAGED_SECTIONS = (
    "lan",
    "static_ips",
    "port_forwards",
    "dns",
    "features",
    "guest_wifi",
    "privacy",
    "labels",
)
_SECTION_ORDER = {name: idx for idx, name in enumerate(MANAGED_SECTIONS)}


@dataclass
class PlanChange:
    op: Literal["create", "update", "delete"]
    section: str
    resource: str
    before: Any = None
    after: Any = None
    destructive: bool = False
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": self.op,
            "section": self.section,
            "resource": self.resource,
            "before": self.before,
            "after": self.after,
            "destructive": self.destructive,
            "meta": self.meta,
        }


def _norm_dns_mode(raw: Any) -> str:
    text = str(raw or "").upper()
    if "CUSTOM" in text:
        return "custom"
    if "ISP" in text:
        return "isp"
    return "auto"


def _norm_proto(raw: Any) -> str:
    text = str(raw or "tcp").upper()
    if "BOTH" in text or "TCP_UDP" in text or (text == "TCP+UDP"):
        return "both"
    if "UDP" in text:
        return "udp"
    return "tcp"


def _extract_dns(gs: dict[str, Any]) -> dict[str, Any] | None:
    wan_cfg = gs.get("wanSettings") or {}
    dns_cfg = wan_cfg.get("dnsConfig") or gs.get("dnsSettings") or {}
    if not dns_cfg:
        return None
    mode = _norm_dns_mode(dns_cfg.get("dnsMode") or dns_cfg.get("mode"))
    ipv4 = [str(x).strip() for x in (dns_cfg.get("servers") or dns_cfg.get("ipv4Servers") or []) if str(x).strip()]
    ipv6 = [str(x).strip() for x in (dns_cfg.get("ipv6Servers") or []) if str(x).strip()]
    if mode != "custom":
        ipv4 = []
        ipv6 = []
    return {
        "mode": mode,
        "ipv4_servers": ipv4,
        "ipv6_servers": ipv6,
    }


def _extract_features(gs: dict[str, Any]) -> dict[str, Any]:
    wan_cfg = gs.get("wanSettings") or {}
    features: dict[str, Any] = {
        "ipv6": bool(wan_cfg.get("ipv6Enabled", False)),
        "upnp": bool(wan_cfg.get("upnpEnabled", False)),
        "wpa3": bool((gs.get("wpa3Settings") or {}).get("enabled", False)),
    }
    spectrum = gs.get("spectrumSettings") or gs.get("spectrumConfig")
    if isinstance(spectrum, dict) and "enable160Mhz" in spectrum:
        features["bandwidth_160mhz"] = bool(spectrum.get("enable160Mhz"))
    elif isinstance(spectrum, dict) and "bandwidth160MhzEnabled" in spectrum:
        features["bandwidth_160mhz"] = bool(spectrum.get("bandwidth160MhzEnabled"))
    return features


def _extract_lan(gs: dict[str, Any]) -> dict[str, Any] | None:
    lan_cfg = gs.get("lanSettings") or {}
    ip_addr = lan_cfg.get("ipAddress")
    netmask = lan_cfg.get("netmask")
    begin = lan_cfg.get("dhcpPoolBegin")
    end = lan_cfg.get("dhcpPoolEnd")
    if not all([ip_addr, netmask, begin, end]):
        return None
    return {
        "ip_address": str(ip_addr),
        "netmask": str(netmask),
        "dhcp_pool_begin": str(begin),
        "dhcp_pool_end": str(end),
    }


def _extract_guest_wifi(gs: dict[str, Any]) -> dict[str, Any] | None:
    guest = gs.get("guestWirelessSettings")
    if not isinstance(guest, dict):
        return None
    return {
        "enabled": bool(guest.get("enabled", False)),
        "ssid": str(guest.get("guestSsid") or guest.get("ssid") or ""),
    }


def _extract_privacy(gs: dict[str, Any]) -> dict[str, Any] | None:
    dc = (gs.get("otherSettings") or {}).get("dataCollectionSettings")
    if not isinstance(dc, dict):
        return None
    out: dict[str, Any] = {}
    if "backgroundDataCollectionOptIn" in dc:
        out["cloud_services"] = bool(dc["backgroundDataCollectionOptIn"])
    if "anonymousStatsOptIn" in dc:
        out["anonymous_stats"] = bool(dc["anonymousStatsOptIn"])
    if "nlosStatsOptIn" in dc:
        out["nlos_stats"] = bool(dc["nlosStatsOptIn"])
    return out or None


def _extract_static_ips(gs: dict[str, Any], station_names: dict[str, str]) -> list[dict[str, Any]]:
    lan_cfg = gs.get("lanSettings") or {}
    mappings = lan_cfg.get("staticIpMappings") or gs.get("staticIpAssignments") or []
    out: list[dict[str, Any]] = []
    for item in mappings:
        sid = str(item.get("stationId") or "").strip()
        ip_addr = str(item.get("ipAddress") or "").strip()
        if not sid or not ip_addr:
            continue
        entry: dict[str, Any] = {"station_id": sid, "ip_address": ip_addr}
        fname = station_names.get(sid)
        if fname:
            entry["friendly_name"] = fname
        out.append(entry)
    return sorted(out, key=lambda x: (x["ip_address"], x["station_id"]))


def _extract_port_forwards(gs: dict[str, Any], station_ips: dict[str, str]) -> list[dict[str, Any]]:
    lan_cfg = gs.get("lanSettings") or {}
    raw_items: list[tuple[dict[str, Any], bool]] = []
    for item in (lan_cfg.get("portForwardingMappings") or gs.get("portForwardingMappings") or []):
        raw_items.append((item, False))
    for item in (lan_cfg.get("exposedPorts") or gs.get("exposedPorts") or []):
        raw_items.append((item, True))

    out: list[dict[str, Any]] = []
    for item, default_ipv6 in raw_items:
        sid = str(item.get("stationId") or "").strip()
        ip_addr = str(item.get("ipAddress") or station_ips.get(sid, "")).strip()
        is_ipv6 = bool(item.get("ipv6", default_ipv6))
        wan_start = int(item.get("wanStartPort") or item.get("startPort") or 0)
        wan_end = int(item.get("wanEndPort") or item.get("endPort") or wan_start)
        lan_start = int(item.get("lanStartPort") or item.get("internalPort") or (0 if is_ipv6 else wan_start))
        proto = _norm_proto(item.get("protocol") or "tcp")
        if wan_start <= 0:
            continue
        out.append(
            {
                "station_id": sid,
                "ip_address": ip_addr,
                "wan_start": wan_start,
                "wan_end": wan_end,
                "lan_start": lan_start,
                "protocol": proto,
                "ipv6": is_ipv6,
            }
        )
    return sorted(out, key=lambda x: (x["ipv6"], x["protocol"], x["wan_start"], x["wan_end"], x["station_id"] or x["ip_address"]))


def _extract_labels(gs: dict[str, Any]) -> list[dict[str, Any]]:
    sets = (gs.get("familyHubSettings") or {}).get("stationSets") or []
    out: list[dict[str, Any]] = []
    for item in sets:
        lid = str(item.get("id") or "").strip()
        name = str(item.get("name") or "").strip()
        if not name and not lid:
            continue
        member_ids = sorted(
            {
                str(m.get("stationId") if isinstance(m, dict) else m).strip()
                for m in (item.get("members") or item.get("stationIds") or [])
                if str(m.get("stationId") if isinstance(m, dict) else m).strip()
            }
        )
        out.append({"id": lid, "name": name, "station_ids": member_ids})
    return sorted(out, key=lambda x: (x["name"].lower(), x["id"]))


def export_group_state(
    group: dict[str, Any],
    stations: list[dict[str, Any]],
    *,
    include_metadata: bool = True,
    group_id: str | None = None,
) -> dict[str, Any]:
    """Build a normalized, secret-free declarative state dict from a Foyer group + stations."""
    gs = group.get("groupSettings") or {}
    station_names = {
        str(s.get("id")): str(s.get("friendlyName") or s.get("curatedOuiName") or "")
        for s in stations
        if s.get("id")
    }
    station_ips = {
        str(s.get("id")): str(s.get("ipAddress") or "")
        for s in stations
        if s.get("id") and s.get("ipAddress")
    }

    state: dict[str, Any] = {"schema_version": SCHEMA_VERSION}
    if include_metadata:
        state["metadata"] = {
            "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "gwifi_version": __version__,
            "group_id": str(group_id or group.get("id") or ""),
        }

    dns = _extract_dns(gs)
    if dns is not None:
        state["dns"] = dns
    state["features"] = _extract_features(gs)
    lan = _extract_lan(gs)
    if lan is not None:
        state["lan"] = lan
    guest = _extract_guest_wifi(gs)
    if guest is not None:
        state["guest_wifi"] = guest
    privacy = _extract_privacy(gs)
    if privacy is not None:
        state["privacy"] = privacy
    state["static_ips"] = _extract_static_ips(gs, station_names)
    state["port_forwards"] = _extract_port_forwards(gs, station_ips)
    state["labels"] = _extract_labels(gs)
    return state


def export_state(
    client: GoogleWifiClient,
    group_id: str,
    *,
    include_metadata: bool = True,
    include_prefs: bool = False,
) -> dict[str, Any]:
    """Fetch live group + station data (and optional Home Graph preferences) as declarative state."""
    groups = client.get_groups().get("groups", [])
    target = next((g for g in groups if g.get("id") == group_id), None)
    if not target:
        raise ValueError(f"Group {group_id} not found.")
    stations = client.get_stations(group_id).get("stations", [])
    state = export_group_state(target, stations, include_metadata=include_metadata, group_id=group_id)
    if include_prefs:
        sid = str(target.get("hgsStructureId") or "").strip()
        prefs_out: dict[str, Any] = {}
        if sid:
            for sel in ("qos", "labs", "channel", "notifications", "isp-access", "afc"):
                res = settings.get_user_preferences(client, group_id, sel, structure_id=sid)
                if res.get("supported", True) and res.get("items"):
                    prefs_out[sel] = {
                        (it.get("alias") or str(it["category_id"])): it.get("enabled")
                        for it in res["items"]
                    }
        state["preferences"] = prefs_out
    return state


def dump_yaml(state: dict[str, Any]) -> str:
    """Serialize declarative state to human-friendly YAML."""
    header = "# gwifi declarative network configuration (secrets are intentionally never exported)\n"
    return header + yaml.safe_dump(state, sort_keys=False, default_flow_style=False)


def load_state_text(text: str) -> dict[str, Any]:
    """Parse declarative state from YAML or JSON text."""
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("Declarative config must be a YAML/JSON mapping (object).")
    version = data.get("schema_version", SCHEMA_VERSION)
    if version != SCHEMA_VERSION:
        raise ValueError(f"Unsupported schema_version {version!r} (expected {SCHEMA_VERSION}).")
    return data


def load_state_file(path: Path | str) -> dict[str, Any]:
    """Load declarative state from a .yaml, .yml, or .json file."""
    return load_state_text(Path(path).read_text(encoding="utf-8"))


def _pf_key(item: dict[str, Any]) -> tuple[Any, ...]:
    is_ipv6 = bool(item.get("ipv6", False))
    proto = _norm_proto(item.get("protocol", "tcp"))
    ws = int(item.get("wan_start", 0))
    we = int(item.get("wan_end", ws))
    target = str(item.get("station_id") or item.get("ip_address") or "")
    return (is_ipv6, proto, ws, we, target)


def _norm_pf(item: dict[str, Any]) -> dict[str, Any]:
    is_ipv6 = bool(item.get("ipv6", False))
    ws = int(item.get("wan_start", 0))
    we = int(item.get("wan_end", ws))
    ls = int(item.get("lan_start", 0 if is_ipv6 else ws))
    return {
        "station_id": str(item.get("station_id") or "").strip(),
        "ip_address": str(item.get("ip_address") or "").strip(),
        "wan_start": ws,
        "wan_end": we,
        "lan_start": ls,
        "protocol": _norm_proto(item.get("protocol", "tcp")),
        "ipv6": is_ipv6,
    }


def _norm_dns_obj(raw: dict[str, Any]) -> dict[str, Any]:
    mode = _norm_dns_mode(raw.get("mode"))
    ipv4 = [str(x).strip() for x in (raw.get("ipv4_servers") or []) if str(x).strip()]
    ipv6 = [str(x).strip() for x in (raw.get("ipv6_servers") or []) if str(x).strip()]
    if mode != "custom":
        ipv4 = []
        ipv6 = []
    return {"mode": mode, "ipv4_servers": ipv4, "ipv6_servers": ipv6}


def compute_plan(
    current: dict[str, Any],
    desired: dict[str, Any],
    *,
    prune: bool = False,
) -> dict[str, Any]:
    """Compute a normalized, dependency-ordered diff plan between current and desired state.

    Omitted top-level sections in `desired` are treated as unmanaged.
    Deletions inside list sections (`static_ips`, `port_forwards`, `labels`) require `prune=True`.
    """
    if not isinstance(desired, dict):
        raise ValueError("desired state must be a dict.")
    version = desired.get("schema_version", SCHEMA_VERSION)
    if version != SCHEMA_VERSION:
        raise ValueError(f"Unsupported schema_version {version!r} (expected {SCHEMA_VERSION}).")

    changes: list[PlanChange] = []

    if "lan" in desired and desired["lan"] is not None:
        cur_lan = current.get("lan")
        des_lan = {
            "ip_address": str(desired["lan"]["ip_address"]),
            "netmask": str(desired["lan"]["netmask"]),
            "dhcp_pool_begin": str(desired["lan"]["dhcp_pool_begin"]),
            "dhcp_pool_end": str(desired["lan"]["dhcp_pool_end"]),
        }
        if cur_lan != des_lan:
            changes.append(
                PlanChange(
                    op="update" if cur_lan else "create",
                    section="lan",
                    resource="lan",
                    before=cur_lan,
                    after=des_lan,
                )
            )

    if "static_ips" in desired and desired["static_ips"] is not None:
        cur_map = {str(x["station_id"]): str(x["ip_address"]) for x in (current.get("static_ips") or [])}
        des_map = {str(x["station_id"]): str(x["ip_address"]) for x in (desired.get("static_ips") or [])}
        for sid, ip_addr in sorted(des_map.items()):
            if sid not in cur_map:
                changes.append(
                    PlanChange(
                        op="create",
                        section="static_ips",
                        resource=f"static_ips[{sid}]",
                        before=None,
                        after={"station_id": sid, "ip_address": ip_addr},
                    )
                )
            elif cur_map[sid] != ip_addr:
                changes.append(
                    PlanChange(
                        op="update",
                        section="static_ips",
                        resource=f"static_ips[{sid}]",
                        before={"station_id": sid, "ip_address": cur_map[sid]},
                        after={"station_id": sid, "ip_address": ip_addr},
                    )
                )
        if prune:
            for sid, ip_addr in sorted(cur_map.items()):
                if sid not in des_map:
                    changes.append(
                        PlanChange(
                            op="delete",
                            section="static_ips",
                            resource=f"static_ips[{sid}]",
                            before={"station_id": sid, "ip_address": ip_addr},
                            after=None,
                            destructive=True,
                        )
                    )

    if "port_forwards" in desired and desired["port_forwards"] is not None:
        cur_pf = {_pf_key(x): _norm_pf(x) for x in (current.get("port_forwards") or [])}
        des_pf = {_pf_key(x): _norm_pf(x) for x in (desired.get("port_forwards") or [])}
        for key, item in sorted(des_pf.items(), key=lambda kv: str(kv[0])):
            label = f"port_forwards[{'v6' if item['ipv6'] else 'v4'}:{item['protocol']}:{item['wan_start']}-{item['wan_end']}:{item['station_id'] or item['ip_address']}]"
            if key not in cur_pf:
                changes.append(
                    PlanChange(op="create", section="port_forwards", resource=label, before=None, after=item)
                )
            elif cur_pf[key] != item:
                changes.append(
                    PlanChange(op="update", section="port_forwards", resource=label, before=cur_pf[key], after=item)
                )
        if prune:
            for key, item in sorted(cur_pf.items(), key=lambda kv: str(kv[0])):
                if key not in des_pf:
                    label = f"port_forwards[{'v6' if item['ipv6'] else 'v4'}:{item['protocol']}:{item['wan_start']}-{item['wan_end']}:{item['station_id'] or item['ip_address']}]"
                    changes.append(
                        PlanChange(
                            op="delete",
                            section="port_forwards",
                            resource=label,
                            before=item,
                            after=None,
                            destructive=True,
                        )
                    )

    if "dns" in desired and desired["dns"] is not None:
        cur_dns = _norm_dns_obj(current.get("dns") or {})
        des_dns = _norm_dns_obj(desired["dns"])
        if cur_dns != des_dns:
            changes.append(
                PlanChange(op="update", section="dns", resource="dns", before=cur_dns, after=des_dns)
            )

    if "features" in desired and desired["features"] is not None:
        cur_feat = current.get("features") or {}
        for feat_name, des_val in sorted(desired["features"].items()):
            if feat_name not in ("ipv6", "upnp", "wpa3", "bandwidth_160mhz"):
                continue
            cur_val = cur_feat.get(feat_name)
            if cur_val != bool(des_val):
                changes.append(
                    PlanChange(
                        op="update",
                        section="features",
                        resource=f"features.{feat_name}",
                        before=cur_val,
                        after=bool(des_val),
                        meta={"feature": feat_name},
                    )
                )

    if "guest_wifi" in desired and desired["guest_wifi"] is not None:
        cur_g = current.get("guest_wifi") or {"enabled": False, "ssid": ""}
        des_g = {
            "enabled": bool(desired["guest_wifi"].get("enabled", cur_g.get("enabled", False))),
            "ssid": str(desired["guest_wifi"].get("ssid", cur_g.get("ssid", ""))),
        }
        if cur_g != des_g:
            changes.append(
                PlanChange(op="update", section="guest_wifi", resource="guest_wifi", before=cur_g, after=des_g)
            )

    if "privacy" in desired and desired["privacy"] is not None:
        cur_p = current.get("privacy") or {}
        des_p = {
            k: bool(v)
            for k, v in desired["privacy"].items()
            if k in ("cloud_services", "anonymous_stats", "nlos_stats")
        }
        diff_keys = {k: v for k, v in des_p.items() if cur_p.get(k) != v}
        if diff_keys:
            changes.append(
                PlanChange(
                    op="update",
                    section="privacy",
                    resource="privacy",
                    before={k: cur_p.get(k) for k in diff_keys},
                    after=diff_keys,
                )
            )

    if "labels" in desired and desired["labels"] is not None:
        cur_by_id = {str(x["id"]): x for x in (current.get("labels") or []) if x.get("id")}
        cur_by_name = {str(x["name"]).lower(): x for x in (current.get("labels") or []) if x.get("name")}
        matched_ids: set[str] = set()
        for item in desired.get("labels") or []:
            lid = str(item.get("id") or "").strip()
            name = str(item.get("name") or "").strip()
            sids = sorted({str(s).strip() for s in (item.get("station_ids") or []) if str(s).strip()})
            existing = cur_by_id.get(lid) if lid else cur_by_name.get(name.lower())
            if existing is None:
                changes.append(
                    PlanChange(
                        op="create",
                        section="labels",
                        resource=f"labels[{name or lid}]",
                        before=None,
                        after={"name": name, "station_ids": sids},
                    )
                )
            else:
                matched_ids.add(str(existing["id"]))
                ex_sids = sorted(existing.get("station_ids") or [])
                if existing.get("name") != name or ex_sids != sids:
                    changes.append(
                        PlanChange(
                            op="update",
                            section="labels",
                            resource=f"labels[{existing['id']}]",
                            before={"id": existing["id"], "name": existing["name"], "station_ids": ex_sids},
                            after={"id": existing["id"], "name": name, "station_ids": sids},
                        )
                    )
        if prune:
            for lid, existing in sorted(cur_by_id.items()):
                if lid not in matched_ids:
                    changes.append(
                        PlanChange(
                            op="delete",
                            section="labels",
                            resource=f"labels[{lid}]",
                            before=existing,
                            after=None,
                            destructive=True,
                        )
                    )

    changes.sort(key=lambda c: (_SECTION_ORDER.get(c.section, 99), c.resource))
    summary = {"create": 0, "update": 0, "delete": 0, "total": len(changes)}
    for ch in changes:
        summary[ch.op] += 1

    return {
        "has_changes": bool(changes),
        "summary": summary,
        "changes": [c.to_dict() for c in changes],
    }


def format_plan(plan: dict[str, Any]) -> str:
    """Render a Terraform-style human-readable diff plan."""
    if not plan.get("has_changes"):
        return "No changes. Router configuration matches desired state."
    symbols = {"create": "+", "update": "~", "delete": "-"}
    lines = []
    for ch in plan.get("changes", []):
        sym = symbols.get(ch["op"], "?")
        flag = " (destructive)" if ch.get("destructive") else ""
        lines.append(f"{sym} {ch['resource']}{flag}")
        if ch.get("before") is not None:
            lines.append(f"    before: {ch['before']}")
        if ch.get("after") is not None:
            lines.append(f"    after:  {ch['after']}")
    s = plan["summary"]
    lines.append(f"\nPlan: {s['create']} to add, {s['update']} to change, {s['delete']} to delete.")
    return "\n".join(lines)


def apply_plan(
    client: GoogleWifiClient,
    group_id: str,
    plan: dict[str, Any],
    *,
    dry_run: bool = False,
    wait: bool = False,
) -> dict[str, Any]:
    """Execute a computed drift plan in safe dependency order."""
    exec_client = (
        GoogleWifiClient(
            email=client.email,
            master_token=client.master_token,
            android_id=client.android_id,
            dry_run=True,
        )
        if dry_run and not client.dry_run
        else client
    )
    results: list[dict[str, Any]] = []
    for ch in plan.get("changes", []):
        section = ch["section"]
        op = ch["op"]
        after = ch.get("after") or {}
        before = ch.get("before") or {}
        res: Any = None

        if section == "lan":
            res = settings.set_lan_addresses(
                exec_client,
                group_id,
                after["ip_address"],
                after["netmask"],
                after["dhcp_pool_begin"],
                after["dhcp_pool_end"],
                wait=wait,
            )
        elif section == "static_ips":
            if op == "delete":
                res = settings.set_static_ip(exec_client, group_id, before["station_id"], remove=True, wait=wait)
            else:
                res = settings.set_static_ip(
                    exec_client, group_id, after["station_id"], ip_address=after["ip_address"], wait=wait
                )
        elif section == "port_forwards":
            if op == "delete":
                res = settings.delete_port_forward(
                    exec_client,
                    group_id,
                    before.get("station_id", ""),
                    int(before["wan_start"]),
                    int(before["wan_end"]),
                    before["protocol"],
                    lan_start=int(before.get("lan_start", 0)),
                    ipv6=bool(before.get("ipv6", False)),
                    wait=wait,
                )
            elif after.get("ipv6"):
                res = settings.add_exposed_port_ipv6(
                    exec_client,
                    group_id,
                    after["station_id"],
                    int(after["wan_start"]),
                    int(after["wan_end"]),
                    after["protocol"],
                    wait=wait,
                )
            else:
                res = settings.add_port_forward(
                    exec_client,
                    group_id,
                    after["ip_address"],
                    int(after["wan_start"]),
                    int(after["wan_end"]),
                    int(after["lan_start"]),
                    after["protocol"],
                    wait=wait,
                )
        elif section == "dns":
            res = settings.set_dns(
                exec_client,
                group_id,
                after["mode"],
                ipv4_servers=after.get("ipv4_servers", []),
                ipv6_servers=after.get("ipv6_servers", []),
                wait=wait,
            )
        elif section == "features":
            feat = (ch.get("meta") or {}).get("feature")
            val = bool(ch.get("after"))
            if feat == "ipv6":
                res = settings.set_ipv6(exec_client, group_id, val, wait=wait)
            elif feat == "upnp":
                res = settings.set_upnp(exec_client, group_id, val, wait=wait)
            elif feat == "wpa3":
                res = settings.set_wpa3(exec_client, group_id, val)
            elif feat == "bandwidth_160mhz":
                res = settings.set_160mhz_bandwidth(exec_client, group_id, val)
        elif section == "guest_wifi":
            res = settings.set_guest_wifi(
                exec_client,
                group_id,
                bool(after["enabled"]),
                ssid=after.get("ssid", ""),
                wait=wait,
            )
        elif section == "privacy":
            res = settings.set_data_collection(
                exec_client,
                group_id,
                cloud_services=after.get("cloud_services"),
                anonymous_stats=after.get("anonymous_stats"),
                nlos_stats=after.get("nlos_stats"),
                wait=wait,
            )
        elif section == "labels":
            if op == "create":
                res = settings.create_station_set(exec_client, group_id, after["name"], after.get("station_ids", []))
            elif op == "update":
                res = settings.update_station_set(
                    exec_client,
                    group_id,
                    after["id"],
                    name=after["name"],
                    station_ids=after.get("station_ids", []),
                    wait=wait,
                )
            elif op == "delete":
                res = settings.delete_station_set(exec_client, group_id, before["id"], wait=wait)

        results.append({"resource": ch["resource"], "op": op, "result": redact_sensitive(copy.deepcopy(res))})

    return {
        "dry_run": bool(exec_client.dry_run),
        "applied": len(results),
        "results": results,
    }
