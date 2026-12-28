"""Validated gRPC write operations for Google Wifi / Nest Wifi settings.

All service paths, Proto3 field numbers, wire types, and enum values are derived
from static reverse engineering of Google Home 4.42.29.2 (schemas/PHASE2_FINDINGS.md).
"""

from __future__ import annotations

import ipaddress
from typing import Any

from .client import GoogleWifiClient
from .proto_wire import (
    encode_field_bool,
    encode_field_bytes,
    encode_field_string,
    encode_field_varint,
    encode_repeated_string,
    parse_lan_addresses_response,
    parse_operation_wrapper,
)

METHOD_UPDATE_DNS = "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdateDns"
METHOD_CREATE_PORT_FORWARDING = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/CreatePortForwarding"
)
METHOD_CREATE_EXPOSED_PORT = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/CreateExposedPort"
)
METHOD_DELETE_EXPOSED_PORT = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/DeleteExposedPort"
)
METHOD_UPDATE_STATION_STATIC_IP = (
    "/google.wirelessaccess.accesspoints.v2.StationsService/UpdateStationStaticIp"
)
METHOD_UPDATE_IPV6 = "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdateIpv6Config"
METHOD_UPDATE_UPNP = "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdateUpnpConfig"
METHOD_UPDATE_LAN_ADDRESSES = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdateLanAddresses"
)
METHOD_UPDATE_WPA3 = "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdateWpa3"
METHOD_LIST_STATIONS_GRPC = "/google.wirelessaccess.accesspoints.v2.StationsService/ListStations"

DNS_MODES: dict[str, int] = {
    "auto": 1,
    "automatic": 1,
    "isp": 2,
    "custom": 3,
}

PROTOCOLS: dict[str, tuple[bool, bool]] = {
    "tcp": (True, False),
    "udp": (False, True),
    "both": (True, True),
    "tcp_udp": (True, True),
}


def _require_non_empty(value: str, label: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned:
        raise ValueError(f"{label} cannot be empty")
    return cleaned


def _validate_ipv4(value: str, label: str = "IPv4 address") -> str:
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid {label}: {value!r}") from exc


def _validate_ipv6(value: str, label: str = "IPv6 address") -> str:
    try:
        return str(ipaddress.IPv6Address(value.strip()))
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid {label}: {value!r}") from exc


def _validate_port(port: int, label: str = "port") -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid {label}: {port!r} (must be 1..65535)")
    return port


def _validate_protocol(protocol: str) -> tuple[bool, bool, str]:
    key = (protocol or "").strip().lower()
    if key not in PROTOCOLS:
        raise ValueError(f"Invalid protocol: {protocol!r} (expected tcp, udp, both, or tcp_udp)")
    fwd_tcp, fwd_udp = PROTOCOLS[key]
    return fwd_tcp, fwd_udp, key


def _finalize_op_response(
    client: GoogleWifiClient,
    raw: bytes | dict[str, Any],
    *,
    wait: bool,
    parser=parse_operation_wrapper,
) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    parsed = parser(raw)
    if wait and parsed.get("operation_id"):
        parsed["operation_final"] = client.wait_operation(parsed["operation_id"])
    return parsed


def set_dns(
    client: GoogleWifiClient,
    group_id: str,
    mode: str,
    ipv4_servers: list[str] | None = None,
    ipv6_servers: list[str] | None = None,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Update DNS mode and optional custom DNS servers via NetworkSettingsService/UpdateDns."""
    gid = _require_non_empty(group_id, "group_id")
    mode_key = (mode or "").strip().lower()
    if mode_key not in DNS_MODES:
        raise ValueError(f"Invalid DNS mode: {mode!r} (expected auto, isp, or custom)")
    mode_code = DNS_MODES[mode_key]

    v4_list = [_validate_ipv4(ip, "DNS IPv4 server") for ip in (ipv4_servers or [])]
    v6_list = [_validate_ipv6(ip, "DNS IPv6 server") for ip in (ipv6_servers or [])]
    if mode_code == 3 and not (v4_list or v6_list):
        raise ValueError("Custom DNS mode requires at least one IPv4 or IPv6 server")
    if mode_code != 3 and (v4_list or v6_list):
        raise ValueError(f"DNS servers may only be specified with mode='custom', not {mode!r}")

    dns_cfg = (
        encode_field_varint(1, mode_code)
        + encode_repeated_string(2, v4_list)
        + encode_repeated_string(3, v6_list)
    )
    payload = encode_field_string(1, gid) + encode_field_bytes(2, dns_cfg)
    summary = {
        "group_id": gid,
        "dns_mode": mode_code,
        "mode_name": mode_key,
        "ipv4_servers": v4_list,
        "ipv6_servers": v6_list,
    }
    raw = client.grpc_unary(METHOD_UPDATE_DNS, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def add_port_forward(
    client: GoogleWifiClient,
    group_id: str,
    ip_address: str,
    wan_start: int,
    wan_end: int,
    lan_start: int,
    protocol: str,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Create an IPv4 port forwarding rule via NetworkSettingsService/CreatePortForwarding."""
    gid = _require_non_empty(group_id, "group_id")
    ip = _validate_ipv4(ip_address, "target IPv4 address")
    ws = _validate_port(wan_start, "wan_start")
    we = _validate_port(wan_end, "wan_end")
    ls = _validate_port(lan_start, "lan_start")
    if ws > we:
        raise ValueError(f"wan_start ({ws}) cannot exceed wan_end ({we})")
    fwd_tcp, fwd_udp, proto_name = _validate_protocol(protocol)

    # bvvm: #1 wan_start, #2 wan_end, #3 lan_start, #4 tcp, #5 udp, #6 ip_address
    rule = (
        encode_field_varint(1, ws)
        + encode_field_varint(2, we)
        + encode_field_varint(3, ls)
        + encode_field_bool(4, fwd_tcp)
        + encode_field_bool(5, fwd_udp)
        + encode_field_string(6, ip)
    )
    payload = encode_field_string(1, gid) + encode_field_bytes(2, rule)
    summary = {
        "group_id": gid,
        "ip_address": ip,
        "wan_start_port": ws,
        "wan_end_port": we,
        "lan_start_port": ls,
        "forward_tcp": fwd_tcp,
        "forward_udp": fwd_udp,
        "protocol": proto_name,
    }
    raw = client.grpc_unary(METHOD_CREATE_PORT_FORWARDING, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def add_exposed_port_ipv6(
    client: GoogleWifiClient,
    group_id: str,
    station_id: str,
    start_port: int,
    end_port: int,
    protocol: str,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Create an IPv6 exposed port rule via NetworkSettingsService/CreateExposedPort."""
    gid = _require_non_empty(group_id, "group_id")
    sid = _require_non_empty(station_id, "station_id")
    sp = _validate_port(start_port, "start_port")
    ep = _validate_port(end_port, "end_port")
    if sp > ep:
        raise ValueError(f"start_port ({sp}) cannot exceed end_port ({ep})")
    fwd_tcp, fwd_udp, proto_name = _validate_protocol(protocol)

    # bvqj: #1 station_id, #2 ip_version=2 (IPv6), #3 start, #4 end, #6 tcp, #7 udp
    exposed = (
        encode_field_string(1, sid)
        + encode_field_varint(2, 2)
        + encode_field_varint(3, sp)
        + encode_field_varint(4, ep)
        + encode_field_bool(6, fwd_tcp)
        + encode_field_bool(7, fwd_udp)
    )
    payload = encode_field_string(1, gid) + encode_field_bytes(2, exposed)
    summary = {
        "group_id": gid,
        "station_id": sid,
        "ip_version": 2,
        "start_port": sp,
        "end_port": ep,
        "forward_tcp": fwd_tcp,
        "forward_udp": fwd_udp,
        "protocol": proto_name,
    }
    raw = client.grpc_unary(METHOD_CREATE_EXPOSED_PORT, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def delete_port_forward(
    client: GoogleWifiClient,
    group_id: str,
    station_id: str,
    start_port: int,
    end_port: int,
    protocol: str,
    *,
    lan_start: int = 0,
    ipv6: bool = False,
    wait: bool = False,
) -> dict[str, Any]:
    """Delete an IPv4 or IPv6 port rule via NetworkSettingsService/DeleteExposedPort."""
    gid = _require_non_empty(group_id, "group_id")
    sid = _require_non_empty(station_id, "station_id")
    sp = _validate_port(start_port, "start_port")
    ep = _validate_port(end_port, "end_port")
    if sp > ep:
        raise ValueError(f"start_port ({sp}) cannot exceed end_port ({ep})")
    fwd_tcp, fwd_udp, proto_name = _validate_protocol(protocol)

    ip_version = 2 if ipv6 else 1
    ls = 0
    if not ipv6:
        ls = _validate_port(lan_start if lan_start else sp, "lan_start")

    # bvqj: #1 station_id, #2 ip_version, #3 start, #4 end, #5 lan_start (v4), #6 tcp, #7 udp
    exposed = (
        encode_field_string(1, sid)
        + encode_field_varint(2, ip_version)
        + encode_field_varint(3, sp)
        + encode_field_varint(4, ep)
        + (encode_field_varint(5, ls) if not ipv6 else b"")
        + encode_field_bool(6, fwd_tcp)
        + encode_field_bool(7, fwd_udp)
    )
    payload = encode_field_string(1, gid) + encode_field_bytes(2, exposed)
    summary = {
        "group_id": gid,
        "station_id": sid,
        "ip_version": ip_version,
        "start_port": sp,
        "end_port": ep,
        "lan_start_port": ls if not ipv6 else None,
        "forward_tcp": fwd_tcp,
        "forward_udp": fwd_udp,
        "protocol": proto_name,
    }
    raw = client.grpc_unary(METHOD_DELETE_EXPOSED_PORT, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def set_static_ip(
    client: GoogleWifiClient,
    group_id: str,
    station_id: str,
    ip_address: str | None = None,
    *,
    remove: bool = False,
    wait: bool = False,
) -> dict[str, Any]:
    """Create or remove a DHCP static IP reservation via StationsService/UpdateStationStaticIp."""
    gid = _require_non_empty(group_id, "group_id")
    sid = _require_non_empty(station_id, "station_id")
    ip = ""
    if remove:
        if ip_address:
            raise ValueError("Do not specify ip_address when remove=True")
    else:
        if not ip_address:
            raise ValueError("ip_address is required when remove=False")
        ip = _validate_ipv4(ip_address, "static IPv4 address")

    # bvvr: #1 station_id, #2 ip_address (omitted when remove=True)
    reservation = encode_field_string(1, sid) + (encode_field_string(2, ip) if not remove else b"")
    # bvwo: #1 group_id, #2 reservation, #3 bool remove
    payload = (
        encode_field_string(1, gid)
        + encode_field_bytes(2, reservation)
        + encode_field_bool(3, remove)
    )
    summary = {
        "group_id": gid,
        "station_id": sid,
        "ip_address": None if remove else ip,
        "remove": bool(remove),
    }
    raw = client.grpc_unary(METHOD_UPDATE_STATION_STATIC_IP, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def set_ipv6(
    client: GoogleWifiClient,
    group_id: str,
    enabled: bool,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Enable or disable IPv6 via NetworkSettingsService/UpdateIpv6Config."""
    gid = _require_non_empty(group_id, "group_id")
    payload = encode_field_string(1, gid) + encode_field_bool(2, bool(enabled))
    summary = {"group_id": gid, "enabled": bool(enabled)}
    raw = client.grpc_unary(METHOD_UPDATE_IPV6, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def set_upnp(
    client: GoogleWifiClient,
    group_id: str,
    enabled: bool,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Enable or disable UPnP via NetworkSettingsService/UpdateUpnpConfig."""
    gid = _require_non_empty(group_id, "group_id")
    payload = encode_field_string(1, gid) + encode_field_bool(2, bool(enabled))
    summary = {"group_id": gid, "enabled": bool(enabled)}
    raw = client.grpc_unary(METHOD_UPDATE_UPNP, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def set_lan_addresses(
    client: GoogleWifiClient,
    group_id: str,
    ip_address: str,
    netmask: str,
    dhcp_pool_begin: str,
    dhcp_pool_end: str,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Update router LAN IP, netmask, and DHCP pool via NetworkSettingsService/UpdateLanAddresses."""
    gid = _require_non_empty(group_id, "group_id")
    router_ip = ipaddress.IPv4Address(_validate_ipv4(ip_address, "router IPv4 address"))
    mask_str = _validate_ipv4(netmask, "netmask")
    pool_begin = ipaddress.IPv4Address(_validate_ipv4(dhcp_pool_begin, "DHCP pool begin"))
    pool_end = ipaddress.IPv4Address(_validate_ipv4(dhcp_pool_end, "DHCP pool end"))
    try:
        network = ipaddress.IPv4Network(f"{router_ip}/{mask_str}", strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 network {router_ip}/{mask_str}") from exc
    # Verify netmask represents a contiguous CIDR mask
    if str(network.netmask) != mask_str:
        raise ValueError(f"Non-contiguous netmask: {mask_str}")
    if pool_begin > pool_end:
        raise ValueError(f"dhcp_pool_begin ({pool_begin}) cannot exceed dhcp_pool_end ({pool_end})")
    if pool_begin not in network or pool_end not in network:
        raise ValueError(f"DHCP pool {pool_begin}-{pool_end} must lie inside {network}")

    # bvsw: #1 ip_address, #2 netmask, #3 dhcp_pool_begin, #4 dhcp_pool_end
    lan_msg = (
        encode_field_string(1, str(router_ip))
        + encode_field_string(2, mask_str)
        + encode_field_string(3, str(pool_begin))
        + encode_field_string(4, str(pool_end))
    )
    payload = encode_field_string(1, gid) + encode_field_bytes(2, lan_msg)
    summary = {
        "group_id": gid,
        "ip_address": str(router_ip),
        "netmask": mask_str,
        "dhcp_pool_begin": str(pool_begin),
        "dhcp_pool_end": str(pool_end),
    }
    raw = client.grpc_unary(METHOD_UPDATE_LAN_ADDRESSES, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait, parser=parse_lan_addresses_response)


def set_wpa3(client: GoogleWifiClient, group_id: str, enabled: bool) -> dict[str, Any]:
    """Enable or disable WPA3 via NetworkSettingsService/UpdateWpa3 (empty response bvuu)."""
    gid = _require_non_empty(group_id, "group_id")
    payload = encode_field_string(1, gid) + encode_field_bool(2, bool(enabled))
    summary = {"group_id": gid, "enabled": bool(enabled)}
    raw = client.grpc_unary(METHOD_UPDATE_WPA3, payload, is_write=True, summary=summary)
    if isinstance(raw, dict):
        return raw
    return {"ok": True, "raw_hex": raw.hex()}
