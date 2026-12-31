"""Validated gRPC write operations for Google Wifi / Nest Wifi settings.

All service paths, Proto3 field numbers, wire types, and enum values are derived
from static reverse engineering of Google Home 4.42.29.2 (schemas/PHASE2_FINDINGS.md).
"""

from __future__ import annotations

import base64
import ipaddress
import time
from typing import Any

from .client import GoogleWifiClient
from .proto_wire import (
    encode_bool_value,
    encode_field_bool,
    encode_field_bytes,
    encode_field_mask,
    encode_field_string,
    encode_field_varint,
    encode_get_user_preferences_request,
    encode_repeated_string,
    encode_set_user_preferences_request,
    encode_timestamp,
    parse_ap_software_status_response,
    parse_group_ota_status_response,
    parse_historical_usage_response,
    parse_lan_addresses_response,
    parse_list_current_pauses_response,
    parse_mesh_send_commands_response,
    parse_mesh_speedtest_results_response,
    parse_operation_wrapper,
    parse_ppn_response,
    parse_psks_response,
    parse_set_user_preferences_response,
    parse_station_historical_usage_response,
    parse_station_set_response,
    parse_user_preferences_response,
    parse_wifiblaster_results_response,
)

METHOD_GET_USER_PREFERENCES = "/google.internal.home.foyer.v1.UsersService/GetUserPreferences"
METHOD_SET_USER_PREFERENCES = "/google.internal.home.foyer.v1.UsersService/SetUserPreferences"

# Verified bcla enum integers (bcla.java:20-29)
PREF_SELECTORS: dict[str, int] = {
    "qos": 82,            # WIFI_APPLICATION_PRIORITIZATION_SETTINGS
    "labs": 84,           # WIFI_LABS
    "channel": 85,        # WIFI_AP_SOFTWARE_CHANNEL
    "notifications": 99,  # WIFI_NOTIFICATION_PREFERENCES
    "isp-access": 115,    # WIFI_ISP_ACCESS_PREFERENCES
    "afc": 142,           # WIFI_AFC_SETTINGS
}

# Verified bckz enum integers (bckz.java:74-79, 362-369, 1445-1457)
PREF_CATEGORIES: dict[str, tuple[str, int]] = {
    "video_conferencing": ("qos", 919),
    "gaming": ("qos", 920),
    "voip": ("qos", 921),
    "safe_filtering_primary": ("labs", 1011),
    "safe_filtering_guest": ("labs", 1012),
    "channel_stable": ("channel", 952),
    "channel_beta": ("channel", 953),
    "channel_dev": ("channel", 954),
    "channel_canary": ("channel", 955),
    "notify_new_device": ("notifications", 701),
    "notify_new_device_guest": ("notifications", 702),
    "notify_psk_mismatch": ("notifications", 737),
    "notify_offline": ("notifications", 941),
    "isp_access": ("isp-access", 1264),
    "afc": ("afc", 1588),
}

PREF_CATEGORY_NAMES: dict[int, str] = {cid: name for name, (_, cid) in PREF_CATEGORIES.items()}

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
METHOD_UPDATE_SPECTRUM_CONFIG = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdateSpectrumConfig"
)
METHOD_UPDATE_PRIMARY_WIFI = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdatePrimaryWirelessConfig"
)
METHOD_UPDATE_GUEST_WIFI = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdateGuestWirelessConfig"
)
METHOD_UPDATE_GUEST_PSK_VISIBILITY = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdateGuestNetworkPskVisibility"
)
METHOD_CREATE_GET_PSKS_OP = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/CreateOperationForGetPsks"
)
METHOD_GET_PSKS = "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/GetPsks"
METHOD_UPDATE_PRIORITIZED_STATION = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdatePrioritizedStation"
)
METHOD_DELETE_PRIORITIZED_STATION = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/DeletePrioritizedStation"
)
METHOD_ENABLE_LOCAL_SPEEDTEST = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/EnableLocalSpeedTest"
)
METHOD_START_MESH_SPEEDTEST = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/StartMeshSpeedTest"
)
METHOD_START_WAN_SPEEDTEST = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/StartWanSpeedTest"
)
METHOD_UPDATE_BRIDGE_MODE = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdateBridgeMode"
)
METHOD_UPDATE_MESH_NETWORK = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/UpdateMeshNetwork"
)
METHOD_UPDATE_STATION_NAME = (
    "/google.wirelessaccess.accesspoints.v2.StationsService/UpdateStationName"
)
METHOD_START_WIFIBLASTER = (
    "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/StartWifiblasterSpeedTest"
)
METHOD_GET_WIFIBLASTER_RESULTS = (
    "/google.wirelessaccess.accesspoints.v2.InsightsService/GetWifiblasterSpeedTestResults"
)
METHOD_UPDATE_DATA_COLLECTION = (
    "/google.wirelessaccess.accesspoints.v2.UtilityService/UpdateDataCollection"
)
METHOD_REBOOT_WHEN_UPDATE_READY = (
    "/google.wirelessaccess.accesspoints.v2.UtilityService/RebootGroupWhenUpdateReady"
)
METHOD_GET_AP_SOFTWARE_STATUS = (
    "/google.wirelessaccess.accesspoints.v2.VersionsService/GetApSoftwareStatus"
)
METHOD_CREATE_STATION_SET = (
    "/google.wirelessaccess.accesspoints.v2.StationsService/CreateStationSet"
)
METHOD_UPDATE_STATION_SET = (
    "/google.wirelessaccess.accesspoints.v2.StationsService/UpdateStationSet"
)
METHOD_DELETE_STATION_SET = (
    "/google.wirelessaccess.accesspoints.v2.StationsService/DeleteStationSet"
)
METHOD_CREATE_CONTENT_FILTERING = (
    "/google.wirelessaccess.accesspoints.v2.FamilyHubService/CreateContentFilteringPolicies"
)
METHOD_UPDATE_CONTENT_FILTERING = (
    "/google.wirelessaccess.accesspoints.v2.FamilyHubService/UpdateContentFilteringPolicies"
)
METHOD_UPDATE_STATION_BLOCKING = (
    "/google.wirelessaccess.accesspoints.v2.FamilyHubService/UpdateStationBlocking"
)
METHOD_CREATE_BLOCKING_SCHEDULE = (
    "/google.wirelessaccess.accesspoints.v2.FamilyHubService/CreateBlockingSchedule"
)
METHOD_UPDATE_BLOCKING_SCHEDULE = (
    "/google.wirelessaccess.accesspoints.v2.FamilyHubService/UpdateBlockingSchedule"
)
METHOD_DELETE_BLOCKING_SCHEDULE = (
    "/google.wirelessaccess.accesspoints.v2.FamilyHubService/DeleteBlockingSchedule"
)
METHOD_GET_MESH_SPEEDTEST_RESULTS = (
    "/google.wirelessaccess.accesspoints.v2.InsightsService/GetMeshSpeedTestResults"
)
METHOD_GET_PPN = "/google.wirelessaccess.accesspoints.v2.NetworkSettingsService/GetPpn"
METHOD_UPDATE_PPN_EXCLUSIONS = (
    "/google.wirelessaccess.accesspoints.v2.StationsService/UpdatePpnStationExclusionRules"
)
METHOD_FE_GET_GROUP_OTA_STATUS = (
    "/home.cloud.fe.app.wifi.FrontendGroupsService/GetGroupOTAStatus"
)
METHOD_FE_GET_HISTORICAL_USAGE = (
    "/home.cloud.fe.app.wifi.FrontendMetricsService/GetHistoricalUsageMetrics"
)
METHOD_FE_GET_STATION_HISTORICAL_USAGE = (
    "/home.cloud.fe.app.wifi.FrontendMetricsService/GetStationHistoricalUsageMetrics"
)
METHOD_FE_LIST_CURRENT_PAUSES = (
    "/home.cloud.fe.app.wifi.FrontendSchedulingService/ListCurrentPauses"
)
METHOD_MESH_SEND_COMMANDS = (
    "/google.internal.home.platform.mesh.interaction.v1.MeshInteractionService/SendCommands"
)
HOMEGRAPH_OAUTH_SCOPE = "oauth2:https://www.googleapis.com/auth/homegraph"
METHOD_LIST_STATIONS_GRPC = "/google.wirelessaccess.accesspoints.v2.StationsService/ListStations"

DAY_OF_WEEK: dict[str, int] = {
    "mon": 1,
    "monday": 1,
    "tue": 2,
    "tuesday": 2,
    "wed": 3,
    "wednesday": 3,
    "thu": 4,
    "thursday": 4,
    "fri": 5,
    "friday": 5,
    "sat": 6,
    "saturday": 6,
    "sun": 7,
    "sunday": 7,
}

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


def _validate_ssid(ssid: str, label: str = "SSID") -> str:
    cleaned = ssid.strip()
    raw_len = len(cleaned.encode("utf-8"))
    if not (1 <= raw_len <= 32):
        raise ValueError(f"Invalid {label}: must be 1..32 UTF-8 bytes (got {raw_len})")
    return cleaned


def _validate_psk(psk: str, *, allow_empty: bool = False, label: str = "Wi-Fi password (PSK)") -> str:
    if allow_empty and psk == "":
        return ""
    if not (8 <= len(psk) <= 63) or not psk.isascii():
        raise ValueError(f"Invalid {label}: must be 8..63 printable ASCII characters")
    return psk


def set_160mhz_bandwidth(client: GoogleWifiClient, group_id: str, enabled: bool) -> dict[str, Any]:
    """Enable or disable 160 MHz 5 GHz channel width via NetworkSettingsService/UpdateSpectrumConfig."""
    gid = _require_non_empty(group_id, "group_id")
    # bvup: #1 group_id, #2 BoolValue(#1 enabled)
    payload = encode_field_string(1, gid) + encode_field_bytes(
        2, encode_bool_value(bool(enabled)), emit_empty=True
    )
    summary = {"group_id": gid, "use_160mhz_bandwidth": bool(enabled)}
    raw = client.grpc_unary(METHOD_UPDATE_SPECTRUM_CONFIG, payload, is_write=True, summary=summary)
    if isinstance(raw, dict):
        return raw
    return {"ok": True, "raw_hex": raw.hex()}


def set_primary_wifi(
    client: GoogleWifiClient,
    group_id: str,
    ssid: str,
    psk: str,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Update primary Wi-Fi SSID and password via NetworkSettingsService/UpdatePrimaryWirelessConfig."""
    gid = _require_non_empty(group_id, "group_id")
    clean_ssid = _validate_ssid(ssid, "primary SSID")
    clean_psk = _validate_psk(psk, label="primary Wi-Fi password")
    # bvuv: #1 ssid, #2 psk; bvul: #1 group_id, #2 bvuv
    wlan = encode_field_string(1, clean_ssid) + encode_field_string(2, clean_psk)
    payload = encode_field_string(1, gid) + encode_field_bytes(2, wlan)
    summary = {"group_id": gid, "ssid": clean_ssid, "psk": "<REDACTED>", "psk_length": len(clean_psk)}
    raw = client.grpc_unary(METHOD_UPDATE_PRIMARY_WIFI, payload, is_write=True, summary=summary)
    if isinstance(raw, dict):
        # Never expose plaintext PSK in payload hex during --dry-run
        raw = {**raw, "payload_hex": "<REDACTED_CONTAINS_PSK>"}
        return raw
    return _finalize_op_response(client, raw, wait=wait)


def set_guest_wifi(
    client: GoogleWifiClient,
    group_id: str,
    enabled: bool,
    *,
    ssid: str = "",
    psk: str = "",
    shared_station_ids: list[str] | None = None,
    wait: bool = False,
) -> dict[str, Any]:
    """Configure Guest Wi-Fi via NetworkSettingsService/UpdateGuestWirelessConfig."""
    gid = _require_non_empty(group_id, "group_id")
    clean_ssid = _validate_ssid(ssid, "guest SSID") if (enabled or ssid) else ""
    clean_psk = _validate_psk(psk, allow_empty=True, label="guest Wi-Fi password")
    shared = [_require_non_empty(s, "shared station_id") for s in (shared_station_ids or [])]

    # bvub: #1 group_id, #2 BoolValue enabled, #3 bvuv(ssid, psk), #4 repeated shared_station_ids
    wlan = encode_field_string(1, clean_ssid) + encode_field_string(2, clean_psk)
    payload = (
        encode_field_string(1, gid)
        + encode_field_bytes(2, encode_bool_value(bool(enabled)), emit_empty=True)
        + (encode_field_bytes(3, wlan, emit_empty=True) if (enabled or clean_ssid or clean_psk) else b"")
        + encode_repeated_string(4, shared)
    )
    summary = {
        "group_id": gid,
        "enabled": bool(enabled),
        "ssid": clean_ssid,
        "psk": "<REDACTED>" if clean_psk else "",
        "shared_station_ids": shared,
    }
    raw = client.grpc_unary(METHOD_UPDATE_GUEST_WIFI, payload, is_write=True, summary=summary)
    if isinstance(raw, dict):
        if clean_psk:
            raw = {**raw, "payload_hex": "<REDACTED_CONTAINS_PSK>"}
        return raw
    return _finalize_op_response(client, raw, wait=wait)


def set_guest_psk_visibility(
    client: GoogleWifiClient,
    group_id: str,
    visible: bool,
) -> dict[str, Any]:
    """Show or hide Guest Wi-Fi password on Nest displays via UpdateGuestNetworkPskVisibility."""
    gid = _require_non_empty(group_id, "group_id")
    # bvtz: #1 group_id, #2 bool visible
    payload = encode_field_string(1, gid) + encode_field_bool(2, bool(visible))
    summary = {"group_id": gid, "guest_psk_visible": bool(visible)}
    raw = client.grpc_unary(METHOD_UPDATE_GUEST_PSK_VISIBILITY, payload, is_write=True, summary=summary)
    if isinstance(raw, dict):
        return raw
    return {"ok": True, "raw_hex": raw.hex()}


def get_wifi_psks(
    client: GoogleWifiClient,
    group_id: str,
    *,
    redact: bool = True,
) -> dict[str, Any]:
    """Retrieve primary and guest Wi-Fi PSKs via CreateOperationForGetPsks + GetPsks."""
    gid = _require_non_empty(group_id, "group_id")
    req = encode_field_string(1, gid)
    op_raw = client.grpc_unary(
        METHOD_CREATE_GET_PSKS_OP,
        req,
        is_write=True,
        summary={"group_id": gid, "step": "CreateOperationForGetPsks"},
    )
    if isinstance(op_raw, dict):
        return op_raw
    op_parsed = parse_operation_wrapper(op_raw)
    if op_parsed.get("operation_id"):
        client.wait_operation(op_parsed["operation_id"])
    psk_raw = client.grpc_unary(
        METHOD_GET_PSKS,
        req,
        is_write=False,
        summary={"group_id": gid, "step": "GetPsks"},
    )
    if isinstance(psk_raw, dict):
        return psk_raw
    return parse_psks_response(psk_raw, redact=redact)


def set_prioritized_station_grpc(
    client: GoogleWifiClient,
    group_id: str,
    station_id: str,
    duration_hours: int = 1,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Prioritize a station via NetworkSettingsService/UpdatePrioritizedStation."""
    gid = _require_non_empty(group_id, "group_id")
    sid = _require_non_empty(station_id, "station_id")
    hours = max(1, min(6, int(duration_hours)))
    end_secs = int(time.time()) + hours * 3600
    # bvvn: #1 Timestamp(end_secs), #3 station_id; bvun: #1 group_id, #2 bvvn
    prio = encode_field_bytes(1, encode_timestamp(end_secs)) + encode_field_string(3, sid)
    payload = encode_field_string(1, gid) + encode_field_bytes(2, prio)
    summary = {"group_id": gid, "station_id": sid, "duration_hours": hours, "end_epoch_seconds": end_secs}
    raw = client.grpc_unary(METHOD_UPDATE_PRIORITIZED_STATION, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def start_wifiblaster_speedtest(
    client: GoogleWifiClient,
    group_id: str,
    station_ids: list[str],
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Run a per-device Wi-Fi speed test via NetworkSettingsService/StartWifiblasterSpeedTest."""
    gid = _require_non_empty(group_id, "group_id")
    stations = [_require_non_empty(s, "station_id") for s in station_ids]
    if not stations:
        raise ValueError("At least one station_id is required for wifiblaster speed test")
    # bvtt: #1 group_id, #2 repeated string station_ids
    payload = encode_field_string(1, gid) + encode_repeated_string(2, stations)
    summary = {"group_id": gid, "station_ids": stations}
    raw = client.grpc_unary(METHOD_START_WIFIBLASTER, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def get_wifiblaster_results(
    client: GoogleWifiClient,
    group_id: str,
    *,
    latest_only: bool = True,
) -> dict[str, Any]:
    """Fetch per-device Wi-Fi speed test results via InsightsService/GetWifiblasterSpeedTestResults."""
    gid = _require_non_empty(group_id, "group_id")
    # bvso: #1 group_id, #4 bool latest_only
    payload = encode_field_string(1, gid) + encode_field_bool(4, bool(latest_only))
    summary = {"group_id": gid, "latest_only": bool(latest_only)}
    raw = client.grpc_unary(METHOD_GET_WIFIBLASTER_RESULTS, payload, is_write=False, summary=summary)
    if isinstance(raw, dict):
        return raw
    return parse_wifiblaster_results_response(raw)


def set_data_collection(
    client: GoogleWifiClient,
    group_id: str,
    *,
    cloud_services: bool | None = None,
    anonymous_stats: bool | None = None,
    nlos_stats: bool | None = None,
    wait: bool = False,
) -> dict[str, Any]:
    """Update Google Wifi cloud services & telemetry opt-ins via UtilityService/UpdateDataCollection."""
    gid = _require_non_empty(group_id, "group_id")
    mask_paths: list[str] = []
    if cloud_services is not None:
        mask_paths.append("data_collection_settings.background_data_collection_opt_in")
    if anonymous_stats is not None:
        mask_paths.append("data_collection_settings.anonymous_stats_opt_in")
    if nlos_stats is not None:
        mask_paths.append("data_collection_settings.nlos_stats_opt_in")
    if not mask_paths:
        raise ValueError(
            "Specify at least one of cloud_services, anonymous_stats, or nlos_stats"
        )

    # Verified in akkt.java:96-104:
    # bvqh #1 (b) = anonymous_stats_opt_in, #2 (c) = background_data_collection_opt_in, #3 (d) = nlos_stats_opt_in
    dc_msg = (
        encode_field_bool(1, bool(anonymous_stats))
        + encode_field_bool(2, bool(cloud_services))
        + encode_field_bool(3, bool(nlos_stats))
    )
    payload = (
        encode_field_string(1, gid)
        + encode_field_bytes(2, dc_msg, emit_empty=True)
        + encode_field_bytes(3, encode_field_mask(mask_paths))
    )
    summary = {
        "group_id": gid,
        "cloud_services": cloud_services,
        "anonymous_stats": anonymous_stats,
        "nlos_stats": nlos_stats,
        "field_mask": mask_paths,
    }
    raw = client.grpc_unary(METHOD_UPDATE_DATA_COLLECTION, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def create_station_set(
    client: GoogleWifiClient,
    group_id: str,
    name: str,
    station_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Create a Family Wi-Fi device label/group via StationsService/CreateStationSet."""
    gid = _require_non_empty(group_id, "group_id")
    label_name = _require_non_empty(name, "label name")
    members = [_require_non_empty(s, "station_id") for s in (station_ids or [])]
    # bvvz: #1 group_id, #2 name, #4 repeated bvvu(#1 station_id)
    member_bytes = b"".join(encode_field_bytes(4, encode_field_string(1, sid)) for sid in members)
    payload = encode_field_string(1, gid) + encode_field_string(2, label_name) + member_bytes
    summary = {"group_id": gid, "name": label_name, "station_ids": members}
    raw = client.grpc_unary(METHOD_CREATE_STATION_SET, payload, is_write=True, summary=summary)
    if isinstance(raw, dict):
        return raw
    return parse_station_set_response(raw)


def update_station_set(
    client: GoogleWifiClient,
    group_id: str,
    set_id: str,
    *,
    name: str | None = None,
    station_ids: list[str] | None = None,
    wait: bool = False,
) -> dict[str, Any]:
    """Update a Family Wi-Fi device label/group via StationsService/UpdateStationSet."""
    gid = _require_non_empty(group_id, "group_id")
    sid = _require_non_empty(set_id, "set_id")
    mask_paths: list[str] = []
    label_name = ""
    if name is not None:
        label_name = _require_non_empty(name, "label name")
        mask_paths.append("name")
    members: list[str] = []
    if station_ids is not None:
        members = [_require_non_empty(s, "station_id") for s in station_ids]
        mask_paths.append("members")
    if not mask_paths:
        raise ValueError("Specify at least one of name or station_ids to update")

    # bvwm: #1 group_id, #2 set_id, #3 name, #4 repeated bvvu(#1 station_id), #5 FieldMask
    member_bytes = b"".join(encode_field_bytes(4, encode_field_string(1, st)) for st in members)
    payload = (
        encode_field_string(1, gid)
        + encode_field_string(2, sid)
        + (encode_field_string(3, label_name) if name is not None else b"")
        + member_bytes
        + encode_field_bytes(5, encode_field_mask(mask_paths))
    )
    summary = {
        "group_id": gid,
        "set_id": sid,
        "name": name,
        "station_ids": station_ids,
        "field_mask": mask_paths,
    }
    raw = client.grpc_unary(METHOD_UPDATE_STATION_SET, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def delete_station_set(
    client: GoogleWifiClient,
    group_id: str,
    set_id: str,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Delete a Family Wi-Fi device label/group via StationsService/DeleteStationSet."""
    gid = _require_non_empty(group_id, "group_id")
    sid = _require_non_empty(set_id, "set_id")
    # bvwb: #1 group_id, #2 set_id
    payload = encode_field_string(1, gid) + encode_field_string(2, sid)
    summary = {"group_id": gid, "set_id": sid}
    raw = client.grpc_unary(METHOD_DELETE_STATION_SET, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def set_content_filtering(
    client: GoogleWifiClient,
    group_id: str,
    station_set_ids: list[str],
    enabled: bool,
    *,
    create: bool = False,
) -> dict[str, Any]:
    """Enable or disable SafeSearch / adult content filtering via FamilyHubService."""
    gid = _require_non_empty(group_id, "group_id")
    sets = [_require_non_empty(s, "station_set_id") for s in station_set_ids]
    if not sets:
        raise ValueError("At least one station_set_id (label ID) is required")

    # Verified in aci.java:926 & b.java:cQ(): wire enum 1 = ENABLED, 2 = DISABLED
    mode_enum = 1 if enabled else 2
    # bvqg: #2 repeated string station_set_ids, #3 enum safe_filtering_mode
    policy = encode_repeated_string(2, sets) + encode_field_varint(3, mode_enum)

    if create:
        # bvqm: #1 group_id, #2 repeated bvqg
        payload = encode_field_string(1, gid) + encode_field_bytes(2, policy)
        method = METHOD_CREATE_CONTENT_FILTERING
    else:
        # bvqp: #1 group_id, #2 repeated bvqg, #3 FieldMask
        mask = encode_field_mask(["station_set_ids", "safe_filtering_mode", "domain_policies"])
        payload = (
            encode_field_string(1, gid)
            + encode_field_bytes(2, policy)
            + encode_field_bytes(3, mask)
        )
        method = METHOD_UPDATE_CONTENT_FILTERING

    summary = {
        "group_id": gid,
        "station_set_ids": sets,
        "safe_search_enabled": bool(enabled),
        "safe_filtering_mode": mode_enum,
        "create": bool(create),
    }
    raw = client.grpc_unary(method, payload, is_write=True, summary=summary)
    if isinstance(raw, dict):
        return raw
    return {"ok": True, "raw_hex": raw.hex()}


def set_family_blocking(
    client: GoogleWifiClient,
    group_id: str,
    blocked: bool,
    *,
    station_ids: list[str] | None = None,
    station_set_ids: list[str] | None = None,
    duration_minutes: int | None = None,
    wait: bool = False,
) -> dict[str, Any]:
    """Pause/unpause devices and/or Family Wi-Fi labels via FamilyHubService/UpdateStationBlocking."""
    gid = _require_non_empty(group_id, "group_id")
    stations = [_require_non_empty(s, "station_id") for s in (station_ids or [])]
    sets = [_require_non_empty(s, "station_set_id") for s in (station_set_ids or [])]
    if not (stations or sets):
        raise ValueError("Specify at least one station_id or station_set_id")

    end_secs = 0
    if duration_minutes is not None:
        if isinstance(duration_minutes, bool) or duration_minutes <= 0:
            raise ValueError(f"duration_minutes must be a positive integer (got {duration_minutes!r})")
        if not blocked:
            raise ValueError("duration_minutes may only be specified when blocked=True")
        end_secs = int(time.time()) + int(duration_minutes) * 60

    # Verified in akkq.java:180-207 & xlx.java:
    # bvqq: #1 group_id, #2 repeated station_set_ids, #3 repeated station_ids, #4 bool blocked, #5 Timestamp expiry
    ts_bytes = encode_timestamp(end_secs) if end_secs else b""
    payload = (
        encode_field_string(1, gid)
        + encode_repeated_string(2, sets)
        + encode_repeated_string(3, stations)
        + encode_field_bool(4, bool(blocked))
        + encode_field_bytes(5, ts_bytes, emit_empty=True)
    )
    summary = {
        "group_id": gid,
        "station_set_ids": sets,
        "station_ids": stations,
        "blocked": bool(blocked),
        "duration_minutes": duration_minutes,
        "expiry_epoch_seconds": end_secs or None,
    }
    raw = client.grpc_unary(METHOD_UPDATE_STATION_BLOCKING, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def get_ap_software_status(
    client: GoogleWifiClient,
    ap_version: str,
    ap_model_id: str,
) -> dict[str, Any]:
    """Check if a firmware update is required via VersionsService/GetApSoftwareStatus.

    Verified from adsj.java / aniq.java: bvwz takes #1 ap_version (e.g. '14150.376.32')
    and #2 ap_model_id (e.g. 'BREEZE').
    """
    ver = _require_non_empty(ap_version, "ap_version")
    model = _require_non_empty(ap_model_id, "ap_model_id")
    payload = encode_field_string(1, ver) + encode_field_string(2, model)
    summary = {"ap_version": ver, "ap_model_id": model}
    raw = client.grpc_unary(METHOD_GET_AP_SOFTWARE_STATUS, payload, is_write=False, summary=summary)
    if isinstance(raw, dict):
        return raw
    return parse_ap_software_status_response(raw)


def reboot_when_update_ready(client: GoogleWifiClient, group_id: str) -> dict[str, Any]:
    """Trigger mesh reboot when firmware update is ready via UtilityService/RebootGroupWhenUpdateReady."""
    gid = _require_non_empty(group_id, "group_id")
    payload = encode_field_string(1, gid)
    summary = {"group_id": gid}
    raw = client.grpc_unary(METHOD_REBOOT_WHEN_UPDATE_READY, payload, is_write=True, summary=summary)
    if isinstance(raw, dict):
        return raw
    return {"ok": True, "raw_hex": raw.hex()}


def get_group_ota_status(client: GoogleWifiClient, group_id: str) -> dict[str, Any]:
    """Fetch group firmware OTA status via FrontendGroupsService/GetGroupOTAStatus."""
    gid = _require_non_empty(group_id, "group_id")
    payload = encode_field_string(1, gid)
    summary = {"group_id": gid}
    raw = client.grpc_unary(METHOD_FE_GET_GROUP_OTA_STATUS, payload, is_write=False, summary=summary)
    if isinstance(raw, dict):
        return raw
    return parse_group_ota_status_response(raw)


def get_historical_usage(
    client: GoogleWifiClient,
    group_id: str,
    timezone: str = "UTC",
    *,
    include_series: bool = False,
) -> dict[str, Any]:
    """Fetch 1d/7d/30d network usage via FrontendMetricsService/GetHistoricalUsageMetrics."""
    gid = _require_non_empty(group_id, "group_id")
    tz = _require_non_empty(timezone, "timezone")
    payload = encode_field_string(1, gid) + encode_field_string(2, tz)
    summary = {"group_id": gid, "timezone": tz, "include_series": bool(include_series)}
    raw = client.grpc_unary(METHOD_FE_GET_HISTORICAL_USAGE, payload, is_write=False, summary=summary)
    if isinstance(raw, dict):
        return raw
    return parse_historical_usage_response(raw, include_series=include_series)


def get_station_historical_usage(
    client: GoogleWifiClient,
    group_id: str,
    timezone: str = "UTC",
    *,
    include_series: bool = False,
) -> dict[str, Any]:
    """Fetch per-device 1d/7d/30d usage via FrontendMetricsService/GetStationHistoricalUsageMetrics."""
    gid = _require_non_empty(group_id, "group_id")
    tz = _require_non_empty(timezone, "timezone")
    payload = encode_field_string(1, gid) + encode_field_string(2, tz)
    summary = {"group_id": gid, "timezone": tz, "include_series": bool(include_series)}
    raw = client.grpc_unary(
        METHOD_FE_GET_STATION_HISTORICAL_USAGE, payload, is_write=False, summary=summary
    )
    if isinstance(raw, dict):
        return raw
    return parse_station_historical_usage_response(raw, include_series=include_series)


def list_current_pauses(client: GoogleWifiClient, group_id: str) -> dict[str, Any]:
    """List currently paused stations via FrontendSchedulingService/ListCurrentPauses."""
    gid = _require_non_empty(group_id, "group_id")
    payload = encode_field_string(1, gid)
    summary = {"group_id": gid}
    raw = client.grpc_unary(METHOD_FE_LIST_CURRENT_PAUSES, payload, is_write=False, summary=summary)
    if isinstance(raw, dict):
        return raw
    return parse_list_current_pauses_response(raw)


def get_mesh_speedtest_results_grpc(client: GoogleWifiClient, group_id: str) -> dict[str, Any]:
    """Fetch historical mesh speed test results via InsightsService/GetMeshSpeedTestResults."""
    gid = _require_non_empty(group_id, "group_id")
    payload = encode_field_string(1, gid)
    summary = {"group_id": gid}
    raw = client.grpc_unary(METHOD_GET_MESH_SPEEDTEST_RESULTS, payload, is_write=False, summary=summary)
    if isinstance(raw, dict):
        return raw
    return parse_mesh_speedtest_results_response(raw)


def get_ppn(client: GoogleWifiClient, group_id: str) -> dict[str, Any]:
    """Fetch PPN (VPN) settings via NetworkSettingsService/GetPpn."""
    gid = _require_non_empty(group_id, "group_id")
    payload = encode_field_string(1, gid)
    summary = {"group_id": gid}
    raw = client.grpc_unary(METHOD_GET_PPN, payload, is_write=False, summary=summary)
    if isinstance(raw, dict):
        return raw
    return parse_ppn_response(raw)


def update_ppn_station_exclusion_rules(
    client: GoogleWifiClient,
    group_id: str,
    *,
    exclude_station_ids: list[str] | None = None,
    include_station_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Exclude or include stations in PPN via StationsService/UpdatePpnStationExclusionRules."""
    gid = _require_non_empty(group_id, "group_id")
    excludes = [_require_non_empty(s, "station_id") for s in (exclude_station_ids or [])]
    includes = [_require_non_empty(s, "station_id") for s in (include_station_ids or [])]
    if not (excludes or includes):
        raise ValueError("Specify at least one station_id to exclude or include")
    # bvwi: #1 group_id, #2 repeated excluded, #3 repeated included
    payload = (
        encode_field_string(1, gid)
        + encode_repeated_string(2, excludes)
        + encode_repeated_string(3, includes)
    )
    summary = {"group_id": gid, "exclude_station_ids": excludes, "include_station_ids": includes}
    raw = client.grpc_unary(METHOD_UPDATE_PPN_EXCLUSIONS, payload, is_write=True, summary=summary)
    if isinstance(raw, dict):
        return raw
    return {"ok": True, "raw_hex": raw.hex()}


def _parse_hhmm(value: str, label: str) -> tuple[int, int]:
    parts = value.strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"Invalid {label}: {value!r} (expected HH:MM)")
    hour, minute = int(parts[0]), int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"Invalid {label}: {value!r} (hour 0..23, minute 0..59)")
    return hour, minute


def _encode_blocking_schedule_policy(
    station_set_ids: list[str],
    name: str,
    days: list[str],
    start_hhmm: str,
    end_hhmm: str,
    timezone: str,
    *,
    policy_id: str = "",
) -> tuple[bytes, dict[str, Any]]:
    sets = [_require_non_empty(s, "station_set_id") for s in station_set_ids]
    if not sets:
        raise ValueError("At least one station_set_id (label ID) is required")
    clean_name = _require_non_empty(name, "schedule name")
    clean_tz = _require_non_empty(timezone, "timezone")
    if not days:
        raise ValueError("At least one day of week is required")
    day_nums: list[int] = []
    for d in days:
        key = d.strip().lower()
        if key not in DAY_OF_WEEK:
            raise ValueError(f"Invalid day of week: {d!r}")
        day_nums.append(DAY_OF_WEEK[key])
    sh, sm = _parse_hhmm(start_hhmm, "start time")
    eh, em = _parse_hhmm(end_hhmm, "end time")
    if (sh, sm) == (eh, em):
        raise ValueError("Schedule start time and end time cannot be identical")

    wraps_midnight = (sh * 60 + sm) > (eh * 60 + em)
    start_tod = encode_field_varint(1, sh) + encode_field_varint(2, sm)
    end_tod = encode_field_varint(1, eh) + encode_field_varint(2, em)

    window_bytes = bytearray()
    for start_day in day_nums:
        end_day = ((start_day % 7) + 1) if wraps_midnight else start_day
        # bvvq: #1 start_day, #2 start_tod(bvnm), #3 end_day, #4 end_tod(bvnm)
        w = (
            encode_field_varint(1, start_day)
            + encode_field_bytes(2, start_tod, emit_empty=True)
            + encode_field_varint(3, end_day)
            + encode_field_bytes(4, end_tod, emit_empty=True)
        )
        window_bytes.extend(encode_field_bytes(3, w))

    # bvvp: #1 name, #2 timezone, #3 repeated bvvq
    sched_msg = (
        encode_field_string(1, clean_name)
        + encode_field_string(2, clean_tz)
        + bytes(window_bytes)
    )
    # bvqf: #1 policy_id (optional on create), #2 repeated station_set_ids, #3 bvvp
    policy_msg = (
        (encode_field_string(1, policy_id) if policy_id else b"")
        + encode_repeated_string(2, sets)
        + encode_field_bytes(3, sched_msg)
    )
    summary = {
        "policy_id": policy_id or None,
        "station_set_ids": sets,
        "name": clean_name,
        "days": [d.strip().lower() for d in days],
        "start": f"{sh:02d}:{sm:02d}",
        "end": f"{eh:02d}:{em:02d}",
        "wraps_midnight": wraps_midnight,
        "timezone": clean_tz,
    }
    return policy_msg, summary


def create_blocking_schedule(
    client: GoogleWifiClient,
    group_id: str,
    station_set_ids: list[str],
    name: str,
    days: list[str],
    start_hhmm: str,
    end_hhmm: str,
    timezone: str = "UTC",
) -> dict[str, Any]:
    """Create a Family Wi-Fi pause schedule via FamilyHubService/CreateBlockingSchedule."""
    gid = _require_non_empty(group_id, "group_id")
    policy_msg, summary = _encode_blocking_schedule_policy(
        station_set_ids, name, days, start_hhmm, end_hhmm, timezone
    )
    # bvql: #1 group_id, #2 bvqf
    payload = encode_field_string(1, gid) + encode_field_bytes(2, policy_msg)
    raw = client.grpc_unary(
        METHOD_CREATE_BLOCKING_SCHEDULE,
        payload,
        is_write=True,
        summary={"group_id": gid, **summary},
    )
    if isinstance(raw, dict):
        return raw
    return {"ok": True, "raw_hex": raw.hex()}


def update_blocking_schedule(
    client: GoogleWifiClient,
    group_id: str,
    policy_id: str,
    station_set_ids: list[str],
    name: str,
    days: list[str],
    start_hhmm: str,
    end_hhmm: str,
    timezone: str = "UTC",
) -> dict[str, Any]:
    """Update a Family Wi-Fi pause schedule via FamilyHubService/UpdateBlockingSchedule."""
    gid = _require_non_empty(group_id, "group_id")
    pid = _require_non_empty(policy_id, "policy_id")
    policy_msg, summary = _encode_blocking_schedule_policy(
        station_set_ids, name, days, start_hhmm, end_hhmm, timezone, policy_id=pid
    )
    mask = encode_field_mask(["station_set_ids", "schedule.name", "schedule.time_zone", "schedule.intervals"])
    # bvqo: #1 group_id, #2 bvqf, #3 FieldMask
    payload = (
        encode_field_string(1, gid)
        + encode_field_bytes(2, policy_msg)
        + encode_field_bytes(3, mask)
    )
    raw = client.grpc_unary(
        METHOD_UPDATE_BLOCKING_SCHEDULE,
        payload,
        is_write=True,
        summary={"group_id": gid, **summary},
    )
    if isinstance(raw, dict):
        return raw
    return {"ok": True, "raw_hex": raw.hex()}


def delete_blocking_schedule(
    client: GoogleWifiClient,
    group_id: str,
    policy_id: str,
) -> dict[str, Any]:
    """Delete a Family Wi-Fi pause schedule via FamilyHubService/DeleteBlockingSchedule."""
    gid = _require_non_empty(group_id, "group_id")
    pid = _require_non_empty(policy_id, "policy_id")
    # bvqn: #1 group_id, #2 policy_id
    payload = encode_field_string(1, gid) + encode_field_string(2, pid)
    summary = {"group_id": gid, "policy_id": pid}
    raw = client.grpc_unary(METHOD_DELETE_BLOCKING_SCHEDULE, payload, is_write=True, summary=summary)
    if isinstance(raw, dict):
        return raw
    return {"ok": True, "raw_hex": raw.hex()}


def mesh_send_command(
    client: GoogleWifiClient,
    structure_id: str,
    target_path: str,
    command_type: str,
    payload_bytes: bytes = b"",
    *,
    is_write: bool = True,
) -> dict[str, Any]:
    """Send a Home Graph / Matter trait command via MeshInteractionService/SendCommands.

    Uses oauth_scope='oauth2:https://www.googleapis.com/auth/homegraph'.
    Verified from alig.java & abnv.java:
      bryy: #1 brzb(target: #1 structure_id, #2 resource_type=1), #2 brzp(#1 repeated brzk)
      brzk: #1 target_path, #2 brzr(#1 command_type, #2 base64_payload, #5 google.protobuf.Any)
    """
    struct = _require_non_empty(structure_id, "structure_id")
    tpath = _require_non_empty(target_path, "target_path")
    ctype = _require_non_empty(command_type, "command_type")
    type_url = ctype if ctype.startswith("type.googleapis.com/") else f"type.googleapis.com/{ctype}"
    bare_type = ctype.removeprefix("type.googleapis.com/")

    any_msg = encode_field_string(1, type_url) + encode_field_bytes(2, payload_bytes, emit_empty=True)
    cmd_payload = (
        encode_field_string(1, bare_type)
        + encode_field_string(2, base64.b64encode(payload_bytes).decode("ascii"))
        + encode_field_bytes(5, any_msg, emit_empty=True)
    )
    cmd = encode_field_string(1, tpath) + encode_field_bytes(2, cmd_payload)
    batch = encode_field_bytes(1, cmd)
    header = encode_field_string(1, struct) + encode_field_varint(2, 1)
    payload = encode_field_bytes(1, header) + encode_field_bytes(2, batch)
    summary = {
        "structure_id": struct,
        "target_path": tpath,
        "command_type": bare_type,
        "payload_bytes_len": len(payload_bytes),
    }
    raw = client.grpc_unary(
        METHOD_MESH_SEND_COMMANDS,
        payload,
        is_write=is_write,
        summary=summary,
        oauth_scope=HOMEGRAPH_OAUTH_SCOPE,
    )
    if isinstance(raw, dict):
        return raw
    return parse_mesh_send_commands_response(raw)


def delete_prioritized_station_grpc(
    client: GoogleWifiClient,
    group_id: str,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Clear current prioritized station via NetworkSettingsService/DeletePrioritizedStation."""
    gid = _require_non_empty(group_id, "group_id")
    # bvtg: #1 string group_id
    payload = encode_field_string(1, gid)
    summary = {"group_id": gid}
    raw = client.grpc_unary(METHOD_DELETE_PRIORITIZED_STATION, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def enable_local_speedtest(
    client: GoogleWifiClient,
    root_ap_id: str,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Enable local speed test server on the root AP via NetworkSettingsService/EnableLocalSpeedTest."""
    ap_id = _require_non_empty(root_ap_id, "root_ap_id")
    # bvti: #1 string root_ap_id
    payload = encode_field_string(1, ap_id)
    summary = {"root_ap_id": ap_id}
    raw = client.grpc_unary(METHOD_ENABLE_LOCAL_SPEEDTEST, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def start_mesh_speedtest_grpc(
    client: GoogleWifiClient,
    leaf_ap_id: str,
    root_ap_id: str,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Start a mesh speed test between a leaf AP and root AP via StartMeshSpeedTest."""
    leaf = _require_non_empty(leaf_ap_id, "leaf_ap_id")
    root = _require_non_empty(root_ap_id, "root_ap_id")
    # bvtp: #1 string leaf_ap_id, #2 string root_ap_id
    payload = encode_field_string(1, leaf) + encode_field_string(2, root)
    summary = {"leaf_ap_id": leaf, "root_ap_id": root}
    raw = client.grpc_unary(METHOD_START_MESH_SPEEDTEST, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def run_mesh_speedtest_grpc(
    client: GoogleWifiClient,
    group_id: str,
    root_ap_id: str,
    leaf_ap_ids: list[str],
    *,
    wait: bool = True,
) -> dict[str, Any]:
    """Run Google Home's 2-step gRPC mesh speed test flow (adfj.a) and return results.

    Step 1: EnableLocalSpeedTest(root_ap_id)
    Step 2: StartMeshSpeedTest(leaf_ap_id, root_ap_id) for each leaf AP
    Step 3: InsightsService/GetMeshSpeedTestResults(group_id) (skipped in dry-run)
    """
    gid = _require_non_empty(group_id, "group_id")
    root = _require_non_empty(root_ap_id, "root_ap_id")
    leaves = [_require_non_empty(ap, "leaf_ap_id") for ap in leaf_ap_ids]
    if not leaves:
        raise ValueError("At least one leaf_ap_id is required for mesh speed test")

    enable_res = enable_local_speedtest(client, root, wait=wait)
    leaf_tests = [start_mesh_speedtest_grpc(client, leaf, root, wait=wait) for leaf in leaves]
    if client.dry_run:
        return {
            "dry_run": True,
            "transport": "grpc",
            "group_id": gid,
            "root_ap_id": root,
            "leaf_ap_ids": leaves,
            "steps": [enable_res, *leaf_tests],
        }
    results = get_mesh_speedtest_results_grpc(client, gid)
    return {
        "group_id": gid,
        "root_ap_id": root,
        "enable_local_speedtest": enable_res,
        "mesh_tests": dict(zip(leaves, leaf_tests)),
        "results": results,
    }


def start_wan_speedtest_grpc(
    client: GoogleWifiClient,
    group_id: str,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Start a WAN speed test via NetworkSettingsService/StartWanSpeedTest."""
    gid = _require_non_empty(group_id, "group_id")
    # bvtr: #1 string group_id
    payload = encode_field_string(1, gid)
    summary = {"group_id": gid}
    raw = client.grpc_unary(METHOD_START_WAN_SPEEDTEST, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def set_bridge_mode(
    client: GoogleWifiClient,
    ap_id: str,
    enabled: bool,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Switch a standalone root AP between Bridge Mode and NAT via UpdateBridgeMode.

    Google Home only permits Bridge Mode on a single standalone router
    (accessPoints.size() == 1, isGroupRoot == true, Guest Wi-Fi disabled).
    """
    aid = _require_non_empty(ap_id, "ap_id")
    # bvtv: #1 string ap_id, #2 bool is_bridged (true=BRIDGE, false=NAT)
    payload = encode_field_string(1, aid) + encode_field_bool(2, bool(enabled))
    summary = {"ap_id": aid, "bridge_mode": bool(enabled), "mode": "bridge" if enabled else "nat"}
    raw = client.grpc_unary(METHOD_UPDATE_BRIDGE_MODE, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def update_mesh_network(
    client: GoogleWifiClient,
    group_id: str,
    *,
    wait: bool = False,
) -> dict[str, Any]:
    """Trigger mesh network configuration update via NetworkSettingsService/UpdateMeshNetwork."""
    gid = _require_non_empty(group_id, "group_id")
    # bvuj: #1 string group_id
    payload = encode_field_string(1, gid)
    summary = {"group_id": gid}
    raw = client.grpc_unary(METHOD_UPDATE_MESH_NETWORK, payload, is_write=True, summary=summary)
    return _finalize_op_response(client, raw, wait=wait)


def rename_station(
    client: GoogleWifiClient,
    group_id: str,
    station_id: str,
    name: str,
) -> dict[str, Any]:
    """Rename a connected client device via StationsService/UpdateStationName."""
    gid = _require_non_empty(group_id, "group_id")
    sid = _require_non_empty(station_id, "station_id")
    clean_name = _require_non_empty(name, "name")
    # bvwk: #1 string group_id, #2 string station_id, #3 string friendly_name
    payload = (
        encode_field_string(1, gid)
        + encode_field_string(2, sid)
        + encode_field_string(3, clean_name)
    )
    summary = {"group_id": gid, "station_id": sid, "name": clean_name}
    raw = client.grpc_unary(METHOD_UPDATE_STATION_NAME, payload, is_write=True, summary=summary)
    if isinstance(raw, dict):
        return raw
    return {"ok": True, "raw_hex": raw.hex()}


def resolve_pref_selector(selector: str | int) -> tuple[str, int]:
    """Resolve a selector alias (e.g. 'qos') or integer (e.g. 82) to (name, bcla_id)."""
    if isinstance(selector, int):
        for name, sid in PREF_SELECTORS.items():
            if sid == selector:
                return name, sid
        return str(selector), selector
    text = str(selector).strip().lower().replace("_", "-")
    if text.isdigit():
        return resolve_pref_selector(int(text))
    if text in PREF_SELECTORS:
        return text, PREF_SELECTORS[text]
    valid = ", ".join(sorted(PREF_SELECTORS))
    raise ValueError(f"Unknown preference selector {selector!r}. Choose one of: {valid}, or an integer ID.")


def resolve_pref_category(category: str | int, selector: str | int | None = None) -> tuple[str, int, str | None]:
    """Resolve a category alias or integer to (name, bckz_id, default_selector_name)."""
    if isinstance(category, int):
        name = PREF_CATEGORY_NAMES.get(category, str(category))
        sel = PREF_CATEGORIES[name][0] if name in PREF_CATEGORIES else (resolve_pref_selector(selector)[0] if selector is not None else None)
        return name, category, sel
    text = str(category).strip().lower().replace("-", "_")
    if text.isdigit():
        return resolve_pref_category(int(text), selector=selector)
    if text in PREF_CATEGORIES:
        sel_name, cid = PREF_CATEGORIES[text]
        return text, cid, sel_name
    valid = ", ".join(sorted(PREF_CATEGORIES))
    raise ValueError(f"Unknown preference category {category!r}. Choose one of: {valid}, or an integer ID.")


def resolve_structure_id(
    client: GoogleWifiClient,
    group_id: str,
    *,
    allow_placeholder: bool = False,
) -> str:
    """Resolve Home Graph hgsStructureId from GET /v2/groups."""
    if allow_placeholder and client.dry_run:
        return "<structure_id>"
    groups = client.get_groups().get("groups", [])
    target = next((g for g in groups if g.get("id") == group_id), None)
    if not target:
        raise ValueError(f"Group {group_id} not found.")
    sid = str(target.get("hgsStructureId") or "").strip()
    if not sid:
        raise ValueError(f"Group {group_id} did not include hgsStructureId.")
    return sid


def get_user_preferences(
    client: GoogleWifiClient,
    group_id: str,
    selector: str | int,
    *,
    structure_id: str | None = None,
) -> dict[str, Any]:
    """Fetch a Home Graph preference tree via UsersService/GetUserPreferences (read-only)."""
    sel_name, sel_id = resolve_pref_selector(selector)
    sid = structure_id or resolve_structure_id(client, group_id, allow_placeholder=client.dry_run)
    payload = encode_get_user_preferences_request(sid, sel_id)
    summary = {"selector": sel_name, "selector_id": sel_id, "structure_id": sid}
    try:
        raw = client.grpc_unary(
            METHOD_GET_USER_PREFERENCES,
            payload,
            is_write=False,
            summary=summary,
            oauth_scope=HOMEGRAPH_OAUTH_SCOPE,
        )
    except Exception as exc:
        if "INTERNAL" in str(exc).upper():
            return {
                "selector": sel_name,
                "selector_id": sel_id,
                "supported": False,
                "error": str(exc),
                "items": [],
                "roots": [],
            }
        raise
    if isinstance(raw, dict):
        return raw
    parsed = parse_user_preferences_response(raw)
    for item in parsed["items"]:
        if item["category_id"] in PREF_CATEGORY_NAMES:
            item["alias"] = PREF_CATEGORY_NAMES[item["category_id"]]
    return {
        "selector": sel_name,
        "selector_id": sel_id,
        "supported": True,
        **parsed,
    }


def set_user_preference(
    client: GoogleWifiClient,
    group_id: str,
    selector: str | int,
    category: str | int,
    enabled: bool,
    *,
    structure_id: str | None = None,
    raw_bcli_hex: str | None = None,
) -> dict[str, Any]:
    """Toggle a Home Graph user preference via UsersService/SetUserPreferences.

    Preserves exact bcli bytes from GetUserPreferences when running live.
    """
    sel_name, sel_id = resolve_pref_selector(selector)
    cat_name, cat_id, _ = resolve_pref_category(category, selector=sel_name)
    sid = structure_id or resolve_structure_id(client, group_id, allow_placeholder=client.dry_run)

    bcli_hex = raw_bcli_hex or ""
    if not client.dry_run and not bcli_hex:
        current = get_user_preferences(client, group_id, sel_id, structure_id=sid)
        if not current.get("supported", True):
            raise ValueError(f"Preference selector '{sel_name}' ({sel_id}) is not supported on this hardware.")
        match = next((it for it in current.get("items", []) if it["category_id"] == cat_id), None)
        if not match:
            avail = ", ".join(f"{it.get('alias') or it['category_id']} ({it['title']})" for it in current.get("items", []))
            raise ValueError(
                f"Preference category '{cat_name}' ({cat_id}) was not returned under selector '{sel_name}'. Available: {avail or 'none'}"
            )
        bcli_hex = str(match.get("bcli_hex") or "")

    updates = [{"category_id": cat_id, "enabled": bool(enabled), "bcli_hex": bcli_hex}]
    payload = encode_set_user_preferences_request(sid, sel_id, updates)
    summary = {
        "selector": sel_name,
        "selector_id": sel_id,
        "category": cat_name,
        "category_id": cat_id,
        "enabled": bool(enabled),
        "structure_id": sid,
    }
    raw = client.grpc_unary(
        METHOD_SET_USER_PREFERENCES,
        payload,
        is_write=True,
        summary=summary,
        oauth_scope=HOMEGRAPH_OAUTH_SCOPE,
    )
    if isinstance(raw, dict):
        return raw
    parsed = parse_set_user_preferences_response(raw)
    for item in parsed["items"]:
        if item["category_id"] in PREF_CATEGORY_NAMES:
            item["alias"] = PREF_CATEGORY_NAMES[item["category_id"]]
    return {"selector": sel_name, "category": cat_name, "enabled": bool(enabled), **parsed}


def set_qos_activity(
    client: GoogleWifiClient,
    group_id: str,
    activity: str,
    enabled: bool,
    *,
    structure_id: str | None = None,
) -> dict[str, Any]:
    """Toggle a Preferred Activity QoS flag (video_conferencing, gaming, or voip)."""
    key = activity.strip().lower().replace("-", "_")
    if key not in ("video_conferencing", "gaming", "voip"):
        raise ValueError("activity must be one of: video_conferencing, gaming, voip")
    return set_user_preference(client, group_id, "qos", key, enabled, structure_id=structure_id)
