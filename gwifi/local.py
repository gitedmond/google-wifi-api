"""Local Google Wifi / Nest Wifi router API client (HTTP :80 / HTTPS :8443 /api/v1/).

Endpoints, headers, and JSON payloads are derived from static reverse engineering
of Google Home 4.42.29.2 (adbn, adch, adci, adcj, aoei, aci.ab).
"""

from __future__ import annotations

import ipaddress
import warnings
from typing import Any

import requests
from urllib3.exceptions import InsecureRequestWarning

from .auth import (
    GoogleWifiApiError,
    GoogleWifiAuthError,
    GoogleWifiError,
    GoogleWifiForbiddenError,
)
from .client import GoogleWifiClient, redact_sensitive

DEFAULT_ROUTER_IP = "192.168.86.1"
LOCAL_ORIGIN = "https://www.google.com"
WAN_MODES = ("dhcp", "pppoe", "static")


def _validate_ipv4(value: str, label: str = "IPv4 address") -> str:
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid {label}: {value!r}") from exc


def _validate_netmask(value: str) -> str:
    mask_str = _validate_ipv4(value, "netmask")
    try:
        network = ipaddress.IPv4Network(f"0.0.0.0/{mask_str}", strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid netmask: {mask_str}") from exc
    if str(network.netmask) != mask_str:
        raise ValueError(f"Non-contiguous netmask: {mask_str}")
    return mask_str


def _build_base_url(router_ip: str, *, use_https: bool) -> str:
    ip = _validate_ipv4(router_ip, "router IPv4 address")
    if use_https:
        return f"https://{ip}:8443/api/v1"
    return f"http://{ip}/api/v1"


def _check_local_status(status: int) -> None:
    if status == 401:
        raise GoogleWifiAuthError(f"Local router authorization failed (HTTP {status})", status=status)
    if status == 403:
        raise GoogleWifiForbiddenError(f"Local router request forbidden (HTTP {status})", status=status)
    if status >= 400:
        raise GoogleWifiApiError(f"Local router API returned HTTP {status}", status=status)


def _send_local_request(
    sess: requests.Session,
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    json_body: dict[str, Any] | None = None,
    use_https: bool = False,
    timeout: int = 10,
) -> requests.Response:
    kwargs: dict[str, Any] = {
        "headers": headers,
        "timeout": timeout,
    }
    if json_body is not None:
        kwargs["json"] = json_body
    if use_https:
        kwargs["verify"] = False
    try:
        if use_https:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", InsecureRequestWarning)
                return sess.request(method, url, **kwargs)
        return sess.request(method, url, **kwargs)
    except requests.RequestException as exc:
        raise GoogleWifiApiError(f"Local router request failed ({url}): {exc}") from exc


def resolve_root_ap_local_info(client: GoogleWifiClient, group_id: str) -> tuple[str, str]:
    """Return (router_lan_ip, local_authorization_token) for a group's root AP."""
    groups = client.get_groups().get("groups", [])
    target = next((g for g in groups if g.get("id") == group_id), None)
    if not target:
        raise GoogleWifiError(f"Group {group_id} not found.")
    lan_ip = (
        ((target.get("groupSettings") or {}).get("lanSettings") or {}).get("ipAddress")
        or DEFAULT_ROUTER_IP
    )
    aps = target.get("accessPoints") or []
    root = next(
        (a for a in aps if (a.get("accessPointProperties") or {}).get("isGroupRoot")),
        aps[0] if aps else None,
    )
    if not root:
        raise GoogleWifiError(f"No access points found in group {group_id}.")
    token = str((root.get("accessPointProperties") or {}).get("localAuthorizationToken") or "")
    return str(lan_ip), token


def get_local_status(
    router_ip: str = DEFAULT_ROUTER_IP,
    *,
    local_auth_token: str | None = None,
    use_https: bool = False,
    timeout: int = 10,
    session: requests.Session | None = None,
    redact: bool = True,
) -> dict[str, Any]:
    """Fetch GET /api/v1/status directly from a Google Wifi / Nest Wifi router."""
    https = bool(use_https or local_auth_token)
    url = f"{_build_base_url(router_ip, use_https=https)}/status"
    headers = {"Origin": LOCAL_ORIGIN}
    if local_auth_token:
        headers["cast-local-authorization-token"] = local_auth_token

    sess = session or requests.Session()
    resp = _send_local_request(
        sess, "GET", url, headers=headers, use_https=https, timeout=timeout
    )
    _check_local_status(resp.status_code)
    try:
        data = resp.json()
    except ValueError as exc:
        raise GoogleWifiApiError(f"Invalid JSON from local router API: {exc}") from exc
    if not isinstance(data, dict):
        data = {"data": data}
    return redact_sensitive(data) if redact else data


def set_wan_config(
    router_ip: str,
    mode: str,
    *,
    local_auth_token: str | None = None,
    username: str = "",
    password: str = "",
    ip_address: str = "",
    netmask: str = "",
    gateway: str = "",
    dry_run: bool = False,
    timeout: int = 10,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    """Configure WAN mode (dhcp, pppoe, static) via local POST /api/v1/wan-configuration."""
    mode_key = (mode or "").strip().lower()
    if mode_key not in WAN_MODES:
        raise ValueError(f"Invalid WAN mode: {mode!r} (expected dhcp, pppoe, or static)")

    body: dict[str, Any]
    if mode_key == "dhcp":
        body = {"type": "dhcp"}
    elif mode_key == "pppoe":
        clean_user = (username or "").strip()
        if not clean_user:
            raise ValueError("PPPoE mode requires a non-empty username")
        if not password:
            raise ValueError("PPPoE mode requires a non-empty password")
        body = {"type": "pppoe", "username": clean_user, "password": password}
    else:
        wan_ip = _validate_ipv4(ip_address, "WAN IPv4 address")
        mask = _validate_netmask(netmask)
        gw = _validate_ipv4(gateway, "WAN gateway IPv4 address")
        body = {"type": "static", "ipAddress": wan_ip, "netmask": mask, "gateway": gw}

    https = bool(local_auth_token or dry_run)
    url = f"{_build_base_url(router_ip, use_https=https)}/wan-configuration"
    headers = {
        "Origin": LOCAL_ORIGIN,
        "X-XSRF-Protection": "1",
        "Content-Type": "application/json",
    }
    if local_auth_token:
        headers["cast-local-authorization-token"] = local_auth_token

    if dry_run:
        redacted_headers = {
            k: ("<REDACTED>" if k.lower() == "cast-local-authorization-token" else v)
            for k, v in headers.items()
        }
        redacted_body = {
            k: ("<REDACTED>" if k.lower() == "password" else v) for k, v in body.items()
        }
        return {
            "dry_run": True,
            "method": "POST",
            "url": url,
            "headers": redacted_headers,
            "body": redacted_body,
        }

    sess = session or requests.Session()
    resp = _send_local_request(
        sess,
        "POST",
        url,
        headers=headers,
        json_body=body,
        use_https=https,
        timeout=timeout,
    )
    _check_local_status(resp.status_code)
    parsed: Any = None
    if resp.text:
        try:
            parsed = resp.json()
        except ValueError:
            parsed = resp.text
    return {
        "ok": True,
        "status": resp.status_code,
        "url": url,
        "mode": mode_key,
        "response": redact_sensitive(parsed) if isinstance(parsed, (dict, list)) else parsed,
    }
