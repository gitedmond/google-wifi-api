"""Guarded DHCP reservations: preview, request the write once, then confirm by reading the network back."""

from __future__ import annotations

import ipaddress
from typing import Any

from . import settings
from .auth import GoogleWifiError
from .client import GoogleWifiClient

_MESSAGES = {
    "planned": "All checks passed. Nothing was sent.",
    "unchanged": "This reservation already exists. Nothing was sent.",
    "confirmed": "The write completed and a new read shows the reservation.",
    "unconfirmed": "The write was requested once, but its outcome is not proven. Preview again to check.",
}


class ReservationRefused(GoogleWifiError):
    """A check failed before anything was sent."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"{reason} Nothing was sent.")


def _field(container: dict[str, Any], key: str, kind: type) -> Any:
    """Read a required field: missing or malformed means unknown, never an empty default."""
    value = container.get(key)
    if not isinstance(value, kind) or (kind is list and not all(isinstance(item, dict) for item in value)):
        raise ReservationRefused(f"The service returned no usable `{key}`.")
    return value


def _ipv4(value: Any, label: str) -> ipaddress.IPv4Address:
    try:
        return ipaddress.IPv4Address(value if isinstance(value, str) else "")
    except ValueError as exc:
        raise ReservationRefused(f"The {label} is not a valid IPv4 address.") from exc


def _read_group(client: GoogleWifiClient, group_id: str | None) -> dict[str, Any]:
    """Return the network with this exact ID, or the account's only network when no ID is given."""
    groups = _field(client.get_groups(), "groups", list)
    matches = [group for group in groups if group_id is None or group.get("id") == group_id]
    if len(matches) != 1 or not _field(matches[0], "id", str):
        raise ReservationRefused("Select exactly one network by its group ID (see `gwifi groups`).")
    return matches[0]


def _read_reservations(group: dict[str, Any]) -> dict[str, ipaddress.IPv4Address]:
    """Map station IDs to reserved addresses, refusing a missing, malformed or contradictory list."""
    group_settings = _field(group, "groupSettings", dict)
    lan = _field(group_settings, "lanSettings", dict)
    sources = [
        {
            (_field(entry, "stationId", str), _ipv4(entry.get("ipAddress"), "address of an existing reservation"))
            for entry in _field(holder, key, list)
        }
        for holder, key in ((lan, "staticIpMappings"), (group_settings, "staticIpAssignments"))
        if key in holder
    ]
    if not sources:
        raise ReservationRefused("The service returned no reservation list, so existing reservations are unknown.")
    known = dict(sources[0])
    if sources[0] != sources[-1] or "" in known or not len(sources[0]) == len(known) == len(set(known.values())):
        raise ReservationRefused("The existing reservations are malformed or contradictory.")
    return known


def _check_address(
    group: dict[str, Any], stations: list[dict[str, Any]], station: dict[str, Any], address: ipaddress.IPv4Address
) -> None:
    """Refuse an address that is not a free host address of this network."""
    lan = _field(_field(group, "groupSettings", dict), "lanSettings", dict)
    router, netmask = _ipv4(lan.get("ipAddress"), "router address"), _ipv4(lan.get("netmask"), "netmask")
    try:
        network = ipaddress.IPv4Network(f"{router}/{netmask}", strict=False)
        if network.netmask != netmask or network.prefixlen == 0:  # inverted or empty mask
            raise ValueError
    except ValueError as exc:
        raise ReservationRefused("The netmask is not usable.") from exc
    if address not in network or address in (router, network.network_address, network.broadcast_address):
        raise ReservationRefused("The address is not a usable host address of this network.")

    # Only an explicit `connected: false` shows that a neighbour no longer uses its last address.
    neighbours = [other for other in stations if other is not station and other.get("connected") is not False]
    neighbours += [_field(ap, "accessPointProperties", dict) for ap in _field(group, "accessPoints", list)]
    used = {_ipv4(other["ipAddress"], "address of another device") for other in neighbours if other.get("ipAddress")}
    if address in used:
        raise ReservationRefused("The address is in use by another device.")


def reserve_ip(
    client: GoogleWifiClient,
    group_id: str | None,
    station_id: str,
    ip_address: str | None = None,
    *,
    apply: bool = False,
) -> dict[str, Any]:
    """Preview one DHCP reservation, or create it with ``apply=True``, without replacing another.

    ``group_id`` must match exactly; ``None`` is accepted only when the account has a single network.
    ``ip_address`` defaults to the current address of the station, which must then be connected.

    The returned ``status`` is ``planned``, ``unchanged``, ``confirmed`` or ``unconfirmed``. Only
    ``confirmed`` means that the write completed *and* that a new read shows this reservation next to
    every earlier one. ``GoogleWifiError`` is raised when a check fails before anything is sent.

    The write is requested once. The client may repeat a request that the service rejected as
    unauthenticated, as it does for every command; a timeout or a lost reply is never retried.
    """
    try:
        group = _read_group(client, group_id)
        group_id = group["id"]
        stations = _field(client.get_stations(group_id), "stations", list)
    except OSError as exc:  # network failures from requests or from the token refresh
        raise ReservationRefused(f"The network state could not be read ({type(exc).__name__}).") from exc
    before = _read_reservations(group)

    matches = [station for station in stations if station.get("id") == station_id]
    if len(matches) != 1 or not station_id:
        raise ReservationRefused("Select exactly one station by its ID (see `gwifi devices`).")
    if ip_address is None:
        if matches[0].get("connected") is not True:
            raise ReservationRefused("The station is not reported as connected: choose the address explicitly.")
        ip_address = matches[0].get("ipAddress")
    address = _ipv4(ip_address, "requested address")

    def outcome(
        status: str, write: str = "not_sent", readback: str | None = None, error: str | None = None
    ) -> dict[str, Any]:
        return {
            "status": status,
            "group_id": group_id,
            "station_id": station_id,
            "ip_address": str(address),
            "write": write,
            "readback": readback,
            "error": error,
            "message": _MESSAGES[status],
        }

    if before.get(station_id) == address:
        return outcome("unchanged")
    if station_id in before:
        raise ReservationRefused("The station already has a different reservation, which was left as is.")
    if address in before.values():
        raise ReservationRefused("The address is already reserved for another station.")
    _check_address(group, stations, matches[0], address)
    if apply is not True or client.dry_run:
        return outcome("planned")

    error = None
    try:
        reply = settings.set_static_ip(client, group_id, station_id, str(address), wait=True)
        completed = reply.get("operation_final", {}).get("operationState") == "DONE"
    except Exception as exc:  # sent or not, the outcome is unknown: read back, never retry
        completed, error = False, type(exc).__name__
    try:
        after = _read_reservations(_read_group(client, group_id))
        readback = "match" if {**before, station_id: address}.items() <= after.items() else "mismatch"
    except Exception as exc:
        readback, error = "unavailable", error or type(exc).__name__
    return outcome(
        "confirmed" if completed and readback == "match" else "unconfirmed",
        "completed" if completed else "unknown",
        readback,
        error,
    )
