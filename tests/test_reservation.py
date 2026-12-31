"""Offline tests for guarded DHCP reservations (`gwifi/reservation.py` and `gwifi reserve-ip`).

The real client and settings code run; only the HTTP session, gRPC channel and token mint are fake.
"""

from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import grpc
import pytest
import requests

from gwifi import reservation, settings
from gwifi.cli import main
from gwifi.client import GoogleWifiClient
from gwifi.proto_wire import decode_fields, encode_field_bytes, encode_field_string

GROUP = "net-1"
STATION = "st-printer"
CURRENT_IP = "192.168.86.40"
FREE_IP = "192.168.86.51"
OPERATION_REPLY = encode_field_bytes(1, encode_field_string(1, "op-1"))


def network(group_id: str) -> dict:
    return {
        "id": group_id,
        "accessPoints": [
            {"id": "ap-root", "accessPointProperties": {"ipAddress": "192.168.86.1"}},
            {"id": "ap-leaf", "accessPointProperties": {"ipAddress": "192.168.86.2"}},
            {"id": "ap-offline", "accessPointProperties": {}},
        ],
        "groupSettings": {
            "lanSettings": {
                "ipAddress": "192.168.86.1",
                "netmask": "255.255.255.0",
                "staticIpMappings": [{"stationId": "st-nas", "ipAddress": "192.168.86.20"}],
            }
        },
    }


class RpcFailure(grpc.RpcError):
    def __init__(self, code: grpc.StatusCode) -> None:
        self._code = code

    def code(self) -> grpc.StatusCode:
        return self._code

    def details(self) -> str:
        return "simulated"


class FakeCloud:
    """In-memory service behind the client's network boundaries."""

    def __init__(self) -> None:
        self.replies: dict = {
            "groups": {"groups": [network(GROUP)]},
            f"groups/{GROUP}/stations": {
                "stations": [
                    {"id": STATION, "ipAddress": CURRENT_IP, "connected": True},
                    {"id": "st-nas", "ipAddress": "192.168.86.20", "connected": True},
                    {"id": "st-old-phone", "ipAddress": "192.168.86.77", "connected": False},
                    {"id": "st-no-lease", "connected": True},
                ]
            },
            "operations/op-1": {"operationState": "DONE"},
        }
        self.script: list = []  # behaviour of the next gRPC attempts; accept() once exhausted
        self.verbs: set[str] = set()
        self.sent: list[tuple] = []

    @property
    def groups(self) -> list:
        return self.replies["groups"]["groups"]

    @property
    def lan(self) -> dict:
        return self.groups[0]["groupSettings"]["lanSettings"]

    @property
    def reserved(self) -> list:
        return self.lan["staticIpMappings"]

    @property
    def stations(self) -> list:
        return self.replies[f"groups/{GROUP}/stations"]["stations"]

    def request(self, verb: str, url: str, **_kwargs) -> MagicMock:
        self.verbs.add(verb)
        reply = self.replies.get(url.split("/v2/", 1)[1])
        if isinstance(reply, BaseException):
            raise reply
        payload = copy.deepcopy(reply)
        return MagicMock(status_code=500 if reply is None else 200, text="x", json=lambda: payload)

    def open_channel(self, _target, _credentials) -> MagicMock:
        channel = MagicMock()
        channel.unary_unary.side_effect = lambda method, **_kw: lambda payload, timeout: self.receive(method, payload)
        return channel

    def receive(self, method: str, payload: bytes) -> bytes:
        outer = {number: value for number, _, value in decode_fields(payload)}
        inner = {number: value for number, _, value in decode_fields(outer[2])}
        self.sent.append((method, outer[1].decode(), inner[1].decode(), inner[2].decode(), outer.get(3, 0)))
        return self.script.pop(0)(self) if self.script else self.accept()

    def accept(self) -> bytes:
        _, _, station_id, ip_address, _ = self.sent[-1]
        self.reserved.append({"stationId": station_id, "ipAddress": ip_address})
        return OPERATION_REPLY


def fail(code: str, *, stored: bool = False):
    def step(cloud: FakeCloud) -> bytes:
        if stored:
            cloud.accept()
        raise RpcFailure(getattr(grpc.StatusCode, code))

    return step


def accept_then(change, reply: bytes = OPERATION_REPLY):
    def step(cloud: FakeCloud) -> bytes:
        cloud.accept()
        change(cloud)
        return reply

    return step


@pytest.fixture
def cloud():
    fake = FakeCloud()
    with (
        patch("gwifi.client.requests.Session", return_value=fake),
        patch("gwifi.client.mint_access_token", return_value=("tok", time.time() + 3600)),
        patch("gwifi.client.grpc.secure_channel", side_effect=fake.open_channel),
        patch("gwifi.client.time.sleep"),
    ):
        yield fake
    assert fake.verbs <= {"GET"}


def make_client(*, dry_run: bool = False) -> GoogleWifiClient:
    return GoogleWifiClient("u@example.com", "m", "a", dry_run=dry_run)


# --- Preview ---


def test_preview_uses_the_current_address_and_sends_nothing(cloud):
    result = reservation.reserve_ip(make_client(), GROUP, STATION)
    assert result["status"] == "planned"
    assert (result["group_id"], result["station_id"], result["ip_address"]) == (GROUP, STATION, CURRENT_IP)
    assert (result["write"], result["readback"]) == ("not_sent", None)
    assert cloud.sent == []


@pytest.mark.parametrize("ip_address", [FREE_IP, "192.168.86.77"], ids=["free", "last-used-by-offline-device"])
def test_preview_accepts_an_explicit_address(cloud, ip_address):
    result = reservation.reserve_ip(make_client(), GROUP, STATION, ip_address)
    assert (result["status"], result["ip_address"]) == ("planned", ip_address)
    assert cloud.sent == []


def test_only_a_literal_true_allows_the_write(cloud):
    assert reservation.reserve_ip(make_client(), GROUP, STATION, apply="false")["status"] == "planned"
    assert cloud.sent == []


def test_explicit_address_does_not_need_a_connected_station(cloud):
    cloud.stations[0]["connected"] = False
    assert reservation.reserve_ip(make_client(), GROUP, STATION, FREE_IP)["status"] == "planned"


@pytest.mark.parametrize("apply", [False, True])
def test_identical_reservation_is_left_alone(cloud, apply):
    cloud.reserved.append({"stationId": STATION, "ipAddress": CURRENT_IP})
    result = reservation.reserve_ip(make_client(), GROUP, STATION, apply=apply)
    assert (result["status"], result["write"]) == ("unchanged", "not_sent")
    assert cloud.sent == []


def test_an_empty_reservation_list_is_known_to_be_empty(cloud):
    cloud.lan["staticIpMappings"] = []
    assert reservation.reserve_ip(make_client(), GROUP, STATION)["status"] == "planned"


# --- Refusals: every case asks for a write and must stop before it ---


@pytest.mark.parametrize("group_id", ["net-9", "NET-1", " net-1", ""])
def test_group_must_match_exactly(cloud, group_id):
    with pytest.raises(reservation.ReservationRefused, match="exactly one network"):
        reservation.reserve_ip(make_client(), group_id, STATION, apply=True)
    assert cloud.sent == []


def test_group_is_never_chosen_among_several(cloud):
    assert reservation.reserve_ip(make_client(), None, STATION)["group_id"] == GROUP
    cloud.groups.append(network("net-2"))
    with pytest.raises(reservation.ReservationRefused, match="exactly one network"):
        reservation.reserve_ip(make_client(), None, STATION, apply=True)
    assert cloud.sent == []


@pytest.mark.parametrize("unusable_id", ["", None])
def test_entries_without_a_usable_id_are_never_selected(cloud, unusable_id):
    cloud.stations[0]["id"] = unusable_id
    with pytest.raises(reservation.ReservationRefused, match="exactly one station"):
        reservation.reserve_ip(make_client(), GROUP, unusable_id, apply=True)
    cloud.groups[0]["id"] = unusable_id
    with pytest.raises(reservation.ReservationRefused, match="network|`id`"):
        reservation.reserve_ip(make_client(), None, STATION, apply=True)
    assert cloud.sent == []


@pytest.mark.parametrize(
    "ip_address,message",
    [
        ("192.168.86.0", "usable host"),
        ("192.168.86.255", "usable host"),
        ("192.168.86.1", "usable host"),
        ("192.168.87.10", "usable host"),
        ("192.168.86.999", "valid IPv4"),
        ("", "valid IPv4"),
        ("192.168.86.2", "in use"),
        ("192.168.86.20", "reserved for another"),
    ],
    ids=["network", "broadcast", "router", "other-subnet", "invalid", "empty", "access-point", "reserved"],
)
def test_unsafe_address_is_refused(cloud, ip_address, message):
    with pytest.raises(reservation.ReservationRefused, match=message):
        reservation.reserve_ip(make_client(), GROUP, STATION, ip_address, apply=True)
    assert cloud.sent == []


@pytest.mark.parametrize(
    "change,message",
    [
        (lambda c: c.replies.update(groups={}), "groups"),
        (lambda c: c.groups.append(network(GROUP)), "exactly one network"),
        (lambda c: c.groups[0].pop("accessPoints"), "accessPoints"),
        (lambda c: c.groups[0]["accessPoints"][0].pop("accessPointProperties"), "accessPointProperties"),
        (lambda c: c.stations.pop(0), "exactly one station"),
        (lambda c: c.stations.append(dict(c.stations[0])), "exactly one station"),
        (lambda c: c.replies.update({f"groups/{GROUP}/stations": {}}), "stations"),
        (lambda c: c.stations[0].pop("ipAddress"), "valid IPv4"),
        (lambda c: c.stations[0].update(connected=False), "not reported as connected"),
        (lambda c: c.stations[0].pop("connected"), "not reported as connected"),
        (lambda c: c.stations.append({"id": "st-x", "ipAddress": CURRENT_IP, "connected": True}), "in use"),
        (lambda c: c.stations.append({"id": "st-x", "ipAddress": CURRENT_IP}), "in use"),
        (lambda c: c.stations.append({"id": "st-x", "ipAddress": "?", "connected": True}), "valid IPv4"),
        (lambda c: c.groups[0]["groupSettings"].pop("lanSettings"), "lanSettings"),
        (lambda c: c.lan.pop("ipAddress"), "router address is not a valid IPv4"),
        (lambda c: c.lan.pop("netmask"), "netmask is not a valid IPv4"),
        (lambda c: c.lan.update(netmask="255.0.255.0"), "netmask"),
        (lambda c: c.lan.update(netmask="0.0.0.255"), "netmask"),
        (lambda c: c.lan.update(netmask="0.0.0.0"), "netmask"),
        (lambda c: c.reserved.append({"stationId": STATION, "ipAddress": FREE_IP}), "different reservation"),
        (lambda c: c.reserved.append({"stationId": "st-x", "ipAddress": CURRENT_IP}), "reserved for another"),
    ],
    ids=[
        "no-group-list", "duplicate-group", "no-access-points", "unreadable-access-point", "unknown-station",
        "duplicate-station", "no-station-list", "no-current-address", "station-offline", "station-state-unknown",
        "address-in-use", "address-maybe-in-use", "unreadable-neighbour", "no-lan", "no-router-address", "no-netmask",
        "scattered-netmask", "inverted-netmask", "zero-netmask", "station-reserved-elsewhere",
        "address-reserved-elsewhere",
    ],
)
def test_unsafe_state_is_refused(cloud, change, message):
    change(cloud)
    with pytest.raises(reservation.ReservationRefused, match=message):
        reservation.reserve_ip(make_client(), GROUP, STATION, apply=True)
    assert cloud.sent == []


NAS = {"stationId": "st-nas", "ipAddress": "192.168.86.20"}


@pytest.mark.parametrize(
    "lan_list,group_list,message",
    [
        ("absent", "absent", "reservations are unknown"),
        (None, "absent", "staticIpMappings"),
        ({}, "absent", "staticIpMappings"),
        (["st-nas"], "absent", "staticIpMappings"),
        ([{"ipAddress": "192.168.86.20"}], "absent", "stationId"),
        ([{"stationId": "", "ipAddress": "192.168.86.20"}], "absent", "contradictory"),
        ([{"stationId": "st-nas"}], "absent", "existing reservation is not a valid IPv4"),
        ([{"stationId": "st-nas", "ipAddress": "unknown"}], "absent", "existing reservation is not a valid IPv4"),
        ([{"stationId": "st-nas", "ipAddress": 3232257556}], "absent", "existing reservation is not a valid IPv4"),
        ([NAS, {"stationId": "st-nas", "ipAddress": "192.168.86.21"}], "absent", "contradictory"),
        ([NAS, {"stationId": "st-x", "ipAddress": "192.168.86.20"}], "absent", "contradictory"),
        ([], [NAS], "contradictory"),
        ([NAS], None, "staticIpAssignments"),
    ],
    ids=[
        "absent", "null", "not-a-list", "not-objects", "no-station", "empty-station", "no-address",
        "invalid-address", "numeric-address", "two-addresses", "two-stations", "sources-disagree", "second-source-null",
    ],
)
def test_unknown_or_inconsistent_reservations_are_never_treated_as_empty(cloud, lan_list, group_list, message):
    group_settings = cloud.groups[0]["groupSettings"]
    for holder, key, value in (
        (cloud.lan, "staticIpMappings", lan_list),
        (group_settings, "staticIpAssignments", group_list),
    ):
        holder.pop(key, None)
        if value != "absent":
            holder[key] = value
    with pytest.raises(reservation.ReservationRefused, match=message):
        reservation.reserve_ip(make_client(), GROUP, STATION, apply=True)
    assert cloud.sent == []


def test_alternate_reservation_field_is_understood(cloud):
    cloud.groups[0]["groupSettings"]["staticIpAssignments"] = cloud.lan.pop("staticIpMappings")
    assert reservation.reserve_ip(make_client(), GROUP, STATION)["status"] == "planned"
    with pytest.raises(reservation.ReservationRefused, match="reserved for another"):
        reservation.reserve_ip(make_client(), GROUP, STATION, "192.168.86.20", apply=True)


# --- Write and read-back ---


def test_apply_sends_one_create_and_confirms_it(cloud):
    result = reservation.reserve_ip(make_client(), GROUP, STATION, FREE_IP, apply=True)
    assert (result["status"], result["write"], result["readback"]) == ("confirmed", "completed", "match")
    assert result["error"] is None
    assert cloud.sent == [(settings.METHOD_UPDATE_STATION_STATIC_IP, GROUP, STATION, FREE_IP, 0)]
    assert cloud.reserved == [NAS, {"stationId": STATION, "ipAddress": FREE_IP}]


def test_dry_run_client_never_writes(cloud):
    result = reservation.reserve_ip(make_client(dry_run=True), GROUP, STATION, apply=True)
    assert (result["status"], result["write"]) == ("planned", "not_sent")
    assert cloud.sent == []


def test_reauthentication_repeats_only_a_rejected_request(cloud):
    cloud.script = [fail("UNAUTHENTICATED")]
    with patch.object(settings, "set_static_ip", wraps=settings.set_static_ip) as write:
        result = reservation.reserve_ip(make_client(), GROUP, STATION, apply=True)
    assert result["status"] == "confirmed"
    assert write.call_count == 1
    assert len(cloud.sent) == 2
    assert len(cloud.reserved) == 2


def write_to_another_network(cloud: FakeCloud) -> bytes:
    cloud.accept()
    cloud.groups.append(network("net-2"))
    cloud.groups[1]["groupSettings"]["lanSettings"]["staticIpMappings"].append(cloud.reserved.pop())
    return OPERATION_REPLY


UNPROVEN = {
    "reply-lost": (fail("DEADLINE_EXCEEDED", stored=True), "unknown", "match"),
    "request-lost": (fail("UNAVAILABLE"), "unknown", "mismatch"),
    "permission-denied": (fail("PERMISSION_DENIED"), "unknown", "mismatch"),
    "operation-failed": (
        accept_then(lambda c: c.replies.update({"operations/op-1": {"operationState": "FAILED"}})), "unknown", "match",
    ),
    "operation-never-done": (
        accept_then(lambda c: c.replies.update({"operations/op-1": {"operationState": "RUNNING"}})), "unknown", "match",
    ),
    "operation-unreadable": (accept_then(lambda c: c.replies.pop("operations/op-1")), "unknown", "match"),
    "reply-without-operation": (accept_then(lambda c: None, reply=b""), "unknown", "match"),
    "reply-unreadable": (accept_then(lambda c: None, reply=b"\x0a\xff"), "unknown", "match"),
    "readback-http-error": (accept_then(lambda c: c.replies.pop("groups")), "completed", "unavailable"),
    "readback-unreachable": (
        accept_then(lambda c: c.replies.update(groups=requests.ConnectionError("down"))), "completed", "unavailable",
    ),
    "readback-without-list": (accept_then(lambda c: c.lan.pop("staticIpMappings")), "completed", "unavailable"),
    "readback-contradictory": (
        accept_then(lambda c: c.reserved.append({"stationId": "st-x", "ipAddress": CURRENT_IP})), "completed", "unavailable",
    ),
    "readback-without-pair": (accept_then(lambda c: c.reserved.pop()), "completed", "mismatch"),
    "readback-other-address": (accept_then(lambda c: c.reserved[-1].update(ipAddress=FREE_IP)), "completed", "mismatch"),
    "earlier-reservation-lost": (accept_then(lambda c: c.reserved.pop(0)), "completed", "mismatch"),
    "earlier-reservation-changed": (
        accept_then(lambda c: c.reserved[0].update(ipAddress="192.168.86.21")), "completed", "mismatch",
    ),
    "other-network": (write_to_another_network, "completed", "mismatch"),
}


@pytest.mark.parametrize("step,write,readback", UNPROVEN.values(), ids=UNPROVEN.keys())
def test_unproven_write_is_reported_and_never_repeated(cloud, step, write, readback):
    cloud.script = [step]
    result = reservation.reserve_ip(make_client(), GROUP, STATION, apply=True)
    assert (result["status"], result["write"], result["readback"]) == ("unconfirmed", write, readback)
    assert len(cloud.sent) == 1


@pytest.mark.parametrize(
    "write_fails,readback_fails,error",
    [
        (True, False, "GoogleWifiForbiddenError"),
        (True, True, "GoogleWifiForbiddenError"),
        (False, True, "GoogleWifiApiError"),
    ],
)
def test_unproven_write_names_the_first_error_without_its_details(cloud, write_fails, readback_fails, error):
    def step(service: FakeCloud) -> bytes:
        reply = service.accept()
        if readback_fails:
            service.replies.pop("groups")
        return fail("PERMISSION_DENIED")(service) if write_fails else reply

    cloud.script = [step]
    result = reservation.reserve_ip(make_client(), GROUP, STATION, apply=True)
    assert (result["status"], result["error"]) == ("unconfirmed", error)
    assert "simulated" not in json.dumps(result)


# --- Command line ---


@pytest.fixture
def cli(cloud, tmp_path: Path, capsys):
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps({"email": "u@example.com", "master_token": "m", "android_id": "a", "group_id": GROUP}),
        encoding="utf-8",
    )

    def run(*argv: str, group: str | None = None):
        code = main(["--config", str(config), *(["--group", group] if group else []), "reserve-ip", *argv])
        captured = capsys.readouterr()
        return code, json.loads(captured.out) if captured.out else None, captured.err

    return run


def test_cli_previews_by_default_then_applies_explicitly(cli, cloud):
    code, preview, _ = cli("--station", STATION, "--ip", FREE_IP)
    assert (code, preview["status"], cloud.sent) == (0, "planned", [])

    code, applied, _ = cli("--station", STATION, "--ip", FREE_IP, "--apply")
    assert (code, applied["status"], len(cloud.sent)) == (0, "confirmed", 1)

    code, again, _ = cli("--station", STATION, "--ip", FREE_IP, "--apply")
    assert (code, again["status"], len(cloud.sent)) == (0, "unchanged", 1)


@pytest.mark.parametrize("flag", ["--a", "--ap", "--app", "--appl"])
def test_cli_rejects_a_shortened_apply(cli, cloud, flag):
    with pytest.raises(SystemExit) as rejected:
        cli("--station", STATION, flag)
    assert (rejected.value.code, cloud.sent) == (2, [])


def test_cli_exit_code_separates_unconfirmed_from_refused(cli, cloud):
    cloud.script = [fail("DEADLINE_EXCEEDED")]
    code, result, _ = cli("--station", STATION, "--apply")
    assert (code, result["status"], len(cloud.sent)) == (3, "unconfirmed", 1)

    code, result, err = cli("--station", STATION, "--ip", "192.168.86.20", "--apply")
    assert (code, result, len(cloud.sent)) == (1, None, 1)
    assert err.startswith("Error: ") and "st-nas" not in err


def test_cli_ignores_the_saved_default_when_there_are_several_networks(cli, cloud):
    cloud.groups.append(network("net-2"))
    code, _, err = cli("--station", STATION, "--apply")
    assert (code, cloud.sent) == (1, [])
    assert "gwifi groups" in err
    assert cli("--station", STATION, group=GROUP)[1]["group_id"] == GROUP


def test_cli_reports_an_unreachable_service_without_leaking_the_request(cli, cloud):
    cloud.replies["groups"] = requests.ConnectionError("https://example.invalid/v2/groups?private=1")
    code, result, err = cli("--station", STATION, "--apply")
    assert (code, result, cloud.sent) == (1, None, [])
    assert "Nothing was sent" in err and "private" not in err


def test_cli_interruption_does_not_claim_that_nothing_happened(cli, cloud):
    def interrupted(_cloud):
        raise KeyboardInterrupt

    cloud.script = [interrupted]
    code, result, err = cli("--station", STATION, "--apply")
    assert (code, result, len(cloud.sent)) == (3, None, 1)
    assert "may already have been sent" in err

    cloud.replies["groups"] = KeyboardInterrupt()
    code, _, err = cli("--station", STATION)
    assert (code, err) == (130, "Cancelled.\n")
