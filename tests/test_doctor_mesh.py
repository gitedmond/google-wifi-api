"""An incomplete status response is not evidence that every mesh point is up."""

import pytest

from gwifi.doctor import run_doctor
from gwifi.web.demo import get_demo_snapshot


def _health(points, statuses):
    report = run_doctor({"accessPoints": points}, {"apStatuses": statuses}, [], run_probes=False)
    return next(check for check in report["checks"] if check["id"] == "ap_health")


def test_known_states_take_precedence():
    sample = get_demo_snapshot()
    points = sample["groups"]["groups"][0]["accessPoints"]
    statuses = sample["status"]["apStatuses"]
    assert _health(points, statuses[::-1])["severity"] == "pass"
    statuses.pop()
    assert _health(points, statuses)["severity"] == "warn"
    statuses[0]["apState"] = "AP_OFFLINE"
    assert _health(points, statuses)["severity"] == "crit"


@pytest.mark.parametrize(
    "points, statuses",
    [
        ([], []),
        ([{"id": "p"}], None),
        ([{"id": "p"}], [{"apId": "p", "apState": "AP_UNKNOWN"}]),
        ([{"id": "p"}], [{"apId": "p", "apState": "NOT_ONLINE"}]),
        ([{"id": "p"}], [{"apId": "other", "apState": "AP_ONLINE"}]),
        ([{"id": "p"}, {"id": "p"}], [{"apId": "p", "apState": "AP_ONLINE"}]),
        ([{"id": "p"}], [{"apId": "p", "apState": "AP_ONLINE"}] * 2),
        ([{"id": "p"}], [None]),
    ],
)
def test_incomplete_or_ambiguous_mesh_is_not_healthy(points, statuses):
    check = _health(points, statuses)
    assert check["severity"] == "warn"
    assert "incomplete" in check["summary"].lower()
    assert "fix_action" not in check


def test_missing_version_is_not_a_firmware_match():
    sample = get_demo_snapshot()
    points = sample["groups"]["groups"][0]["accessPoints"]
    statuses = sample["status"]["apStatuses"]
    properties = points[0]["accessPointProperties"]
    properties.pop("firmwareVersion")
    result = _health(points, statuses)
    assert "online" in result["summary"]
    assert "consistent" not in result["summary"]
    properties["firmwareVersion"] = "different"
    assert _health(points, statuses)["severity"] == "warn"
