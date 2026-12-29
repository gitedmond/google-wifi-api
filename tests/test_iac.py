"""Offline tests for declarative IaC backup, drift planning, and apply (`gwifi/iac.py`)."""

from __future__ import annotations

from pathlib import Path

from gwifi import cli, iac
from gwifi.client import GoogleWifiClient
from gwifi.web import demo as demo_data


def _sample_current() -> dict:
    raw = demo_data.get_demo_snapshot()
    return iac.export_group_state(
        raw["groups"]["groups"][0],
        raw["stations"],
        include_metadata=False,
        group_id=demo_data.DEMO_GROUP_ID,
    )


def test_export_never_contains_secrets_and_roundtrips_yaml() -> None:
    cur = _sample_current()
    yaml_text = iac.dump_yaml(cur)
    assert "privatePsk" not in yaml_text
    assert "REDACTED" not in yaml_text
    parsed = iac.load_state_text(yaml_text)
    plan = iac.compute_plan(cur, parsed)
    assert plan["has_changes"] is False
    assert plan["summary"] == {"create": 0, "update": 0, "delete": 0, "total": 0}


def test_partial_desired_treats_omitted_sections_as_unmanaged() -> None:
    cur = _sample_current()
    desired = {
        "schema_version": 1,
        "dns": {"mode": "custom", "ipv4_servers": ["9.9.9.9", "149.112.112.112"]},
    }
    plan = iac.compute_plan(cur, desired, prune=True)
    assert plan["has_changes"] is True
    assert plan["summary"] == {"create": 0, "update": 1, "delete": 0, "total": 1}
    assert plan["changes"][0]["section"] == "dns"


def test_prune_flag_controls_list_deletions_and_dependency_order() -> None:
    cur = _sample_current()
    desired = {
        "schema_version": 1,
        "lan": {"ip_address": "192.168.86.1", "netmask": "255.255.255.0", "dhcp_pool_begin": "192.168.86.30", "dhcp_pool_end": "192.168.86.240"},
        "static_ips": [{"station_id": "st-nas-01", "ip_address": "192.168.86.25"}],
        "features": {"upnp": True, "wpa3": True, "ipv6": False},
        "labels": [],
    }
    no_prune = iac.compute_plan(cur, desired, prune=False)
    assert no_prune["summary"]["delete"] == 0
    sections = [c["section"] for c in no_prune["changes"]]
    assert sections.index("lan") < sections.index("static_ips") < sections.index("features")

    with_prune = iac.compute_plan(cur, desired, prune=True)
    assert with_prune["summary"]["delete"] == 2  # st-dns-01 static IP + lbl-kids-01 label
    assert all(c["destructive"] for c in with_prune["changes"] if c["op"] == "delete")


def test_apply_plan_dry_run_makes_no_network_calls() -> None:
    cur = _sample_current()
    desired = {
        "schema_version": 1,
        "dns": {"mode": "custom", "ipv4_servers": ["1.1.1.1"]},
        "features": {"upnp": True, "wpa3": False, "ipv6": True},
        "static_ips": [{"station_id": "st-new-01", "ip_address": "192.168.86.99"}],
    }
    plan = iac.compute_plan(cur, desired)
    client = GoogleWifiClient("", "", "", dry_run=True)
    res = iac.apply_plan(client, "demo-group-0001", plan, dry_run=True, wait=False)
    assert res["dry_run"] is True
    assert res["applied"] == plan["summary"]["total"]
    assert all(entry["result"]["dry_run"] is True for entry in res["results"])
    assert "Plan:" in iac.format_plan(plan)


def test_cli_plan_exit_code_zero_and_two(tmp_path: Path, monkeypatch) -> None:
    cur = _sample_current()
    same_file = tmp_path / "same.yaml"
    drift_file = tmp_path / "drift.yaml"
    same_file.write_text(iac.dump_yaml(cur), encoding="utf-8")
    drift_file.write_text(iac.dump_yaml({"schema_version": 1, "features": {"upnp": True}}), encoding="utf-8")

    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text('{"email":"u@example.com","master_token":"t","android_id":"0123456789abcdef","group_id":"demo-group-0001"}', encoding="utf-8")
    monkeypatch.setattr(iac, "export_state", lambda _c, _g, include_metadata=False: cur)

    assert cli.main(["--config", str(cfg_path), "plan", "-f", str(same_file), "--exit-code"]) == 0
    assert cli.main(["--config", str(cfg_path), "plan", "-f", str(drift_file), "--exit-code"]) == 2
