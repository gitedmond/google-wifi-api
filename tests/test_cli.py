"""Offline unit tests for gwifi.cli."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from gwifi.cli import main


def test_cli_help_exits_zero(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert "gwifi" in capsys.readouterr().out


def test_reboot_dry_run_without_config(tmp_path: Path, capsys):
    missing_cfg = tmp_path / "does_not_exist.json"
    code = main(["--config", str(missing_cfg), "reboot", "--dry-run"])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True
    assert out["method"] == "POST"
    assert "<group_id>/reboot" in out["url"]


def test_reboot_dry_run_with_group_override(tmp_path: Path, capsys):
    missing_cfg = tmp_path / "missing.json"
    code = main(["--config", str(missing_cfg), "--group", "grp-42", "reboot", "--dry-run"])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert "groups/grp-42/reboot" in out["url"]


def test_write_commands_dry_run(tmp_path: Path, capsys):
    missing_cfg = tmp_path / "missing.json"

    assert main(["--config", str(missing_cfg), "lighting", "ap-1", "--intensity", "35", "--dry-run"]) == 0
    light = json.loads(capsys.readouterr().out)
    assert light["dry_run"] is True
    assert light["body"] == {"automatic": False, "intensity": 35}

    assert main(["--config", str(missing_cfg), "--group", "g1", "pause", "st-1", "--on", "--dry-run"]) == 0
    pause = json.loads(capsys.readouterr().out)
    assert pause["body"] == {"blocked": "true", "stationId": "st-1"}

    assert main(["--config", str(missing_cfg), "--group", "g1", "prioritize", "st-1", "--hours", "2", "--dry-run"]) == 0
    prio = json.loads(capsys.readouterr().out)
    assert prio["method"] == "PUT"
    assert prio["body"]["stationId"] == "st-1"

    assert main(["--config", str(missing_cfg), "--group", "g1", "prioritize", "--clear", "--dry-run"]) == 0
    clr = json.loads(capsys.readouterr().out)
    assert clr["method"] == "DELETE"


def test_groups_raw_redacts_by_default(tmp_path: Path, capsys):
    cfg = tmp_path / "config.json"
    cfg.write_text(
        json.dumps({"email": "a@b.com", "master_token": "tok", "android_id": "0123", "group_id": "g1"}),
        encoding="utf-8",
    )
    sample = {
        "groups": [
            {
                "id": "g1",
                "groupSettings": {"wlanSettings": {"privateSsid": "MyHomeWifi", "privatePsk": "hunter2"}},
            }
        ]
    }
    with patch("gwifi.cli.GoogleWifiClient.get_groups", return_value=sample):
        assert main(["--config", str(cfg), "groups", "--raw"]) == 0
        out_redacted = json.loads(capsys.readouterr().out)
        assert out_redacted["groups"][0]["groupSettings"]["wlanSettings"]["privatePsk"] == "<REDACTED>"

        assert main(["--config", str(cfg), "groups", "--raw", "--no-redact"]) == 0
        out_raw = json.loads(capsys.readouterr().out)
        assert out_raw["groups"][0]["groupSettings"]["wlanSettings"]["privatePsk"] == "hunter2"


def test_phase3_grpc_commands_dry_run(tmp_path: Path, capsys):
    missing_cfg = tmp_path / "missing.json"
    base = ["--config", str(missing_cfg), "--group", "g1"]

    assert main(base + ["dns", "--mode", "custom", "--servers", "192.168.86.53", "--dry-run"]) == 0
    dns_out = json.loads(capsys.readouterr().out)
    assert dns_out["transport"] == "grpc"
    assert dns_out["method"].endswith("/UpdateDns")
    assert dns_out["request"]["ipv4_servers"] == ["192.168.86.53"]

    assert (
        main(
            base
            + [
                "port-forward",
                "add",
                "--ip",
                "192.168.86.51",
                "--wan-port",
                "51820",
                "--proto",
                "udp",
                "--dry-run",
            ]
        )
        == 0
    )
    pf_out = json.loads(capsys.readouterr().out)
    assert pf_out["method"].endswith("/CreatePortForwarding")
    assert pf_out["request"]["wan_start_port"] == 51820
    assert pf_out["request"]["forward_udp"] is True

    assert (
        main(
            base
            + [
                "port-forward",
                "delete",
                "--station",
                "st-51",
                "--wan-port",
                "51820-51821",
                "--proto",
                "udp",
                "--dry-run",
            ]
        )
        == 0
    )
    pf_del = json.loads(capsys.readouterr().out)
    assert pf_del["method"].endswith("/DeleteExposedPort")
    assert pf_del["request"]["end_port"] == 51821

    assert main(base + ["static-ip", "--station", "st-51", "--ip", "192.168.86.51", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdateStationStaticIp")

    assert main(base + ["ipv6", "--off", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["request"]["enabled"] is False

    assert main(base + ["upnp", "--on", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["request"]["enabled"] is True

    assert (
        main(
            base
            + [
                "lan",
                "--ip",
                "192.168.86.1",
                "--netmask",
                "255.255.255.0",
                "--dhcp-start",
                "192.168.86.20",
                "--dhcp-end",
                "192.168.86.250",
                "--dry-run",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdateLanAddresses")

    assert main(base + ["wpa3", "--on", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdateWpa3")
