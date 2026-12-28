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


def test_extended_grpc_commands_dry_run(tmp_path: Path, capsys):
    missing_cfg = tmp_path / "missing.json"
    base = ["--config", str(missing_cfg), "--group", "g1"]

    assert main(base + ["bandwidth-160mhz", "--on", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdateSpectrumConfig")

    assert main(base + ["wifi", "--ssid", "MyHomeWifi", "--psk", "supersecret99", "--dry-run"]) == 0
    wifi_out = json.loads(capsys.readouterr().out)
    assert wifi_out["method"].endswith("/UpdatePrimaryWirelessConfig")
    assert wifi_out["request"]["psk"] == "<REDACTED>"
    assert wifi_out["payload_hex"] == "<REDACTED_CONTAINS_PSK>"

    assert (
        main(
            base
            + [
                "guest-wifi",
                "set",
                "--on",
                "--ssid",
                "MyHomeWifi-Guest",
                "--psk",
                "guestpass123",
                "--share-stations",
                "st-tv",
                "--dry-run",
            ]
        )
        == 0
    )
    gw_out = json.loads(capsys.readouterr().out)
    assert gw_out["method"].endswith("/UpdateGuestWirelessConfig")
    assert gw_out["request"]["psk"] == "<REDACTED>"

    assert main(base + ["guest-wifi", "psk-visibility", "--show", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdateGuestNetworkPskVisibility")

    assert main(base + ["psks", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/CreateOperationForGetPsks")

    assert main(base + ["device-speedtest", "run", "--stations", "st-1", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/StartWifiblasterSpeedTest")

    assert main(base + ["device-speedtest", "results", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/GetWifiblasterSpeedTestResults")

    assert main(base + ["privacy", "--cloud-services", "on", "--anonymous-stats", "off", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdateDataCollection")

    assert main(base + ["labels", "create", "--name", "Kids", "--stations", "st-1", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/CreateStationSet")

    assert main(base + ["labels", "update", "--id", "set-1", "--name", "Teens", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdateStationSet")

    assert main(base + ["labels", "delete", "--id", "set-1", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/DeleteStationSet")

    assert main(base + ["safe-search", "--labels", "set-1", "--on", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdateContentFilteringPolicies")

    assert main(base + ["family-pause", "--on", "--labels", "set-1", "--minutes", "45", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdateStationBlocking")

    assert main(base + ["prioritize", "st-1", "--hours", "2", "--grpc", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdatePrioritizedStation")

    assert main(base + ["firmware", "status", "--version", "14150.376.32", "--model", "BREEZE", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/GetApSoftwareStatus")

    assert main(base + ["firmware", "ota-status", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/GetGroupOTAStatus")

    assert main(base + ["firmware", "reboot-when-ready", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/RebootGroupWhenUpdateReady")

    assert main(base + ["usage", "--period", "day", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/GetHistoricalUsageMetrics")

    assert main(base + ["usage", "--by-device", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/GetStationHistoricalUsageMetrics")

    assert main(base + ["pauses", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/ListCurrentPauses")

    assert main(base + ["mesh-results", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/GetMeshSpeedTestResults")

    assert main(base + ["ppn", "status", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/GetPpn")

    assert main(base + ["ppn", "exclude", "--stations", "st-1", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdatePpnStationExclusionRules")

    assert (
        main(
            base
            + [
                "schedule",
                "create",
                "--labels",
                "set-1",
                "--name",
                "Bedtime",
                "--days",
                "mon",
                "tue",
                "--start",
                "21:00",
                "--end",
                "07:00",
                "--dry-run",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["method"].endswith("/CreateBlockingSchedule")

    assert (
        main(
            base
            + [
                "schedule",
                "update",
                "--id",
                "pol-1",
                "--labels",
                "set-1",
                "--name",
                "Bedtime",
                "--days",
                "mon",
                "--start",
                "22:00",
                "--end",
                "07:00",
                "--dry-run",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdateBlockingSchedule")

    assert main(base + ["schedule", "delete", "--id", "pol-1", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/DeleteBlockingSchedule")

    assert (
        main(
            base
            + [
                "mesh-command",
                "--structure",
                "struct-1",
                "--target-path",
                "dev/1/cmd",
                "--command-type",
                "example.StartCommand",
                "--dry-run",
            ]
        )
        == 0
    )
    mc_out = json.loads(capsys.readouterr().out)
    assert mc_out["method"].endswith("/SendCommands")
    assert mc_out["oauth_scope"] == "oauth2:https://www.googleapis.com/auth/homegraph"


def test_v040_cli_commands_dry_run(tmp_path: Path, capsys):
    missing_cfg = tmp_path / "missing.json"
    base = ["--config", str(missing_cfg), "--group", "g1"]

    assert main(base + ["prioritize", "--clear", "--grpc", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/DeletePrioritizedStation")

    assert main(base + ["speedtest", "--grpc", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/StartWanSpeedTest")

    assert main(base + ["meshtest", "--grpc", "--dry-run"]) == 0
    mt_out = json.loads(capsys.readouterr().out)
    assert mt_out["dry_run"] is True
    assert mt_out["steps"][0]["method"].endswith("/EnableLocalSpeedTest")
    assert mt_out["steps"][1]["method"].endswith("/StartMeshSpeedTest")

    assert main(base + ["rename-device", "--station", "st-1", "--name", "Office PC", "--dry-run"]) == 0
    rn_out = json.loads(capsys.readouterr().out)
    assert rn_out["method"].endswith("/UpdateStationName")
    assert rn_out["request"]["name"] == "Office PC"

    assert main(base + ["bridge-mode", "--on", "--dry-run"]) == 0
    br_out = json.loads(capsys.readouterr().out)
    assert br_out["method"].endswith("/UpdateBridgeMode")
    assert br_out["request"]["bridge_mode"] is True

    assert main(base + ["bridge-mode", "--off", "--ap", "ap-1", "--dry-run"]) == 0
    br_off = json.loads(capsys.readouterr().out)
    assert br_off["request"]["ap_id"] == "ap-1"
    assert br_off["request"]["bridge_mode"] is False

    assert main(base + ["mesh-update", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["method"].endswith("/UpdateMeshNetwork")

    assert main(base + ["wan", "dhcp", "--dry-run"]) == 0
    wd = json.loads(capsys.readouterr().out)
    assert wd["body"] == {"type": "dhcp"}
    assert wd["url"].endswith(":8443/api/v1/wan-configuration")

    assert (
        main(
            base
            + ["wan", "pppoe", "--username", "user1", "--password", "secretpass", "--token", "lat-tok", "--dry-run"]
        )
        == 0
    )
    wp_raw = capsys.readouterr().out
    assert "secretpass" not in wp_raw
    assert "lat-tok" not in wp_raw
    wp = json.loads(wp_raw)
    assert wp["body"]["password"] == "<REDACTED>"
    assert wp["headers"]["cast-local-authorization-token"] == "<REDACTED>"

    assert (
        main(
            base
            + [
                "wan",
                "static",
                "--wan-ip",
                "203.0.113.10",
                "--netmask",
                "255.255.255.0",
                "--gateway",
                "203.0.113.1",
                "--dry-run",
            ]
        )
        == 0
    )
    ws = json.loads(capsys.readouterr().out)
    assert ws["body"] == {
        "type": "static",
        "ipAddress": "203.0.113.10",
        "netmask": "255.255.255.0",
        "gateway": "203.0.113.1",
    }


def test_v050_ui_desktop_mcp_help(capsys):
    for cmd in ("ui", "desktop", "mcp"):
        with pytest.raises(SystemExit) as exc:
            main([cmd, "--help"])
        assert exc.value.code == 0
        assert cmd in capsys.readouterr().out
