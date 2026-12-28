"""Offline unit tests for gwifi.mcp_server."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

from gwifi.mcp_server import create_mcp_server

WRITE_TOOLS = {
    "gwifi_set_dns",
    "gwifi_add_port_forward",
    "gwifi_delete_port_forward",
    "gwifi_set_static_ip",
    "gwifi_set_toggle",
    "gwifi_pause_device",
    "gwifi_prioritize_device",
    "gwifi_rename_device",
    "gwifi_set_guest_wifi",
    "gwifi_set_privacy",
    "gwifi_set_lighting",
    "gwifi_set_wan_config",
    "gwifi_run_speedtest",
    "gwifi_run_meshtest",
    "gwifi_reboot",
}


def test_mcp_lists_tools_and_all_writes_default_dry_run_true(tmp_path: Path):
    server = create_mcp_server(config_path=tmp_path / "missing.json", default_group_id="g1")
    tools = asyncio.run(server.list_tools())
    by_name = {t.name: t for t in tools}

    assert "gwifi_status" in by_name
    assert "gwifi_devices" in by_name
    assert "gwifi_local_status" in by_name

    for name in WRITE_TOOLS:
        assert name in by_name, f"Missing MCP write tool {name}"
        schema = by_name[name].input_schema if hasattr(by_name[name], "input_schema") else by_name[name].inputSchema
        dry_prop = schema["properties"]["dry_run"]
        assert dry_prop["default"] is True, f"{name} MUST default dry_run=True"


def test_mcp_tool_execution_dry_run_and_redaction(tmp_path: Path):
    server = create_mcp_server(config_path=tmp_path / "missing.json", default_group_id="g1")

    def _call(name: str, args: dict):
        return asyncio.run(server.call_tool(name, args))

    res_dns = _call("gwifi_set_dns", {"mode": "custom", "ipv4_servers": ["1.1.1.1"]})
    assert "UpdateDns" in str(res_dns)
    assert "dry_run" in str(res_dns)

    res_wan = _call("gwifi_set_wan_config", {"mode": "pppoe", "username": "u", "password": "secret-mcp-pw"})
    assert "secret-mcp-pw" not in str(res_wan)
    assert "<REDACTED>" in str(res_wan)

    with patch(
        "gwifi.mcp_server.local.get_local_status",
        return_value={"dns": {"mode": "custom"}, "system": {"token": "leaked"}},
    ):
        res_ls = _call("gwifi_local_status", {})
    assert "leaked" not in str(res_ls)
    assert "<REDACTED>" in str(res_ls)
