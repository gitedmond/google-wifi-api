"""Offline tests for APK schema diff and RPC contract regression checker."""

from __future__ import annotations

import json
from pathlib import Path

from gwifi import schema_diff


def test_diff_and_contract_regression_detection(tmp_path: Path) -> None:
    old_doc = {
        "archives": [
            {
                "archive": "home-4.42.apk",
                "sha256": "aaa",
                "scanned_files": 100,
                "unresolved_terms": [],
                "matches": {
                    "UpdateDns": [{"json_keys": ["dnsMode", "servers"], "fields": ["String dnsMode"], "enums": ["CUSTOM"]}],
                    "CreatePortForwarding": [{"json_keys": ["wanStartPort"], "fields": [], "enums": []}],
                },
            }
        ]
    }
    new_doc = {
        "archives": [
            {
                "archive": "home-4.43.apk",
                "sha256": "bbb",
                "scanned_files": 105,
                "unresolved_terms": ["CreatePortForwarding"],
                "matches": {
                    "UpdateDns": [{"json_keys": ["dnsMode"], "fields": ["String dnsMode"], "enums": ["CUSTOM", "ENCRYPTED"]}],
                    "UpdateNewFeature": [{"json_keys": ["enabled"], "fields": [], "enums": []}],
                },
            }
        ]
    }
    contract = {"contract_version": 1, "required_terms": ["UpdateDns", "CreatePortForwarding"]}

    diff = schema_diff.diff_snapshots(old_doc, new_doc)
    assert diff["removed_terms"] == ["CreatePortForwarding"]
    assert diff["added_terms"] == ["UpdateNewFeature"]
    assert diff["changed_terms"]["UpdateDns"]["removed_keys"] == ["servers"]
    assert diff["changed_terms"]["UpdateDns"]["added_enums"] == ["ENCRYPTED"]
    assert diff["has_breaking"] is True

    c_res = schema_diff.check_contract(new_doc, contract)
    assert c_res["ok"] is False
    assert c_res["breaking_missing"] == ["CreatePortForwarding"]

    old_f = tmp_path / "old.json"
    new_f = tmp_path / "new.json"
    con_f = tmp_path / "contract.json"
    old_f.write_text(json.dumps(old_doc), encoding="utf-8")
    new_f.write_text(json.dumps(new_doc), encoding="utf-8")
    con_f.write_text(json.dumps(contract), encoding="utf-8")

    md, exit_code = schema_diff.run_schema_diff(old_f, new_f, contract_path=con_f, fmt="md", fail_on_breaking=True)
    assert exit_code == 2
    assert "CreatePortForwarding" in md
    assert "UpdateNewFeature" in md
