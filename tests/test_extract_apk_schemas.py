"""Offline unit tests for scripts/extract_apk_schemas.py."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import extract_apk_schemas as extractor  # noqa: E402


def test_empty_apk_dir_exits_zero(tmp_path: Path, capsys):
    empty_dir = tmp_path / "apk"
    empty_dir.mkdir()
    code = extractor.main(["--apk-dir", str(empty_dir), "--output", str(tmp_path / "out.json")])
    assert code == 0
    assert "No APK/APKM/XAPK/ZIP archives found" in capsys.readouterr().out
    assert not (tmp_path / "out.json").exists()


def test_sha256_file(tmp_path: Path):
    f = tmp_path / "sample.bin"
    payload = b"hello google wifi"
    f.write_bytes(payload)
    assert extractor.sha256_file(f) == hashlib.sha256(payload).hexdigest()


def test_scan_decompiled_tree_extracts_keys_fields_enums(tmp_path: Path):
    pkg_dir = tmp_path / "sources" / "com" / "google" / "api"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "DnsConfigRequest.java").write_text(
        '''package com.google.api;
public class DnsConfigRequest {
    // Endpoint: v2/groups/{groupId}/dnsConfig
    @Key("dnsMode")
    private String dnsMode;
    @Key("servers")
    private java.util.List<String> servers;
    public enum Mode { DNS_MODE_AUTO, DNS_MODE_CUSTOM; }
}
''',
        encoding="utf-8",
    )
    (pkg_dir / "PortForward.java").write_text(
        '''package com.google.api;
public class PortForward {
    // v2/groups/{groupId}/portForwarding
    @Key("ipAddress")
    private String ipAddress;
    public enum Proto { PROTOCOL_UDP, PROTOCOL_TCP; }
}
''',
        encoding="utf-8",
    )

    res = extractor.scan_decompiled_tree(
        tmp_path,
        target_terms=["dnsConfig", "portForwarding", "upnpConfig"],
    )
    assert res["scanned_files"] == 2
    assert len(res["matches"]["dnsConfig"]) == 1
    dns_match = res["matches"]["dnsConfig"][0]
    assert "dnsMode" in dns_match["json_keys"]
    assert "servers" in dns_match["json_keys"]
    assert any("dnsMode" in f for f in dns_match["fields"])
    assert "DNS_MODE_CUSTOM" in dns_match["enums"]

    assert len(res["matches"]["portForwarding"]) == 1
    pf_match = res["matches"]["portForwarding"][0]
    assert "ipAddress" in pf_match["json_keys"]
    assert "PROTOCOL_UDP" in pf_match["enums"]

    assert res["unresolved_terms"] == ["upnpConfig"]
