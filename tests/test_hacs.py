"""Offline validation tests for the Home Assistant (HACS) integration."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from gwifi import __version__

ROOT = Path(__file__).resolve().parent.parent
COMP = ROOT / "custom_components" / "gwifi"


def test_hacs_and_manifest_valid():
    hacs = json.loads((ROOT / "hacs.json").read_text(encoding="utf-8"))
    assert hacs["name"]
    assert hacs["render_readme"] is True

    manifest = json.loads((COMP / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["domain"] == "gwifi"
    assert manifest["config_flow"] is True
    assert manifest["version"] == __version__
    assert any(r.startswith("gwifi>=") for r in manifest["requirements"])

    strings = json.loads((COMP / "strings.json").read_text(encoding="utf-8"))
    en = json.loads((COMP / "translations" / "en.json").read_text(encoding="utf-8"))
    assert strings == en
    assert "user" in strings["config"]["step"]
    assert "select_group" in strings["config"]["step"]


def test_services_yaml_and_python_syntax():
    services_text = (COMP / "services.yaml").read_text(encoding="utf-8")
    for name in ("pause_device:", "prioritize_device:", "set_dns:", "run_speedtest:", "reboot_network:", "set_ap_lighting:"):
        assert name in services_text

    py_files = sorted(COMP.glob("*.py"))
    assert len(py_files) == 9
    for path in py_files:
        src = path.read_text(encoding="utf-8")
        ast.parse(src, filename=str(path))
