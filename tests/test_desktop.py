"""Offline unit tests for gwifi.desktop."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

from gwifi.desktop import launch_desktop


def test_desktop_check_demo_mode(tmp_path: Path, capsys):
    check_file = tmp_path / "health.json"
    code = launch_desktop(
        config_path=tmp_path / "missing.json",
        demo=True,
        check_only=True,
        check_file=check_file,
    )
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["demo"] is True
    saved = json.loads(check_file.read_text(encoding="utf-8"))
    assert saved["ok"] is True


def test_desktop_browser_fallback_when_pywebview_missing(tmp_path: Path):
    with (
        patch.dict(sys.modules, {"webview": None}),
        patch("gwifi.desktop._wait_for_health", return_value={"ok": True, "demo": True}),
        patch("gwifi.desktop.webbrowser.open") as m_open,
        patch("gwifi.desktop.time.sleep", side_effect=KeyboardInterrupt),
    ):
        code = launch_desktop(
            config_path=tmp_path / "missing.json",
            demo=True,
            open_browser_fallback=True,
        )
    assert code == 0
    m_open.assert_called_once()
    assert m_open.call_args.args[0].startswith("http://127.0.0.1:")
