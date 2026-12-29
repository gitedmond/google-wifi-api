"""Automatic Pi-hole / AdGuard Home DNS failover watchdog with hysteresis."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from . import settings
from .client import GoogleWifiClient
from .doctor import probe_dns_udp
from .watch import send_webhook

DEFAULT_DNS_WATCHDOG_STATE_PATH = Path.home() / ".config" / "gwifi" / "dns_watchdog_state.json"


def load_watchdog_state(path: Path | str = DEFAULT_DNS_WATCHDOG_STATE_PATH) -> dict[str, Any]:
    p = Path(path)
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("mode") in ("PRIMARY", "FALLBACK"):
                return data
        except Exception:
            pass
    return {"mode": "PRIMARY", "consecutive_failures": 0, "consecutive_successes": 0, "last_transition": None}


def save_watchdog_state(state: dict[str, Any], path: Path | str = DEFAULT_DNS_WATCHDOG_STATE_PATH) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return p


def evaluate_watchdog_step(
    state: dict[str, Any],
    primary_ok: bool,
    *,
    fail_threshold: int = 3,
    recover_threshold: int = 3,
) -> tuple[dict[str, Any], Literal["FAILOVER", "RECOVER"] | None]:
    """Pure hysteresis state-machine step.

    Returns (updated_state, action) where action is "FAILOVER", "RECOVER", or None.
    """
    mode = str(state.get("mode") or "PRIMARY")
    fails = int(state.get("consecutive_failures") or 0)
    succs = int(state.get("consecutive_successes") or 0)
    last_tx = state.get("last_transition")
    action: Literal["FAILOVER", "RECOVER"] | None = None

    if primary_ok:
        succs += 1
        fails = 0
        if mode == "FALLBACK" and succs >= max(1, recover_threshold):
            mode = "PRIMARY"
            action = "RECOVER"
            last_tx = datetime.now(timezone.utc).isoformat(timespec="seconds")
    else:
        fails += 1
        succs = 0
        if mode == "PRIMARY" and fails >= max(1, fail_threshold):
            mode = "FALLBACK"
            action = "FAILOVER"
            last_tx = datetime.now(timezone.utc).isoformat(timespec="seconds")

    return (
        {
            "mode": mode,
            "consecutive_failures": fails,
            "consecutive_successes": succs,
            "last_transition": last_tx,
        },
        action,
    )


def run_dns_watchdog(
    *,
    client: GoogleWifiClient,
    group_id: str,
    primary_servers: list[str],
    fallback_servers: list[str],
    probe_domain: str = "google.com",
    interval: float = 30.0,
    fail_threshold: int = 3,
    recover_threshold: int = 3,
    state_path: Path | str = DEFAULT_DNS_WATCHDOG_STATE_PATH,
    webhook_url: str = "",
    webhook_format: Literal["generic", "discord", "slack", "ntfy"] = "generic",
    dry_run: bool = False,
    once: bool = False,
) -> int:
    """Monitor primary DNS server(s) and fail over / recover Google Wifi DNS automatically."""
    if not primary_servers or not fallback_servers:
        raise ValueError("Both primary_servers and fallback_servers must be non-empty.")

    poll_s = max(5.0, float(interval))
    state = load_watchdog_state(state_path)

    while True:
        probes = [probe_dns_udp(srv, domain=probe_domain) for srv in primary_servers]
        primary_ok = any(p["ok"] for p in probes)
        next_state, action = evaluate_watchdog_step(
            state,
            primary_ok,
            fail_threshold=fail_threshold,
            recover_threshold=recover_threshold,
        )
        state = next_state
        if not dry_run:
            save_watchdog_state(state, state_path)

        record: dict[str, Any] = {
            "primary_ok": primary_ok,
            "probes": probes,
            "state": state,
            "action": action,
        }
        if action in ("FAILOVER", "RECOVER"):
            target_servers = fallback_servers if action == "FAILOVER" else primary_servers
            dns_res = settings.set_dns(
                client,
                group_id,
                "custom",
                ipv4_servers=target_servers,
                wait=not dry_run and not client.dry_run,
            )
            record["dns_result"] = dns_res
            if webhook_url:
                msg = (
                    f"Primary DNS ({', '.join(primary_servers)}) failed — switched Google Wifi DNS to fallback ({', '.join(fallback_servers)})."
                    if action == "FAILOVER"
                    else f"Primary DNS ({', '.join(primary_servers)}) recovered — restored Google Wifi DNS."
                )
                ev = {
                    "type": f"DNS_{action}",
                    "severity": "warn" if action == "FAILOVER" else "info",
                    "message": msg,
                    "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                }
                record["webhook"] = send_webhook(webhook_url, [ev], fmt=webhook_format, dry_run=dry_run)

        print(json.dumps(record, indent=2), flush=True)
        if once:
            return 0
        try:
            time.sleep(poll_s)
        except KeyboardInterrupt:
            return 0
