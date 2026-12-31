# gwifi

[![PyPI](https://img.shields.io/pypi/v/gwifi)](https://pypi.org/project/gwifi/)
[![CI](https://github.com/gitedmond/google-wifi-api/actions/workflows/ci.yml/badge.svg)](https://github.com/gitedmond/google-wifi-api/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/gitedmond/google-wifi-api)](https://github.com/gitedmond/google-wifi-api/releases/latest)
[![License: MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-blue)](https://github.com/gitedmond/google-wifi-api/blob/main/LICENSE)

Manage **Google Wifi** and **Nest Wifi** routers from **Windows, macOS, Linux, Docker, or Home Assistant** — configure port forwarding, custom DNS, DHCP static IPs, guest Wi-Fi, WPA3, IPv6, UPnP, and router preferences without the Google Home mobile app.

Includes a **native desktop app** (Windows `.exe`, macOS `.dmg`, Linux `.AppImage`/`.deb`), a local **Material Design 3 web UI**, a **Python CLI & library**, a **Home Assistant (HACS)** integration, and an **MCP server** for AI agents.

Under the hood, `gwifi` communicates with Google's cloud Foyer API (`googlehomefoyer-pa.googleapis.com`) via REST v2 and reverse-engineered Proto3 gRPC (`NetworkSettingsService` 23/23, `StationsService` 9/9, `UsersService` preferences), plus the router's local HTTPS `:8443` `/api/v1/` WAN API.

> For interactive overview, downloads, UI screenshots, and architecture diagram, see the **[project website](https://gitedmond.github.io/google-wifi-api/)** or **[GitHub repository](https://github.com/gitedmond/google-wifi-api)**.

---

## Installation

```bash
pip install gwifi                  # CLI & Python library (or: pipx install gwifi)
pip install "gwifi[web]"           # + Local Material Design 3 Web Dashboard (gwifi ui)
pip install "gwifi[desktop]"       # + Standalone desktop window (gwifi desktop)
pip install "gwifi[mcp]"           # + MCP server (gwifi mcp / gwifi-mcp)
pip install "gwifi[all]"           # Everything
```

---

## Quick Start

### 1. One-Time Authentication

Credentials are stored locally outside your project at `~/.config/gwifi/config.json`:

```bash
gwifi auth
```

Follow the prompts to sign in at `https://accounts.google.com/EmbeddedSetup` and paste the one-time `oauth_token` cookie.

### 2. Common Commands

```bash
# Monitoring & diagnostics
gwifi status
gwifi devices --macs --json
gwifi metrics
gwifi usage --period day
gwifi speedtest
gwifi meshtest --grpc --wait
gwifi local-status

# Advanced networking (every write supports --dry-run and --wait)
gwifi dns --mode custom --servers 1.1.1.1 1.0.0.1 --dry-run
gwifi port-forward add --ip 192.168.86.20 --wan-port 51820 --proto udp --wait
gwifi static-ip --station <station_id> --ip 192.168.86.20 --wait
gwifi ipv6 --on|--off --wait
gwifi upnp --on|--off --wait
gwifi wpa3 --on|--off
gwifi bandwidth-160mhz --on|--off
gwifi bridge-mode --on|--off --dry-run
gwifi wan dhcp|pppoe|static --dry-run

# Wi-Fi, privacy, Family Wi-Fi & controls
gwifi wifi --ssid "MyHomeWifi" --dry-run
gwifi guest-wifi set --on --ssid "MyHomeWifi-Guest" --dry-run
gwifi psks                                  # redacted by default
gwifi pause <station_id> --on|--off
gwifi prioritize <station_id> --hours 2 --grpc
gwifi rename-device --station <station_id> --name "Office PC"
gwifi reboot --dry-run

# Interfaces
gwifi ui                                    # Material Design 3 Web Dashboard (http://127.0.0.1:8787)
gwifi ui --demo                             # Try safely with synthetic demo data
gwifi desktop                               # Standalone native desktop window
gwifi-mcp --transport stdio                 # MCP server (every write tool defaults to dry_run=True)

# v1.0.0: IaC backup/drift, observability, doctor & DNS failover
gwifi export -o network.yaml                # Secret-free declarative backup
gwifi plan -f network.yaml --exit-code      # Terraform-style drift detection
gwifi apply -f network.yaml --dry-run       # Safe preview before applying
gwifi doctor                                # Deterministic health & security audit (0-100)
gwifi dns-watchdog --primary 192.168.86.53 --fallback 1.1.1.1 1.0.0.1
gwifi exporter --port 9876                  # Prometheus /metrics exporter
gwifi watch --webhook <url> --format ntfy   # Webhook alerts for new devices & outages
gwifi schema-diff old.json new.json         # APK contract regression checker

# v1.1.0: Home Graph user preferences (live-verified read & write)
gwifi prefs get all                         # QoS, Labs, Channel, Notifications, ISP Access, AFC
gwifi qos --video-conferencing on --dry-run # Preferred Activities QoS
gwifi notifications --new-device on --dry-run
```

### 3. Python Library

```python
from gwifi import GoogleWifiClient, settings
from gwifi.auth import load_config

cfg = load_config()
client = GoogleWifiClient(cfg["email"], cfg["master_token"], cfg["android_id"])

status = client.get_status(cfg["group_id"])
stations = client.get_stations(cfg["group_id"])

# Safely preview a gRPC write without modifying the router
dry = GoogleWifiClient(cfg["email"], cfg["master_token"], cfg["android_id"], dry_run=True)
preview = settings.set_dns(dry, cfg["group_id"], mode="custom", ipv4_servers=["1.1.1.1", "1.0.0.1"])
```

---

## Documentation & Links

- **[Full README, Screenshots & Architecture Diagram](https://github.com/gitedmond/google-wifi-api#readme)**
- **[AI Agent Guide (`AGENTS.md`)](https://github.com/gitedmond/google-wifi-api/blob/main/AGENTS.md)**
- **[Reverse-Engineered Proto3 gRPC Schemas](https://github.com/gitedmond/google-wifi-api/blob/main/schemas/PHASE2_FINDINGS.md)**
- **[API Audit](https://github.com/gitedmond/google-wifi-api/blob/main/API_AUDIT.md)**
- **[Native Desktop Installers (Windows `.exe`, macOS `.dmg`, Linux `.AppImage`/`.deb`)](https://github.com/gitedmond/google-wifi-api/releases/latest)**
- **[Issue Tracker](https://github.com/gitedmond/google-wifi-api/issues)**

---

## License

Licensed under the **MIT + NO CLAUDE License (MITNC-1.0)** — see [LICENSE](https://github.com/gitedmond/google-wifi-api/blob/main/LICENSE).
