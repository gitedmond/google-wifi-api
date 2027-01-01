# gwifi — Manage Google Wifi & Nest Wifi from Windows, macOS, or Linux

[![Website](https://img.shields.io/badge/website-gitedmond.github.io-1a73e8)](https://gitedmond.github.io/google-wifi-api/)
[![PyPI](https://img.shields.io/pypi/v/gwifi)](https://pypi.org/project/gwifi/)
[![CI](https://github.com/gitedmond/google-wifi-api/actions/workflows/ci.yml/badge.svg)](https://github.com/gitedmond/google-wifi-api/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/gitedmond/google-wifi-api)](https://github.com/gitedmond/google-wifi-api/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Manage **Google Wifi** and **Nest Wifi** routers from your computer — configure **port forwarding, custom DNS, DHCP static IPs, guest Wi-Fi, WPA3, IPv6, UPnP, QoS preferences, and network backups** from **Windows, macOS, Linux, Docker, Home Assistant, or AI agents**, without the Google Home mobile app.

Google Wifi does not offer a desktop app or a writable local router admin page (`192.168.86.1/api/v1/status` is read-only). `gwifi` bridges that gap by talking directly to Google's cloud Foyer API (`googlehomefoyer-pa.googleapis.com`) over REST v2 and reverse-engineered Proto3 gRPC (`NetworkSettingsService` **23/23**, `StationsService` **9/9**, `UsersService` preferences), plus the router's local `:8443` `/api/v1/wan-configuration` API.

- **Project Website & Downloads:** [gitedmond.github.io/google-wifi-api](https://gitedmond.github.io/google-wifi-api/)
- **Technical Deep Dive:** [Reverse-Engineering Google Wifi's Private gRPC API (Dev.to)](https://dev.to/gitedmond/reverse-engineering-google-wifis-private-grpc-api-to-build-a-cli-desktop-app-hacs-integration--2n33)
- **Sister Projects:** [`apkgrpc`](https://github.com/gitedmond/apkgrpc) (pure-Python Android APK/APKM gRPC & Protobuf Lite reverse-engineering engine) · [`terraform-provider-gwifi`](https://github.com/gitedmond/terraform-provider-gwifi) (pure-Go Terraform & OpenTofu provider for Google Wifi / Nest Wifi)

> **Disclaimer:** `gwifi` is an independent, unofficial open-source project and is not affiliated with, endorsed by, or sponsored by Google LLC.

## Five Ways to Use `gwifi` (`v1.1.0`)

1. **Python CLI & Library (PyPI):** `pip install gwifi` (or `pipx install gwifi`) — automated via GitHub Actions Trusted Publishing (`.github/workflows/publish-pypi.yml`).
2. **Local Web Dashboard (`gwifi ui` + Docker):** Material Design 3 router admin portal at `http://127.0.0.1:8787` with Light/Dark themes, guided Google sign-in, live mesh status, device controls, usage bars, **Dry-Run Preview**, and optional `GWIFI_UI_TOKEN` protection (`Dockerfile` & `docker-compose.yml`).
3. **Native Electron Desktop App (`desktop/`):** Installable cross-platform desktop app (`gwifi-Setup-x64.exe`, `.dmg`, `.AppImage`, `.deb`) with custom icon, seamless Light/Dark native titlebar overlay, one-click Google sign-in, system tray, auto-updates via GitHub Releases, and a bundled headless `gwifi-server` sidecar (no Python install required). The lightweight `gwifi desktop` (`pywebview`) CLI command also remains available for `pip` users.
4. **Home Assistant Integration (HACS):** Ready-to-add custom repository (`hacs.json` + `custom_components/gwifi/`) exposing WAN/traffic/firmware sensors, switches (`UPnP`, `IPv6`, `WPA3`, `Guest Wi-Fi`), buttons (reboot, WAN/mesh speed test), device trackers, and services.
5. **MCP Server (`gwifi mcp` / `gwifi-mcp`):** Plug-and-play tool server for AI assistants where **every write tool defaults to `dry_run=True`**.

## Screenshots

| Material Design 3 — Light Mode (Demo Data) | Material Design 3 — Dark Mode (Demo Data) |
| --- | --- |
| ![gwifi Material Design 3 Web UI in Light Mode](docs/screenshots/ui-light.png) | ![gwifi Material Design 3 Web UI in Dark Mode](docs/screenshots/ui-dark.png) |

## Architecture

```mermaid
flowchart LR
    subgraph Clients["User & Agent Interfaces"]
        CLI["CLI (gwifi)"]
        UI["Material 3 Web UI / Desktop App"]
        HA["Home Assistant (HACS)"]
        MCP["MCP Server (dry_run=True)"]
    end

    subgraph Core["gwifi Python Package"]
        CL["GoogleWifiClient (REST + gRPC)"]
        SET["settings.py (Validated Operations)"]
        WIRE["proto_wire.py (Pure-Python Proto3 Codec)"]
        LOC["local.py (LAN HTTP/HTTPS Client)"]
    end

    subgraph Targets["Google Wifi / Nest Wifi"]
        CLOUD["Google Foyer Cloud (:443 REST v2 + gRPC)"]
        ROUTER["Root Router LAN (:8443 / :80 /api/v1/)"]
    end

    CLI --> CL
    UI --> CL
    HA --> CL
    MCP --> CL
    CLI --> LOC
    UI --> LOC
    MCP --> LOC
    CL --> SET
    SET --> WIRE
    CL -->|"gpsoauth (accesspoints & homegraph)"| CLOUD
    LOC -->|"cast-local-authorization-token"| ROUTER
```

> **For AI Agents & Automation Tools:** Read [AGENTS.md](AGENTS.md) for the exact safe operating workflow (discover -> `--dry-run` -> confirm -> `--wait` -> verify), human-in-the-loop auth steps, and structured command reference. A compact index is also available in [llms.txt](llms.txt).

---

## Capabilities Matrix

| Feature | CLI Command | Transport & Endpoint / gRPC Method | `--dry-run` |
|---|---|---|---|
| List networks & settings | `gwifi groups [--raw] [--no-redact]` | REST `GET /v2/groups` | — |
| WAN & mesh AP status | `gwifi status` | REST `GET /v2/groups/{id}/status` | — |
| Connected devices & MACs | `gwifi devices [--macs] [--json]` | REST `GET /v2/groups/{id}/stations` | — |
| Realtime throughput | `gwifi metrics` | REST `GET /v2/groups/{id}/realtimeMetrics` | — |
| WAN speed test | `gwifi speedtest [--grpc] [--wait] [--dry-run]` | REST `wanSpeedTest` or gRPC `StartWanSpeedTest` | With `--grpc` |
| Mesh speed test | `gwifi meshtest [--ap <id>] [--root-ap <id>] [--grpc] [--wait]` | REST `meshSpeedTest` or 2-step gRPC `EnableLocalSpeedTest` + `StartMeshSpeedTest` | With `--grpc` |
| Reboot mesh or single AP | `gwifi reboot [--ap <ap_id>]` | REST + gRPC fallback `UtilityService/RebootGroup` | Yes |
| Pause / unpause device | `gwifi pause <station_id> --on\|--off` | REST `PUT /v2/groups/{id}/stationBlocking` | Yes |
| Prioritize device | `gwifi prioritize [<station_id>] [--hours 1..6] [--grpc] [--clear]` | REST `PUT/DELETE` or gRPC `{Update,Delete}PrioritizedStation` | Yes |
| Rename connected device | `gwifi rename-device --station <id> --name <name>` | gRPC `StationsService/UpdateStationName` | Yes |
| Bridge Mode / NAT toggle | `gwifi bridge-mode --on\|--off [--ap <id>]` | gRPC `NetworkSettingsService/UpdateBridgeMode` (standalone root AP only) | Yes (`--wait`) |
| Update mesh network | `gwifi mesh-update` | gRPC `NetworkSettingsService/UpdateMeshNetwork` | Yes (`--wait`) |
| Local router status | `gwifi local-status [--ip <ip>] [--https] [--token <lat>]` | Local `GET http://<ip>/api/v1/status` or `https://<ip>:8443/api/v1/status` | — |
| WAN mode (DHCP/PPPoE/Static) | `gwifi wan dhcp\|pppoe\|static ...` | Local `POST https://<ip>:8443/api/v1/wan-configuration` | Yes (redacts secrets) |
| AP LED brightness | `gwifi lighting <ap_id> --intensity 0..100 [--auto]` | REST `PUT /v2/accesspoints/{id}/lighting` | Yes |
| Custom / Auto / ISP DNS | `gwifi dns --mode auto\|isp\|custom [--servers ...]` | gRPC `NetworkSettingsService/UpdateDns` | Yes (`--wait`) |
| Add IPv4 port forward | `gwifi port-forward add --ip <ip> --wan-port <p> --proto ...` | gRPC `NetworkSettingsService/CreatePortForwarding` | Yes (`--wait`) |
| Add IPv6 exposed port | `gwifi port-forward add-ipv6 --station <id> --port <p> --proto ...` | gRPC `NetworkSettingsService/CreateExposedPort` | Yes (`--wait`) |
| Delete port forward | `gwifi port-forward delete --station <id> --wan-port <p> --proto ...` | gRPC `NetworkSettingsService/DeleteExposedPort` | Yes (`--wait`) |
| Static DHCP reservation | `gwifi static-ip --station <id> (--ip <ip> \| --remove)` | gRPC `StationsService/UpdateStationStaticIp` | Yes (`--wait`) |
| Enable / disable IPv6 | `gwifi ipv6 --on\|--off` | gRPC `NetworkSettingsService/UpdateIpv6Config` | Yes (`--wait`) |
| Enable / disable UPnP | `gwifi upnp --on\|--off` | gRPC `NetworkSettingsService/UpdateUpnpConfig` | Yes (`--wait`) |
| LAN IP / netmask / DHCP pool | `gwifi lan --ip ... --netmask ... --dhcp-start ... --dhcp-end ...` | gRPC `NetworkSettingsService/UpdateLanAddresses` | Yes (`--wait`) |
| Enable / disable WPA3 | `gwifi wpa3 --on\|--off` | gRPC `NetworkSettingsService/UpdateWpa3` | Yes |
| 160 MHz 5 GHz bandwidth | `gwifi bandwidth-160mhz --on\|--off` | gRPC `NetworkSettingsService/UpdateSpectrumConfig` | Yes |
| Primary Wi-Fi SSID & PSK | `gwifi wifi --ssid <name> [--psk <pass>]` | gRPC `NetworkSettingsService/UpdatePrimaryWirelessConfig` | Yes (`--wait`) |
| Guest Wi-Fi & shared devices | `gwifi guest-wifi set --on\|--off [--ssid ...] [--psk ...] [--share-stations ...]` | gRPC `NetworkSettingsService/UpdateGuestWirelessConfig` | Yes (`--wait`) |
| Guest PSK display visibility | `gwifi guest-wifi psk-visibility --show\|--hide` | gRPC `NetworkSettingsService/UpdateGuestNetworkPskVisibility` | Yes |
| Read Wi-Fi passwords | `gwifi psks [--no-redact]` | gRPC `CreateOperationForGetPsks` + `GetPsks` | Yes |
| Per-device Wi-Fi speed test | `gwifi device-speedtest run\|results` | gRPC `StartWifiblasterSpeedTest` + `GetWifiblasterSpeedTestResults` | Yes (`--wait`) |
| Cloud Services & privacy | `gwifi privacy [--cloud-services on\|off] [--anonymous-stats on\|off] [--nlos-stats on\|off]` | gRPC `UtilityService/UpdateDataCollection` | Yes (`--wait`) |
| Family Wi-Fi labels (groups) | `gwifi labels create\|update\|delete` | gRPC `StationsService/{Create,Update,Delete}StationSet` | Yes (`--wait`) |
| Family Wi-Fi SafeSearch | `gwifi safe-search --labels <id...> --on\|--off [--create]` | gRPC `FamilyHubService/{Create,Update}ContentFilteringPolicies` | Yes |
| Group / timed pause | `gwifi family-pause --on\|--off [--stations ...] [--labels ...] [--minutes N]` | gRPC `FamilyHubService/UpdateStationBlocking` | Yes (`--wait`) |
| Firmware update status / reboot | `gwifi firmware status --version <v> --model <m>` / `ota-status` / `reboot-when-ready` | gRPC `GetApSoftwareStatus` / `GetGroupOTAStatus` / `RebootGroupWhenUpdateReady` | Yes |
| Historical bandwidth usage | `gwifi usage [--by-device] [--period day\|week\|month] [--timezone TZ] [--series]` | gRPC `FrontendMetricsService/Get{,Station}HistoricalUsageMetrics` | Yes |
| List active pauses | `gwifi pauses` | gRPC `FrontendSchedulingService/ListCurrentPauses` | Yes |
| Historical mesh speed results | `gwifi mesh-results` | gRPC `InsightsService/GetMeshSpeedTestResults` | Yes |
| PPN (VPN) status & exclusions | `gwifi ppn status` / `exclude\|include --stations ...` | gRPC `GetPpn` / `UpdatePpnStationExclusionRules` | Yes |
| Recurring pause schedules | `gwifi schedule create\|update\|delete ...` | gRPC `FamilyHubService/{Create,Update,Delete}BlockingSchedule` | Yes |
| Home Graph user preferences (QoS, Labs, Channel, Notifications, ISP Access, AFC) | `gwifi prefs get\|set ...`, `gwifi qos ...`, `gwifi notifications ...` | gRPC `UsersService/{Get,Set}UserPreferences` (`homegraph` scope) | Yes (`--dry-run`) |
| Matter / Home Graph trait cmd | `gwifi mesh-command --structure <id> --target-path <p> --command-type <t>` | gRPC `MeshInteractionService/SendCommands` (`homegraph` scope) | Yes |

All gRPC write schemas were extracted from Google Home Android `4.42.29.2` and documented in [schemas/PHASE2_FINDINGS.md](schemas/PHASE2_FINDINGS.md) and [API_AUDIT.md](API_AUDIT.md).

---

## Hardware Verification Status

Every mutating command supports `--dry-run` so you can inspect the exact Proto3/JSON payload before sending anything to your router. Below is the exact live hardware test status as of `v1.1.0`:

| Command / Feature | Google Wifi (Live Hardware) | Nest Wifi / Nest Wifi Pro | Notes |
|---|---|---|---|
| Read status, devices, MACs, metrics, local `:80` status | **Verified on Google Wifi** | Not yet tested | Read-only REST v2 + local LAN API |
| Port forwarding (`port-forward add` / `delete`) | **Verified on Google Wifi** | Not yet tested | Tested live creation + deletion; confirmed visible in Google Home app |
| Custom / Auto / ISP DNS (`dns`) | **Verified on Google Wifi** | Not yet tested | Tested live mode & DNS server updates with `--wait` |
| IPv6 (`ipv6 --on\|--off`) | **Verified on Google Wifi** | Not yet tested | Applied and verified live via `gwifi groups` |
| UPnP (`upnp --on\|--off`) | **Verified on Google Wifi** | Not yet tested | Applied and verified live via `gwifi groups` |
| WPA3 (`wpa3 --on\|--off`) | **Verified on Google Wifi** | Not yet tested | Applied and verified live via `gwifi groups` |
| Home Graph preferences (`prefs get`, `notifications`) | **Verified on Google Wifi** | Not yet tested | Live-verified read + write + restore (`--new-device on/off`) |
| Declarative backup & drift (`export`, `plan`) | **Verified on Google Wifi** | Not yet tested | Live-verified zero-drift round-trip (`plan --exit-code` = `0`) |
| Network health audit (`doctor`) | **Verified on Google Wifi** | Not yet tested | Live-verified 7-check audit |
| Static DHCP IP (`static-ip`), Rename device (`rename-device`) | Schema & `--dry-run` verified | Not yet tested | Exact Proto3 fields decoded from Google Home `4.42.29.2` |
| Primary / Guest Wi-Fi (`wifi`, `guest-wifi`), PSKs (`psks`) | Schema & `--dry-run` verified | Not yet tested | Use `--dry-run` first; changing SSID/PSK disconnects clients |
| LAN subnet / DHCP pool (`lan`), Bridge mode (`bridge-mode`) | Schema & `--dry-run` verified | Not yet tested | High-impact network changes — test with `--dry-run` first |
| Local WAN config (`wan dhcp\|pppoe\|static`) | Schema & `--dry-run` verified | Not yet tested | Targets local router `https://<ip>:8443/api/v1/wan-configuration` |
| Family Wi-Fi (`labels`, `safe-search`, `family-pause`, `schedule`) | Schema & `--dry-run` verified | Not yet tested | Exact `StationsService` / `FamilyHubService` schemas decoded |
| QoS / Labs / Channel / AFC (`qos`, `prefs set`) | Read verified; write `--dry-run` verified | Not yet tested | Shares exact `SetUserPreferences` wire format verified by `notifications` |
| 160 MHz (`bandwidth-160mhz`), PPN (`ppn`), Reboot (`reboot`) | Schema & `--dry-run` verified | Not yet tested | 160 MHz requires hardware supporting 160 MHz channels (Nest Wifi Pro) |

> **Have a Nest Wifi or Nest Wifi Pro?** Hardware test reports (pass or fail, with `--dry-run` or redacted output) are very welcome in [GitHub Issues](https://github.com/gitedmond/google-wifi-api/issues).

---

## Installation (Windows, Linux, macOS, Proxmox)

### Quick Install from PyPI ([`gwifi`](https://pypi.org/project/gwifi/))
```bash
pip install gwifi                  # CLI & Python library (or: pipx install gwifi)
pip install "gwifi[web]"           # + Local FastAPI Web Dashboard (`gwifi ui`)
pip install "gwifi[desktop]"       # + Standalone desktop window (`gwifi desktop`)
pip install "gwifi[mcp]"           # + MCP server (`gwifi mcp` / `gwifi-mcp`)
pip install "gwifi[all]"           # Everything
```

### Or clone and install locally
```bash
git clone https://github.com/gitedmond/google-wifi-api.git
cd google-wifi-api

# Linux / macOS
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install --no-deps -e .

# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\pip.exe install --no-deps -e .
```

After installation, invoke via `gwifi ...` (inside the venv) or `python -m gwifi ...`.

---

## One-Time Authentication

Credentials are stored **outside the repository** at `~/.config/gwifi/config.json` (mode `0600` on POSIX).

```bash
gwifi auth
```

Follow the prompts:
1. Open `https://accounts.google.com/EmbeddedSetup` in a browser.
2. Sign in with the Google account that owns the Wi-Fi network and click **I agree** (the page may hang — this is normal).
3. In DevTools -> **Application** -> **Cookies**, copy the `oauth_token` cookie (`oauth2_4/...`).
4. Paste it into the hidden prompt (or pass `--oauth-token` via a temporary variable).

### Network / SSID Configuration

No personal Wi-Fi SSID or group ID is hardcoded in `gwifi`:
- Running `gwifi auth` automatically discovers your Google Wifi network (`group_id` and SSID) and saves the default `group_id` to `~/.config/gwifi/config.json`.
- If you manage multiple Google Wifi networks (or want to switch networks later), run `gwifi groups` to list your group IDs, then either pass `--group <group_id>` on any command or update `"group_id"` in `~/.config/gwifi/config.json`.
- Any example IPs in the CLI examples below (such as `192.168.86.x`) and the mock SSID (`MyHomeWifi`) in `tests/test_cli.py` and `tests/test_client.py` are placeholders only — replace the example IPs and station IDs with values from `gwifi devices --json` for your own network.

---

## CLI Usage

### Monitoring & Basic Controls (REST v2)
```bash
gwifi groups [--raw] [--no-redact]
gwifi status
gwifi devices [--macs] [--json]
gwifi metrics
gwifi speedtest [--grpc] [--wait] [--dry-run]
gwifi meshtest [--ap <ap_id>] [--root-ap <ap_id>] [--grpc] [--wait] [--dry-run]
gwifi reboot [--ap <ap_id>] [--dry-run]
gwifi pause <station_id> --on|--off [--dry-run]
gwifi prioritize [<station_id>] [--hours 1..6] [--clear] [--grpc] [--wait] [--dry-run]
gwifi lighting <ap_id> --intensity 0..100 [--auto] [--dry-run]
gwifi local-status [--ip 192.168.86.1] [--https] [--token <lat>] [--no-redact]
```

### Network Settings (Proto3 gRPC on `googlehomefoyer-pa.googleapis.com:443`)

Every write command validates inputs locally and supports `--dry-run` (prints the exact decoded request + wire hex without calling Google) and `--wait` (polls `OperationsService/GetOperation` until `DONE`).

```bash
# Point Google Wifi DNS to a local AdGuard Home / Pi-hole or 1.1.1.1
gwifi dns --mode custom --servers 192.168.86.53 --dry-run
gwifi dns --mode custom --servers 192.168.86.53 --wait

# Port forwarding (IPv4 and IPv6)
gwifi port-forward add --ip 192.168.86.51 --wan-port 51820 --lan-port 51820 --proto udp --wait
gwifi port-forward add-ipv6 --station <station_id> --port 51820 --proto udp --wait
gwifi port-forward delete --station <station_id> --wan-port 51820 --proto udp --wait

# Static DHCP reservation, IPv6, UPnP, LAN CIDR, WPA3, 160 MHz channel width
gwifi static-ip --station <station_id> --ip 192.168.86.51 --wait
gwifi static-ip --station <station_id> --remove --wait
gwifi ipv6 --on|--off --wait
gwifi upnp --on|--off --wait
gwifi lan --ip 192.168.86.1 --netmask 255.255.255.0 --dhcp-start 192.168.86.20 --dhcp-end 192.168.86.250 --wait
gwifi wpa3 --on|--off
gwifi bandwidth-160mhz --on|--off

# Primary Wi-Fi, Guest Wi-Fi, and Wi-Fi passwords (redacted by default)
gwifi wifi --ssid "MyHomeWifi" --wait            # prompts hidden for PSK (or pass --psk)
gwifi guest-wifi set --on --ssid "MyHomeWifi-Guest" --psk "guestpass123" --share-stations <station_id> --wait
gwifi guest-wifi psk-visibility --show|--hide
gwifi psks [--no-redact]

# Per-device Wi-Fi speed test (Wifiblaster) & firmware status
gwifi device-speedtest run --stations <station_id> --wait
gwifi device-speedtest results [--all]
gwifi firmware status --version 14150.376.32 --model BREEZE
gwifi firmware ota-status
gwifi firmware reboot-when-ready

# Historical bandwidth usage, active pauses, mesh speed results, PPN
gwifi usage [--by-device] [--period day|week|month] [--timezone America/New_York] [--series]
gwifi pauses
gwifi mesh-results
gwifi ppn status
gwifi ppn exclude --stations <station_id>

# Privacy / Cloud Services & Family Wi-Fi (labels, SafeSearch, group/timed pause, schedules)
gwifi privacy --cloud-services on --anonymous-stats off --wait
gwifi labels create --name "Kids" --stations <station_id>
gwifi labels update --id <set_id> --name "Kids Devices" --stations <st1> <st2> --wait
gwifi labels delete --id <set_id> --wait
gwifi safe-search --labels <set_id> --on|--off [--create]
gwifi family-pause --on --labels <set_id> --minutes 60 --wait
gwifi schedule create --labels <set_id> --name "Bedtime" --days mon tue wed thu fri --start 22:00 --end 07:00 --timezone America/New_York
gwifi schedule delete --id <policy_id>

# Device rename, Bridge Mode (standalone root AP only), and mesh config update
gwifi rename-device --station <station_id> --name "Office PC"
gwifi bridge-mode --on|--off [--ap <root_ap_id>] [--wait] [--dry-run]
gwifi mesh-update [--wait] [--dry-run]

# Local router WAN configuration (requires LAN access to router :8443)
gwifi wan dhcp [--ip 192.168.86.1] [--dry-run]
gwifi wan pppoe --username <user> [--dry-run]          # prompts hidden for password
gwifi wan static --wan-ip <ip> --netmask <mask> --gateway <gw> [--dry-run]

# Home Graph user preferences (Preferred Activities QoS, Labs, Channel, Notifications, ISP Access, AFC)
gwifi prefs get all
gwifi qos --video-conferencing on --dry-run
gwifi notifications --new-device on --dry-run

# Generic Home Graph / Matter trait command (homegraph OAuth scope)
gwifi mesh-command --structure <structure_id> --target-path <target_path> --command-type <type_url> [--payload-base64 <b64>]
```

### Python Library Usage

```python
from gwifi import GoogleWifiClient, settings
from gwifi.auth import load_config

cfg = load_config()
client = GoogleWifiClient(cfg["email"], cfg["master_token"], cfg["android_id"])

status = client.get_status(cfg["group_id"])
stations = client.get_stations(cfg["group_id"])

# Preview a gRPC write safely with dry_run=True
dry_client = GoogleWifiClient(cfg["email"], cfg["master_token"], cfg["android_id"], dry_run=True)
preview = settings.set_dns(dry_client, cfg["group_id"], mode="custom", ipv4_servers=["1.1.1.1", "1.0.0.1"])
```

---

## Local Web Dashboard, Docker, Desktop App, Home Assistant & MCP

### Local Web Dashboard (`gwifi ui`) & Docker Compose
```bash
gwifi ui --demo                      # Try the UI safely with placeholder data
gwifi ui                             # Connect to your real Google Wifi (http://127.0.0.1:8787)
gwifi ui --token "your-secret"       # Optional X-GWIFI-Token header protection
```
Run 24/7 on a homelab / Proxmox server with Docker:
```bash
docker compose up -d --build
```
*(Uncomment `network_mode: host` in `docker-compose.yml` to reach your router's local `:8443` status/WAN API.)*

### Native Desktop App (Electron Installers & Lightweight `pywebview`)
Download native installers (**Windows NSIS `gwifi-Setup-x64.exe`**, **macOS `.dmg`**, **Linux `.AppImage` / `.deb`**) directly from **[GitHub Releases](https://github.com/gitedmond/google-wifi-api/releases/latest)** — no Python install required.

Features include:
- Custom app icon, Start Menu & Desktop shortcuts, and Add/Remove Programs uninstaller
- Seamless Material Design 3 titlebar overlay that matches Light and Dark mode
- **One-click Google Sign-In** (built-in isolated EmbeddedSetup window captures `oauth_token` automatically)
- **System tray** quick actions (Test Internet Speed, Test Mesh Speed, API Inspector, optional *Minimize to tray on close*)
- Automatic update checks against GitHub Releases (`electron-updater`)
- Hardened per-launch random `X-GWIFI-Token` protecting the bundled headless `gwifi-server` sidecar

Run or build the Electron app locally (requires Node.js 20+):
```bash
cd desktop
npm install
npm run start:demo                   # Launch Electron against synthetic demo data
npm start                            # Launch Electron against your local .venv backend

# Build production installer (build the sidecar first from repo root)
cd ..
python scripts/build_server.py
cd desktop
npm run dist:win                     # or dist:mac / dist:linux
```

A lightweight Python `pywebview` fallback is also kept for `pip` users:
```bash
gwifi desktop --demo                 # Lightweight window with placeholder data
gwifi desktop                        # Lightweight window connected to your account
```

### Home Assistant Integration (HACS)
1. In Home Assistant → **HACS** → **Custom repositories**, add `https://github.com/gitedmond/google-wifi-api` as type **Integration**.
2. Install **Google Wifi / Nest Wifi (gwifi)** and restart Home Assistant.
3. Go to **Settings → Devices & Services → Add Integration → Google Wifi / Nest Wifi (gwifi)** and sign in with either a one-time `oauth_token` or an existing `master_token`.
- **Entities:** Download/Upload Mbps sensors, Connected Devices count, Firmware Version, WAN Online binary sensor, switches (`UPnP`, `IPv6`, `WPA3`, `Guest Wi-Fi`), action buttons (Reboot, WAN Speed Test, Mesh Speed Test), and per-station `device_tracker`.
- **Services:** `gwifi.pause_device`, `gwifi.prioritize_device`, `gwifi.set_dns`, `gwifi.run_speedtest`, `gwifi.reboot_network`, `gwifi.set_ap_lighting`.

### MCP Server for AI Assistants (`gwifi-mcp` / `gwifi mcp`)
Every mutating MCP tool **defaults to `dry_run=True`** and redacts secrets:
```json
{
  "mcpServers": {
    "gwifi": {
      "command": "gwifi-mcp",
      "args": ["--transport", "stdio"]
    }
  }
}
```

---

## Automated Weekly Reboot on Proxmox / Linux

Once `~/.config/gwifi/config.json` is configured on your Linux host, you can schedule a weekly off-peak mesh reboot via cron (e.g. Sundays at 04:00):

```cron
0 4 * * 0 /path/to/google-wifi-api/.venv/bin/gwifi reboot >> /var/log/gwifi-reboot.log 2>&1
```

---

## Re-Extracting Schemas from Newer Google Home APKs

If a future Google Home Android update changes or adds gRPC RPCs:

1. Install portable JADX `1.5.7` into `tools/jadx/` (requires Java 17+):
   ```bash
   python scripts/setup_jadx.py
   ```
2. Place the **Google Home APK** (`com.google.android.apps.chromecast.app`, `.apk` / `.apkm` / `.xapk`) into `apk/`.
3. Run:
   ```bash
   python scripts/extract_apk_schemas.py
   ```
   Extracted evidence is saved locally to `schemas/extracted_schemas.json` (gitignored so local paths and raw APK scan dumps are not committed).

---

## FAQ

- **Why do older Google Wifi Python libraries fail when changing DNS, port forwarding, or static IPs?**
  Modern Google Home app releases (`4.42.x`) moved write settings off REST `/v2/groups/...` endpoints onto Proto3 gRPC services (`NetworkSettingsService`, `StationsService`, `UtilityService`, `OperationsService`) at `googlehomefoyer-pa.googleapis.com:443`. `gwifi` implements those gRPC methods directly using a pure-Python Proto3 wire encoder (`gwifi/proto_wire.py`).
- **Does this work without an Android phone or root?**
  Yes. One-time auth only requires a desktop browser (`EmbeddedSetup`). Schema re-extraction uses static JADX decompilation on a desktop OS.
- **Are Wi-Fi passwords and tokens safe in CLI output?**
  Yes. `gwifi groups --raw` and `gwifi psks` redact Wi-Fi PSKs, mesh KEKs, tokens, and manager emails by default, and `gwifi wifi` / `gwifi guest-wifi` also redact `psk` and `payload_hex` during `--dry-run`.
- **What about Bridge Mode and WAN mode (PPPoE / Static WAN)?**
  `gwifi` covers **both** as of `v0.4.0`:
  - **Bridge Mode** uses cloud gRPC `NetworkSettingsService/UpdateBridgeMode` (`gwifi bridge-mode --on|--off`), though Google Home restricts it to a single standalone root AP (no mesh leaf nodes, Guest Wi-Fi disabled).
  - **WAN mode** (DHCP / PPPoE / Static IPv4) uses the router's local HTTPS API (`POST https://<router_ip>:8443/api/v1/wan-configuration`, via `gwifi wan dhcp|pppoe|static`), auto-fetching `cast-local-authorization-token` from the root AP via `GET /v2/groups`. Requires LAN connectivity to the router.
- **What is still outside `gwifi` CLI writes?**
  Preferred Activities QoS, Wi-Fi Labs, Notifications, Software Channel, ISP Access, and AFC are now mapped via `gwifi prefs` / `gwifi qos` / `gwifi notifications` (`UsersService/{Get,Set}UserPreferences`). Only Matter traits (via generic `gwifi mesh-command`), OOBE/BLE setup, and destructive factory resets (`DeleteGroup`/`DeleteAccessPoint`) remain outside dedicated typed commands.

---

## Running Offline Tests

```bash
python -m pytest -v
```

*(All offline unit tests run using mock fixtures such as `MyHomeWifi` and require no real credentials or network access.)*

---

## `v1.0.0` Platform Verticals

Beyond parity with the Google Home app, `gwifi v1.0.0` adds four production-grade control-plane workflows:

### 1. Declarative Backup, Restore & Drift Detection (`gwifi/iac.py`)
```bash
gwifi export -o network.yaml                 # Secret-free declarative config backup
gwifi plan -f network.yaml --exit-code       # Terraform-style diff (0=clean, 2=drift)
gwifi apply -f network.yaml --dry-run        # Preview ordered changes (lan → static_ips → port_forwards → dns → features → labels)
gwifi apply -f network.yaml --wait --yes     # Apply changes live (add --prune to remove unmanaged list items)
```
Also available in the Web/Desktop UI (**Network settings → Backup & drift (YAML)**) and MCP server (`gwifi_export_config`, `gwifi_plan_config`, `gwifi_apply_config`).

### 2. Observability & Alerting (`gwifi exporter` + `gwifi watch`)
```bash
gwifi exporter --host 127.0.0.1 --port 9876 --interval 30   # Prometheus /metrics exporter
gwifi watch --webhook <url> --format discord --interval 60  # Alerts: NEW_DEVICE, WAN/AP offline, MESH_DEGRADED, FIRMWARE_CHANGED
```
Import the prebuilt Grafana dashboard from [`docs/grafana/gwifi-dashboard.json`](docs/grafana/gwifi-dashboard.json), or launch via Docker Compose profiles:
```bash
docker compose --profile observability up -d
```

### 3. Network Health Doctor & Automatic DNS Failover Watchdog
```bash
gwifi doctor                                 # 0-100 audit: WAN, Double NAT, DNS latency, mesh, UPnP/WPA3, port forwards, bands
gwifi doctor --offline --json                # Skip local LAN/UDP probes for cloud-only or CI environments
gwifi dns-watchdog --primary 192.168.86.53 --fallback 1.1.1.1 1.0.0.1 --fail-threshold 3 --recover-threshold 3
```
Or run the Pi-hole / AdGuard Home failover daemon via Docker Compose:
```bash
docker compose --profile failover up -d
```

### 4. APK Protocol Regression Harness (`gwifi schema-diff`)
```bash
gwifi schema-diff old_schemas.json new_schemas.json --contract schemas/rpc_contract.json --fail-on-breaking
```
Tracks breaking RPC/key/enum drift across Google Home Android releases against [`schemas/rpc_contract.json`](schemas/rpc_contract.json).

---

## License

Licensed under the **MIT License** — see [LICENSE](LICENSE) for full terms.
