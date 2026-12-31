# AGENTS.md — Guide for AI Agents Using `gwifi`

This repository provides `gwifi`, a standalone, cross-platform Python CLI and library for inspecting and configuring **Google Wifi** and **Nest Wifi** mesh networks programmatically via Google's cloud Foyer API (`googlehomefoyer-pa.googleapis.com`) — without needing the Google Home mobile app.

Use this tool when a user asks you to audit, optimize, automate, or change settings on a Google Wifi / Nest Wifi network (DNS, port forwarding, static DHCP reservations, IPv6, UPnP, LAN/DHCP pool, WPA3, WAN speed test, connected device listing, device pause/prioritization, LED brightness, or rebooting).

---

## 1. Quick Setup (Pick One)

### Option A: Install from PyPI (`gwifi`) into a virtual environment
```bash
# Linux / macOS
python3 -m venv .venv
.venv/bin/pip install gwifi              # CLI & library (or "gwifi[mcp]" / "gwifi[web]" / "gwifi[all]")

# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\pip.exe install gwifi    # CLI & library (or "gwifi[mcp]" / "gwifi[web]" / "gwifi[all]")
```

### Option B: From a local clone
```bash
# Linux / macOS
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install --no-deps -e .

# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\pip.exe install --no-deps -e .
```

Smoke-test without credentials:
```bash
gwifi --help
gwifi reboot --dry-run
```

---

## 2. One-Time Authentication (Human-in-the-Loop Required)

Google Wifi does **not** expose a local write API on `192.168.86.1`. Authentication uses `gpsoauth` against the Google account that owns the Wi-Fi network.

**Agent rules for authentication:**
1. Check if `~/.config/gwifi/config.json` already exists (e.g., run `gwifi status`). If it works, skip auth.
2. If not configured, instruct the user to perform the one-time browser step (do **not** attempt to bypass interactive Google login or CAPTCHAs):
   - Open `https://accounts.google.com/EmbeddedSetup` in their browser.
   - Sign in with the Google account that owns the Google Wifi / Nest Wifi network and click **I agree** (the page may hang — that is expected).
   - Open DevTools -> **Application** -> **Cookies** -> copy the `oauth_token` cookie (`oauth2_4/...`).
   - Run `gwifi auth` (or `python -m gwifi auth`) and paste the token into the hidden prompt.
3. `gwifi auth` exchanges `oauth_token` for a long-lived `master_token`, auto-discovers the user's `group_id` (and SSID), and stores credentials **outside the repo** at `~/.config/gwifi/config.json`.
4. **Never** echo, log, transmit, or commit `~/.config/gwifi/config.json`, `master_token`, `oauth_token`, or unredacted Wi-Fi PSKs (`--no-redact`).

---

## 3. Safe Agent Operating Workflow

Follow this sequence whenever modifying a live network:

1. **Discover current state first (read-only):**
   - `gwifi status` — check WAN IP, online state, node firmware, and uptimes.
   - `gwifi groups --raw` — inspect full network settings (PSKs, KEKs, and emails are redacted automatically).
   - `gwifi devices --json` (add `--macs` if MAC addresses are needed) — retrieve exact `stationId` and IPv4 addresses before creating port forwards or static IP reservations.
2. **Preview every write with `--dry-run`:**
   - Every write command validates arguments locally (IPv4/IPv6 syntax, port ranges, subnet/DHCP containment) and outputs the exact REST or gRPC payload without making network calls.
3. **Confirm disruptive changes with the user before running live:**
   - `dns`, `lan`, `reboot`, `ipv6`, and `port-forward` can briefly interrupt connectivity or change routing for LAN/homelab services (e.g., local DNS servers like AdGuard Home / Pi-hole). Always confirm before executing live.
4. **Use `--wait` for async gRPC writes:**
   - Pass `--wait` on `dns`, `port-forward`, `static-ip`, `ipv6`, `upnp`, and `lan` so `gwifi` polls `OperationsService/GetOperation` until `DONE`.
5. **Verify live after the change:**
   - Re-run `gwifi status`, `gwifi groups --raw`, or an OS-level check (`nslookup`, `curl`, etc.) to confirm the setting took effect.

---

## 4. Command Reference for Agents

| Intent | Command | Transport | Risk / Notes |
|---|---|---|---|
| List networks / dump config | `gwifi groups [--raw]` | REST `GET /v2/groups` | Read-only; secrets redacted by default |
| Check WAN & mesh nodes | `gwifi status` | REST `GET /v2/groups/{id}/status` | Read-only |
| List connected devices | `gwifi devices [--macs] [--json]` | REST `GET /v2/groups/{id}/stations` | Read-only; use `--json` for structured parsing |
| Realtime throughput | `gwifi metrics` | REST `GET /v2/groups/{id}/realtimeMetrics` | Read-only |
| Run WAN speed test | `gwifi speedtest [--grpc] [--wait] [--dry-run]` | REST `wanSpeedTest` or gRPC `StartWanSpeedTest` | Read/diagnostic (~30s; saturates WAN briefly) |
| Run mesh speed test | `gwifi meshtest [--ap <id>] [--root-ap <id>] [--grpc] [--wait] [--dry-run]` | REST `meshSpeedTest` or 2-step gRPC `EnableLocalSpeedTest` + `StartMeshSpeedTest` | Live-verified with `--grpc --wait`; returns fresh `GetMeshSpeedTestResults` |
| Set DNS (Auto / ISP / Custom) | `gwifi dns --mode auto\|isp\|custom [--servers ...] [--wait] [--dry-run]` | gRPC `NetworkSettingsService/UpdateDns` | Disruptive; verify local DNS / homelab first |
| Add IPv4 port forward | `gwifi port-forward add --ip <ip> --wan-port <p\|a-b> [--lan-port <p>] --proto tcp\|udp\|both [--wait] [--dry-run]` | gRPC `NetworkSettingsService/CreatePortForwarding` | Write; validates LAN IP and port range |
| Add IPv6 exposed port | `gwifi port-forward add-ipv6 --station <id> --port <p\|a-b> --proto tcp\|udp\|both [--wait] [--dry-run]` | gRPC `NetworkSettingsService/CreateExposedPort` | Write |
| Delete port forward | `gwifi port-forward delete --station <id> --wan-port <p\|a-b> [--lan-port <p>] --proto tcp\|udp\|both [--ipv6] [--wait] [--dry-run]` | gRPC `NetworkSettingsService/DeleteExposedPort` | Write |
| Set/remove static DHCP IP | `gwifi static-ip --station <id> (--ip <ip> \| --remove) [--wait] [--dry-run]` | gRPC `StationsService/UpdateStationStaticIp` | Write; get `<id>` from `gwifi devices --json` |
| Toggle IPv6 | `gwifi ipv6 --on\|--off [--wait] [--dry-run]` | gRPC `NetworkSettingsService/UpdateIpv6Config` | Potentially disruptive |
| Toggle UPnP | `gwifi upnp --on\|--off [--wait] [--dry-run]` | gRPC `NetworkSettingsService/UpdateUpnpConfig` | Write |
| Change LAN CIDR / DHCP pool | `gwifi lan --ip <ip> --netmask <mask> --dhcp-start <ip> --dhcp-end <ip> [--wait] [--dry-run]` | gRPC `NetworkSettingsService/UpdateLanAddresses` | High risk — reconnects LAN devices |
| Toggle WPA3 | `gwifi wpa3 --on\|--off [--dry-run]` | gRPC `NetworkSettingsService/UpdateWpa3` | Older Wi-Fi clients may disconnect |
| Toggle 160 MHz channel width | `gwifi bandwidth-160mhz --on\|--off [--dry-run]` | gRPC `NetworkSettingsService/UpdateSpectrumConfig` | 5 GHz Wi-Fi briefly resets |
| Change primary Wi-Fi SSID/PSK | `gwifi wifi --ssid <name> [--psk <pass>] [--wait] [--dry-run]` | gRPC `NetworkSettingsService/UpdatePrimaryWirelessConfig` | High risk — disconnects all Wi-Fi clients; PSK redacted in `--dry-run` |
| Configure Guest Wi-Fi | `gwifi guest-wifi set --on\|--off [--ssid ...] [--psk ...] [--share-stations ...] [--wait] [--dry-run]` | gRPC `NetworkSettingsService/UpdateGuestWirelessConfig` | Write; PSK redacted in `--dry-run` |
| Guest PSK display visibility | `gwifi guest-wifi psk-visibility --show\|--hide [--dry-run]` | gRPC `NetworkSettingsService/UpdateGuestNetworkPskVisibility` | Non-disruptive write |
| Retrieve Wi-Fi PSKs | `gwifi psks [--no-redact] [--dry-run]` | gRPC `CreateOperationForGetPsks` + `GetPsks` | Read; redacted by default — never print plaintext unless user explicitly asks |
| Per-device Wi-Fi speed test | `gwifi device-speedtest run --stations <id...> [--wait]` / `results [--all]` | gRPC `StartWifiblasterSpeedTest` + `GetWifiblasterSpeedTestResults` | Diagnostic |
| Cloud Services / telemetry opt-ins | `gwifi privacy [--cloud-services on\|off] [--anonymous-stats on\|off] [--nlos-stats on\|off] [--wait] [--dry-run]` | gRPC `UtilityService/UpdateDataCollection` | Write; disabling Cloud Services turns off cloud analytics |
| Family Wi-Fi labels (device groups) | `gwifi labels create\|update\|delete ...` | gRPC `StationsService/{Create,Update,Delete}StationSet` | Write |
| Family Wi-Fi SafeSearch filter | `gwifi safe-search --labels <id...> --on\|--off [--create] [--dry-run]` | gRPC `FamilyHubService/{Create,Update}ContentFilteringPolicies` | Write |
| Group / timed pause | `gwifi family-pause --on\|--off [--stations ...] [--labels ...] [--minutes N] [--wait] [--dry-run]` | gRPC `FamilyHubService/UpdateStationBlocking` | Write |
| Firmware update status / reboot | `gwifi firmware status --version <v> --model <m>` / `ota-status` / `reboot-when-ready` | gRPC `GetApSoftwareStatus` / `GetGroupOTAStatus` / `RebootGroupWhenUpdateReady` | Read / scheduled reboot |
| Historical bandwidth usage | `gwifi usage [--by-device] [--period day\|week\|month] [--timezone TZ] [--series]` | gRPC `FrontendMetricsService/Get{,Station}HistoricalUsageMetrics` | Read-only (note: occasional `INTERNAL` retries from backend) |
| List active pauses | `gwifi pauses` | gRPC `FrontendSchedulingService/ListCurrentPauses` | Read-only |
| Historical mesh speed results | `gwifi mesh-results` | gRPC `InsightsService/GetMeshSpeedTestResults` | Read-only |
| PPN (VPN) status & exclusions | `gwifi ppn status` / `exclude\|include --stations ...` | gRPC `GetPpn` / `UpdatePpnStationExclusionRules` | Read / write |
| Recurring pause schedules | `gwifi schedule create\|update\|delete ...` | gRPC `FamilyHubService/{Create,Update,Delete}BlockingSchedule` | Write |
| Read Home Graph preferences | `gwifi prefs get [qos\|labs\|channel\|notifications\|isp-access\|afc\|all] [--json]` | gRPC `UsersService/GetUserPreferences` (`homegraph` scope) | Read-only; uses `hgsStructureId` from `/v2/groups` |
| Set Home Graph preference | `gwifi prefs set --selector <s\|id> --category <c\|id> --on\|--off [--dry-run]` | gRPC `UsersService/SetUserPreferences` (`homegraph` scope) | Preserves exact `bcli` bytes from live read |
| Preferred Activities QoS | `gwifi qos [--video-conferencing on\|off] [--gaming on\|off] [--voip on\|off] [--dry-run]` | gRPC `UsersService/{Get,Set}UserPreferences` (selector `82`) | Write with `--dry-run` preview |
| Wi-Fi push notifications | `gwifi notifications [--new-device on\|off] [--guest-new-device on\|off] [--psk-mismatch on\|off] [--offline on\|off] [--dry-run]` | gRPC `UsersService/{Get,Set}UserPreferences` (selector `99`) | Write with `--dry-run` preview |
| Home Graph / Matter trait command | `gwifi mesh-command --structure <id> --target-path <p> --command-type <t>` | gRPC `MeshInteractionService/SendCommands` (`homegraph` scope) | Generic trait command runner |
| Pause / unpause a device | `gwifi pause <station_id> --on\|--off [--dry-run]` | REST `PUT .../stationBlocking` | Write |
| Prioritize a device | `gwifi prioritize [<station_id>] [--hours 1..6] [--grpc] [--clear] [--wait] [--dry-run]` | REST `PUT/DELETE` or gRPC `{Update,Delete}PrioritizedStation` | Write |
| Rename a device | `gwifi rename-device --station <id> --name <name> [--dry-run]` | gRPC `StationsService/UpdateStationName` | Non-disruptive write |
| Toggle Bridge Mode / NAT | `gwifi bridge-mode --on\|--off [--ap <id>] [--wait] [--dry-run]` | gRPC `NetworkSettingsService/UpdateBridgeMode` | High risk; Google Home restricts to single standalone root AP |
| Update mesh network | `gwifi mesh-update [--wait] [--dry-run]` | gRPC `NetworkSettingsService/UpdateMeshNetwork` | Write |
| Read local router status | `gwifi local-status [--ip <ip>] [--https] [--token <lat>] [--no-redact]` | Local `GET /api/v1/status` (`:80` or `:8443`) | Read-only over LAN; redacted by default |
| Set WAN mode (DHCP/PPPoE/Static) | `gwifi wan dhcp\|pppoe\|static [--ip <ip>] [--token <lat>] [--dry-run]` | Local `POST https://<ip>:8443/api/v1/wan-configuration` | High risk — changes upstream WAN; PPPoE password & token redacted in `--dry-run` |
| Export declarative config | `gwifi export [-o network.yaml] [--format yaml\|json]` | REST read-only | Read-only; secrets never exported |
| Plan declarative drift | `gwifi plan -f network.yaml [--prune] [--exit-code] [--json]` | REST read-only | Read-only; exits `2` on drift with `--exit-code` |
| Apply declarative config | `gwifi apply -f network.yaml [--prune] [--dry-run] [--wait] [--yes]` | Ordered gRPC writes | Always `--dry-run` first; deletions require `--prune` |
| Network health audit | `gwifi doctor [--offline] [--fix] [--json]` | REST/gRPC + optional LAN/UDP probes | Read-only; returns 0–100 score + fix descriptors |
| DNS failover watchdog | `gwifi dns-watchdog --primary <ip> --fallback <ip...> [--dry-run] [--once]` | UDP/53 probe + gRPC `UpdateDns` | Hysteresis failover for Pi-hole/AdGuard Home |
| Prometheus exporter | `gwifi exporter [--host 127.0.0.1] [--port 9876] [--interval 30]` | Background poll -> `/metrics` | Read-only metrics server |
| Event webhook watchdog | `gwifi watch [--webhook <url>] [--format generic\|discord\|slack\|ntfy] [--dry-run] [--once]` | REST/gRPC diff + webhook POST | Baseline initialized cleanly on first run |
| APK schema diff | `gwifi schema-diff <old.json> <new.json> [--contract <path>] [--fail-on-breaking]` | Offline JSON diff | Exits `2` on breaking contract drift |
| Set AP LED brightness | `gwifi lighting <ap_id> --intensity 0..100 [--auto] [--dry-run]` | REST `PUT /v2/accesspoints/{id}/lighting` | Non-disruptive write |
| Reboot mesh or single AP | `gwifi reboot [--ap <id>] [--dry-run]` | REST + gRPC fallback `UtilityService/RebootGroup` | Drops Wi-Fi & LAN for ~90-120s |

**Service coverage & architectural boundaries:** `NetworkSettingsService` (23/23) and `StationsService` (9/9) are 100% mapped, plus the local `:8443` `/api/v1/` WAN API. Remaining Google Home settings outside standalone CLI writes: Preferred Activities QoS (Video Conferencing / Gaming / VoIP), Wi-Fi Labs, Notifications, Software Channel, and AFC (`UsersService/{Get,Set}UserPreferences` Structure preferences); Matter traits (use `gwifi mesh-command`); and intentionally omitted OOBE / factory reset.

Global flags before the subcommand:
- `--config <path>` — override `~/.config/gwifi/config.json`
- `--group <group_id>` — target a specific network when the account owns multiple groups

---

## 5. Architecture & Key Files

- `gwifi/auth.py` — `gpsoauth` token exchange, caching, and `~/.config/gwifi/config.json` storage.
- `gwifi/client.py` — `GoogleWifiClient` (REST v2 + gRPC unary-unary helper + `redact_sensitive`).
- `gwifi/proto_wire.py` — Zero-dependency Proto3 wire encoder/decoder (no `.proto` compiler required at runtime).
- `gwifi/web/` — Local FastAPI dashboard (`app.py`, `demo.py`, `static/`) launched via `gwifi ui` or Docker.
- `gwifi/desktop.py` — Standalone `pywebview` native window launcher (`gwifi desktop` / `gwifi-desktop`).
- `gwifi/mcp_server.py` — MCP tool server (`gwifi mcp` / `gwifi-mcp`) where every write tool defaults to `dry_run=True`.
- `custom_components/gwifi/` & `hacs.json` — Home Assistant HACS integration.
- `.github/workflows/` — CI (`ci.yml`), PyPI Trusted Publishing (`publish-pypi.yml`), and multi-OS desktop release builds (`build-desktop.yml`).
- `gwifi/local.py` — Local router HTTP `:80` / HTTPS `:8443` `/api/v1/` client (`get_local_status`, `set_wan_config`, `resolve_root_ap_local_info`).
- `gwifi/settings.py` — Validated gRPC operations extracted from Google Home `4.42.29.2` (`NetworkSettingsService` 23/23, `StationsService` 9/9, `FamilyHubService`, `UtilityService`, `VersionsService`, `InsightsService`, `home.cloud.fe.app.wifi.*`, and `MeshInteractionService`).
- `gwifi/cli.py` — CLI entry point (`gwifi` / `python -m gwifi`).
- `schemas/PHASE2_FINDINGS.md` — Exact gRPC service paths, Proto3 field numbers, and enum definitions.
- `API_AUDIT.md` — Endpoint inventory, auth flow, and REST vs. gRPC findings.
- `scripts/setup_jadx.py` & `scripts/extract_apk_schemas.py` — Reproducible JADX decompilation and schema scanner if a future Google Home APK adds or changes RPCs.

---

## 6. Verification & Offline Tests

```bash
python -m pytest -v
```
All 51 unit tests run 100% offline using mocked responses and placeholder fixtures (`MyHomeWifi`, `g1`, `grp-42`) with zero network calls.
