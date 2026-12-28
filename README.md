# gwifi — Google Wifi / Nest Wifi CLI & Schema Extractor

Cross-platform Python CLI for Google Wifi / Nest Wifi via `https://googlehomefoyer-pa.googleapis.com/v2` (with gRPC fallback for network reboot), plus a portable JADX pipeline for extracting unmapped write schemas from the Google Home Android APK.

## Setup (Windows & Linux / Proxmox)

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
```

### Linux / Proxmox (bash)
```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## One-Time Authentication

Credentials are stored outside the repository at `~/.config/gwifi/config.json` (mode `0600` on POSIX).

```bash
python -m gwifi auth
```

Follow the prompts:
1. Open `https://accounts.google.com/EmbeddedSetup` in a browser.
2. Sign in with the Google account that owns the Wi-Fi network and click **I agree** (the page may hang).
3. In DevTools → **Application** → **Cookies**, copy the `oauth_token` cookie (`oauth2_4/...`).
4. Paste it into the hidden prompt (or pass `--oauth-token` via a temporary variable).

### Network / SSID Configuration

No personal Wi-Fi SSID or group ID is hardcoded in `gwifi`:
- Running `python -m gwifi auth` automatically discovers your Google Wifi network (`group_id` and SSID) and saves the default `group_id` to `~/.config/gwifi/config.json`.
- If you manage multiple Google Wifi networks (or want to switch networks later), run `python -m gwifi groups` to list your group IDs, then either pass `--group <group_id>` on any command or update `"group_id"` in `~/.config/gwifi/config.json`.
- Any example IPs in the CLI examples below (such as `192.168.86.x`) and the mock SSID (`MyHomeWifi`) in `tests/test_cli.py` and `tests/test_client.py` are placeholders only—replace the example IPs/station IDs with values from `python -m gwifi devices` for your own network.

## CLI Usage

```bash
python -m gwifi groups [--raw] [--no-redact]
python -m gwifi status
python -m gwifi devices [--macs] [--json]
python -m gwifi metrics
python -m gwifi speedtest
python -m gwifi meshtest [--ap <ap_id>]
python -m gwifi reboot [--ap <ap_id>] [--dry-run]
python -m gwifi pause <station_id> --on|--off [--dry-run]
python -m gwifi prioritize [<station_id>] [--hours 1..6] [--clear] [--dry-run]
python -m gwifi lighting <ap_id> --intensity 0..100 [--auto] [--dry-run]
```

### Phase 3 gRPC Write Settings (Extracted from Google Home `4.42.29.2`)

All settings below talk directly to `googlehomefoyer-pa.googleapis.com:443` via gRPC Proto3 (see `schemas/PHASE2_FINDINGS.md`). Every command validates inputs locally and supports `--dry-run` (and `--wait` where an async operation ID is returned).

```bash
python -m gwifi dns --mode auto|isp|custom [--servers 192.168.86.53 ...] [--ipv6-servers ...] [--dry-run] [--wait]
python -m gwifi port-forward add --ip 192.168.86.51 --wan-port 51820 [--lan-port 51820] --proto udp|tcp|both [--dry-run] [--wait]
python -m gwifi port-forward add-ipv6 --station <station_id> --port 51820 --proto udp|tcp|both [--dry-run] [--wait]
python -m gwifi port-forward delete --station <station_id> --wan-port 51820 [--lan-port 51820] --proto udp|tcp|both [--ipv6] [--dry-run] [--wait]
python -m gwifi static-ip --station <station_id> (--ip 192.168.86.51 | --remove) [--dry-run] [--wait]
python -m gwifi ipv6 --on|--off [--dry-run] [--wait]
python -m gwifi upnp --on|--off [--dry-run] [--wait]
python -m gwifi lan --ip 192.168.86.1 --netmask 255.255.255.0 --dhcp-start 192.168.86.20 --dhcp-end 192.168.86.250 [--dry-run] [--wait]
python -m gwifi wpa3 --on|--off [--dry-run]
```

## Automated Weekly Reboot on Proxmox / Linux

Once `~/.config/gwifi/config.json` is configured on your Linux host, you can run a weekly off-peak reboot via cron (e.g. Sundays at 04:00):

```cron
0 4 * * 0 /path/to/google-wifi-api/.venv/bin/python -m gwifi reboot >> /var/log/gwifi-reboot.log 2>&1
```

## Phase 2: APK Schema Extraction (DNS, Port Forwarding, Static IP, IPv6, UPnP)

1. Install portable JADX `1.5.7` into `tools/jadx/` (requires Java 17+):
   ```bash
   python scripts/setup_jadx.py
   ```
2. Place the **Google Home APK** (`com.google.android.apps.chromecast.app`, `.apk` / `.apkm` / `.xapk`) — and optionally the legacy Google Wifi APK (`com.google.android.apps.access.wifi.consumer`) — into `apk/`.
3. Run:
   ```bash
   python scripts/extract_apk_schemas.py
   ```
   Extracted evidence is saved locally to `schemas/extracted_schemas.json` (gitignored so local paths and raw APK scan dumps are not committed).

## Running Offline Tests

```bash
python -m pytest -v
```

*(Tests run fully offline using mock fixtures such as the placeholder SSID `MyHomeWifi` and require no real credentials or network access.)*

## License

Licensed under the **MIT + NO CLAUDE License (MITNC-1.0)** — see [LICENSE](LICENSE) for full terms.
