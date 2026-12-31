# Google Wifi / Nest Wifi API Audit

Audit of existing public GitHub repositories documenting the unofficial Google Wifi / Nest Wifi APIs (`googlehomefoyer-pa.googleapis.com` and `accesspoints.googleapis.com`), compiled on **2026-12-27** to identify what is already mapped vs. what still requires reverse-engineering the Google Home APK (`com.google.android.apps.chromecast.app`).

---

## 1. Source Repositories Inspected

| Repository | Last Push | Base Host | Role |
|---|---|---|---|
| `djtimca/googlewifi-api` | 2026-11-04 | `https://googlehomefoyer-pa.googleapis.com/v2` | Actively maintained Python wrapper (`gpsoauth` + REST + `ghome_foyer_api` gRPC) |
| `joep1000/nest-rebooter` | 2026-03-17 | `https://googlehomefoyer-pa.googleapis.com/v2` | Python scheduled-reboot script (REST + gRPC fallback via `UtilityService`) |
| `JamesHawkinss/google-wifi-api-node` | 2021-10-25 | `https://accesspoints.googleapis.com/v2` | Node.js wrapper + `ENDPOINTS.md` checklist |
| `AngeloD2022/GoogleWiFiDesktop` | 2022-04-14 | `https://googlehomefoyer-pa.googleapis.com/v2` | C++/Qt desktop client (read + pause/prioritize; unused structs for WAN/port forwarding) |
| `olssonm/google-wifi-api` (+ Issue #6) | 2018-09-10 | `http://192.168.86.1/api/v1` | Legacy local endpoints + Issue #6 dump of `com.google.api.services.accesspoints.v2.AccessPoints` |
| `JamesHawkinss/google-wifi-dashboard` | 2021-12-01 | Uses `google-wifi-api-node` | Web dashboard frontend (tree inspected only) |

---

## 2. Authentication Summary

### Current Flow (`djtimca/googlewifi-api` & `joep1000/nest-rebooter`)
1. User signs into `https://accounts.google.com/EmbeddedSetup` in a browser with the Google Home **owner** account and copies the short-lived `oauth_token` cookie (`oauth2_4/...`).
2. `gpsoauth.exchange_token(email, oauth_token, android_id)` exchanges it once for a long-lived **Master Token** (`aas_et/...` or `oauth2rt_1/...`).
3. `gpsoauth.perform_oauth(...)` mints a short-lived Bearer access token:
   - `app`: `com.google.android.apps.chromecast.app`
   - `client_sig`: `24bb24c05e47e0aefa68a58a766179d9b613a600`
   - `service` (`djtimca/googlewifi-api`): `oauth2:https://www.googleapis.com/auth/accesspoints`
   - `service` (`joep1000/nest-rebooter`): `oauth2:https://www.google.com/accounts/OAuthLogin`
4. Pass `Authorization: Bearer <token>` and `Content-Type: application/json; charset=utf-8` to `https://googlehomefoyer-pa.googleapis.com/v2/...` (or gRPC metadata on `googlehomefoyer-pa.googleapis.com:443`).

### Legacy Flow (`JamesHawkinss/google-wifi-api-node`)
- Calls `POST https://oauthaccountmanager.googleapis.com/v1/issuetoken` with `app_id=com.google.OnHub`, `client_id=586698244315-vc96jg3mn4nap78iir799fc2ll3rk18s.apps.googleusercontent.com`, `lib_ver=3.3`, `response_type=token`, and scope `https://www.googleapis.com/auth/accesspoints https://www.googleapis.com/auth/clouddevices`, targeting `https://accesspoints.googleapis.com/v2/...`.

---

## 3. Capability Matrix

**Status legend:**
- **Mapped (verified in code)** — URL, HTTP method, and payload/response fields implemented in at least one inspected repo.
- **Path only (no schema)** — HTTP method and route listed in `ENDPOINTS.md` / `olssonm` Issue #6, but request/response body schema is **not** implemented or documented in the inspected repos.
- **Local only / restricted** — Router LAN endpoint under `http://192.168.86.1/api/v1/*`.

| Capability | Status | Method & Endpoint | Request / Response Notes | Source |
|---|---|---|---|---|
| List groups / network config | **Mapped (verified in code)** | `GET v2/groups?prettyPrint=false` | Returns `groups[]` with `id`, `accessPoints[]`, `groupSettings` (`lanSettings`, `wlanSettings`, `familyHubSettings`, `stationSets`), `managers[]` | `djtimca`, `nest-rebooter`, `GoogleWiFiDesktop` |
| Group status & WAN state | **Mapped (verified in code)** | `GET v2/groups/{groupId}/status?prettyPrint=false` | Returns `wanConnectionStatus`, `apStatuses[]` (`apId`, `apState`) | `djtimca`, `node` |
| Connected stations (devices) | **Mapped (verified in code)** | `GET v2/groups/{groupId}/stations?prettyPrint=false` | Returns `stations[]` (`id`, `apId`, `friendlyName`, `friendlyType`, `curatedOuiName`, `ipAddress`, `connected`, `wirelessBand`) | `djtimca`, `GoogleWiFiDesktop`, `node` |
| Station MAC addresses | **Mapped (verified in code)** | `POST v2/groups/{groupId}/stations/operations/sensitiveInfo` → poll `GET v2/operations/{opId}` → `GET v2/operations/{opId}/sensitiveInfo` | Body: `{"stationIds": [...]}`. Returns `stationSensitiveInfos[]` with `stationId`, `macAddress`. Legacy repos list `/macAddresses` instead of `/sensitiveInfo`. | `djtimca`, `GoogleWiFiDesktop` (legacy: `node`) |
| Realtime traffic metrics | **Mapped (verified in code)** | `GET v2/groups/{groupId}/realtimeMetrics?prettyPrint=false` | Returns `groupTraffic` and `stationMetrics[]` (`station.id`, `traffic`) | `djtimca`, `GoogleWiFiDesktop`, `node` |
| Mesh config & child backhaul | **Mapped (read URL only)** | `GET v2/groups/{groupId}/meshConfiguration`, `GET v2/groups/{groupId}/backhaulOfChildNodes` | Implemented in `google-wifi-api-node`; response field details not parsed in wrapper | `node` |
| WAN speed test | **Mapped (verified in code)** | `POST v2/groups/{groupId}/wanSpeedTest` → poll `GET v2/operations/{opId}` → `GET v2/groups/{groupId}/speedTestResults?maxResultCount=1` | Empty `{}` POST; wait until `operationState == "DONE"`; returns `speedTestResults[]` (`downloadSpeedMbps`, `uploadSpeedMbps`, `timestamp`) | `djtimca`, `nest-rebooter` |
| Mesh speed test | **Mapped (URL + empty POST)** | `POST v2/accesspoints/{clientApId}/meshSpeedTest`, `GET v2/groups/{groupId}/meshSpeedTestResults` | Also `localSpeedTest` and `wifiblasterSpeedTest` / `wifiblasterSpeedTestResults` in `node`; polling/result schema not shown | `node` |
| Restart entire network | **Mapped (verified in code)** | `POST v2/groups/{groupId}/reboot?prettyPrint=false` (REST) **or** gRPC `/google.wirelessaccess.accesspoints.v2.UtilityService/RebootGroupWhenUpdateReady` | REST expects `{}` and returns `operation.operationState == "CREATED"`. gRPC request encodes `group_id` as protobuf field 1 (string). | `djtimca`, `nest-rebooter`, `node` |
| Restart single access point | **Mapped (verified in code)** | `POST v2/accesspoints/{apId}/reboot?prettyPrint=false` | Empty `{}`; returns `operation.operationState == "CREATED"` | `djtimca`, `node` |
| Pause / unpause device | **Mapped (verified in code)** | `PUT v2/groups/{groupId}/stationBlocking?prettyPrint=false` | `djtimca`: `{"blocked": "true"|"false", "stationId": "<id>"}`. `node`: `{"blocked": bool, "expiryTimestamp": ..., "stationId": [...]}` (or `"stationSetId": [...]`). Note `GoogleWiFiDesktop` has a bug assigning `request` into `stationId`. | `djtimca`, `node` |
| Prioritize device | **Mapped (verified in code)** | `PUT v2/groups/{groupId}/prioritizedStation?prettyPrint=false` / `DELETE v2/groups/{groupId}/prioritizedStation?prettyPrint=false` | `{"stationId": "<id>", "prioritizationEndTime": "<ISO-8601>"}` (1–6h in `djtimca`). Note `GoogleWiFiDesktop` has a typo (`prioritizatitonEndTime`). | `djtimca`, `node` |
| LED brightness | **Mapped (verified in code)** | `PUT v2/accesspoints/{apId}/lighting?prettyPrint=false` | `{"automatic": false, "intensity": 0..100}` | `djtimca`, `node` |
| Wi-Fi PSKs (passwords) | **Mapped (URL + op flow)** | `POST v2/groups/{groupId}/psks` → `GET v2/operations/{opId}/psks` | Implemented in `node` | `node` |
| Station sets (device groups) | **Mapped (URL only)** | `POST v2/groups/{groupId}/stationSets`, `POST`/`DELETE v2/groups/{groupId}/stationSets/{stationSetId}` | Body passed through verbatim in `node` | `node` |
| User preferences / insight cards / OOBE | **Mapped (basic)** | `GET`/`PUT v2/userPreferences`, `GET v2/oobeflow`, `GET`/`POST`/`DELETE v2/groups/{groupId}/insightCards...` | Implemented in `node` | `node` |
| **Custom DNS configuration** | **Path only (no schema)** | `PUT v2/groups/{groupId}/dnsConfig` | No request body documented anywhere in inspected repos (`GoogleWiFiDesktop` only declares an unused `QString dnsMode` field). | `olssonm` #6, `ENDPOINTS.md` |
| **Port forwarding rules** | **Path only (no schema)** | `POST v2/groups/{groupId}/portForwarding`, `DELETE v2/groups/{groupId}/portForwarding` | No request body documented. `GoogleWiFiDesktop` header declares an unused struct with `wanStartPort`, `wanEndPort`, `lanStartPort`, `forwardTcp`, `ip` (no serialization code). | `olssonm` #6, `ENDPOINTS.md`, `GoogleWiFiDesktop` |
| **Static IP / DHCP reservations** | **Path only (no schema)** | `PUT v2/groups/{groupId}/stations/{stationId}/staticIp` | No request body documented. | `olssonm` #6, `ENDPOINTS.md` |
| **IPv6** | **Path only (no schema)** | `PUT v2/groups/{groupId}/ipv6` | No request body documented. | `olssonm` #6, `ENDPOINTS.md` |
| **UPnP** | **Path only (no schema)** | `PUT v2/groups/{groupId}/upnpConfig` | No request body documented. | `olssonm` #6, `ENDPOINTS.md` |
| **Guest Wi-Fi** | **Path only (no schema)** | `PUT v2/groups/{groupId}/guestWirelessConfig` | No request body documented. | `olssonm` #6, `ENDPOINTS.md` |
| **Main Wi-Fi config** | **Path only (no schema)** | `PUT v2/groups/{groupId}/wirelessConfig` | No request body documented. | `olssonm` #6, `ENDPOINTS.md` |
| **LAN IP / DHCP pool** | **Path only (no schema)** | `PUT v2/groups/{groupId}/lanAddresses` | Read fields seen in `GoogleWiFiDesktop`: `ipAddress`, `netmask`, `dhcpPoolBegin`, `dhcpPoolEnd`. Write schema undocumented. | `olssonm` #6, `ENDPOINTS.md` |
| **Mesh network settings** | **Path only (no schema)** | `PUT v2/groups/{groupId}/meshNetwork` | No request body documented. | `olssonm` #6, `ENDPOINTS.md` |
| **Bridge mode (per AP)** | **Path only (no schema)** | `PUT v2/accesspoints/{apId}/bridgeMode` | No request body documented. | `olssonm` #6, `ENDPOINTS.md` |
| **Default prioritized station** | **Path only (no schema)** | `PUT v2/groups/{groupId}/defaultPrioritizedStation` | No request body documented. | `olssonm` #6, `ENDPOINTS.md` |
| **Other unmapped routes** | **Path only (no schema)** | `blockingSchedules`, `contentFilteringPolicies`, `stationName`, `apSoftwareChannel`, `dataCollection`, `room`, `managers`, `startLogUpload`, `historicalUsage`, `rebootWhenUpdateReady` | Full list in `JamesHawkinss/google-wifi-api-node/ENDPOINTS.md` and `olssonm/google-wifi-api#6`. | `olssonm` #6, `ENDPOINTS.md` |
| Local status (`192.168.86.1`) | **Local only / restricted** | `GET /api/v1/status` | Works unauthenticated (read-only). Other `olssonm` local endpoints (`diagnostic-report`, `mesh-info`, etc.) returned 404 on firmware `14150.376.32` in prior testing. | `olssonm` + local check |

---

## 4. Phase 2 & v0.4.0 Static APK Reverse Engineering Results (Completed)

Extracted from **Google Home `4.42.29.2`** (`com.google.android.apps.chromecast.app`, SHA-256 `8bde46311915a70ca2bf51c3b664344487b700b5c21efa46542eed0c9f363b9e`, `base.apk` 8 DEX files) using portable **JADX `1.5.7`** plus direct DEX bytecode inspection for JADX-overflowed methods. Full field-by-field evidence is saved in [schemas/PHASE2_FINDINGS.md](schemas/PHASE2_FINDINGS.md) and raw scan output in [schemas/extracted_schemas.json](schemas/extracted_schemas.json).

**Service coverage:**
- `google.wirelessaccess.accesspoints.v2.NetworkSettingsService`: **23 / 23 (100%)** RPCs mapped.
- `google.wirelessaccess.accesspoints.v2.StationsService`: **9 / 9 (100%)** RPCs mapped.
- Local router `/api/v1/` HTTPS `:8443` / HTTP `:80` API: `status` (verified live `200 OK`) and `wan-configuration` (DHCP / PPPoE / Static) mapped in `gwifi/local.py`.

**Key finding:** Modern Google Home (`4.42.29.2`) uses **gRPC (Proto3)** exclusively on `googlehomefoyer-pa.googleapis.com:443` for cloud settings (zero `v2/groups/...` REST write paths remain in the app), plus local router HTTPS `:8443` `/api/v1/wan-configuration` for WAN mode changes:

| Setting | Status | Service / Method or Endpoint | Request Fields |
|---|---|---|---|
| **Custom DNS** | Mapped | `NetworkSettingsService/UpdateDns` | `#1 group_id`, `#2 DnsConfig` (`#1 enum mode`: `1=AUTO, 2=ISP, 3=CUSTOM`, `#2 repeated ipv4_servers`, `#3 repeated ipv6_servers`) |
| **Port Forwarding (IPv4 Create)** | Mapped | `NetworkSettingsService/CreatePortForwarding` | `#1 group_id`, `#2 PortForwarding` (`#1 wan_start`, `#2 wan_end`, `#3 lan_start`, `#4 forward_tcp`, `#5 forward_udp`, `#6 ip_address`) |
| **Exposed Port (IPv6 Create)** | Mapped | `NetworkSettingsService/CreateExposedPort` | `#1 group_id`, `#2 ExposedPort` (`#1 station_id`, `#2 ip_version=2`, `#3 start`, `#4 end`, `#5 lan_start`, `#6 tcp`, `#7 udp`) |
| **Port Forwarding Delete (IPv4/IPv6)** | Mapped | `NetworkSettingsService/DeleteExposedPort` | `#1 group_id`, `#2 ExposedPort` (`#1 station_id`, `#2 ip_version=1\|2`, `#3 start`, `#4 end`, `#5 lan_start`, `#6 tcp`, `#7 udp`) |
| **Static IP / DHCP Reservation** | Mapped | `StationsService/UpdateStationStaticIp` | `#1 group_id`, `#2 Reservation` (`#1 station_id`, `#2 ip_address`), `#3 bool remove` |
| **Rename Device** | Mapped | `StationsService/UpdateStationName` | `#1 group_id`, `#2 station_id`, `#3 friendly_name` |
| **IPv6 Toggle** | Mapped | `NetworkSettingsService/UpdateIpv6Config` | `#1 group_id`, `#2 bool enabled` |
| **UPnP Toggle** | Mapped | `NetworkSettingsService/UpdateUpnpConfig` | `#1 group_id`, `#2 bool enabled` |
| **LAN Pool / DHCP** | Mapped | `NetworkSettingsService/UpdateLanAddresses` | `#1 group_id`, `#2 LanAddresses` (`#1 ip_address`, `#2 netmask`, `#3 dhcp_pool_begin`, `#4 dhcp_pool_end`) |
| **Bridge Mode (standalone root AP)** | Mapped | `NetworkSettingsService/UpdateBridgeMode` | `#1 ap_id`, `#2 bool is_bridged` (`true`=Bridge, `false`=NAT; single-router constraint) |
| **Mesh Speed Test (2-step)** | Mapped (live-verified) | `EnableLocalSpeedTest` + `StartMeshSpeedTest` | `#1 root_ap_id`, then `#1 leaf_ap_id`, `#2 root_ap_id` → `InsightsService/GetMeshSpeedTestResults` |
| **WAN Speed Test (gRPC)** | Mapped | `NetworkSettingsService/StartWanSpeedTest` | `#1 group_id` |
| **Clear Prioritized Station (gRPC)** | Mapped | `NetworkSettingsService/DeletePrioritizedStation` | `#1 group_id` |
| **Update Mesh Network** | Mapped | `NetworkSettingsService/UpdateMeshNetwork` | `#1 group_id` |
| **WAN Mode (DHCP / PPPoE / Static)** | Mapped | Local `POST https://<ip>:8443/api/v1/wan-configuration` | `Origin`, `X-XSRF-Protection: 1`, `cast-local-authorization-token`; JSON body (`type: dhcp\|pppoe\|static`) |
| **Local Router Status** | Mapped (live-verified) | Local `GET http://<ip>/api/v1/status` or `https://<ip>:8443/api/v1/status` | Read-only JSON (`dns`, `software`, `system`, `wan`) |
| **Primary Wi-Fi / Guest Wi-Fi / WPA3 / 160 MHz** | Mapped | `UpdatePrimaryWirelessConfig`, `UpdateGuestWirelessConfig`, `UpdateWpa3`, `UpdateSpectrumConfig` | See `schemas/PHASE2_FINDINGS.md` |
| **Reboot / Operation Poll** | Mapped | `UtilityService/RebootGroup`, `OperationsService/GetOperationState` | `#1 group_id` / `#1 operation_id` |
| **Preferred Activities (QoS), Wi-Fi Labs, Notifications, Software Channel, ISP Access, AFC** | Mapped (`homegraph` scope) | `google.internal.home.foyer.v1.UsersService/{Get,Set}UserPreferences` | `gwifi prefs get\|set`, `gwifi qos`, `gwifi notifications` (`bcla` `82`/`84`/`85`/`99`/`115`/`142`; `ToggleState` `1=ON`, `2=OFF`) |
| **Matter / Nest Wifi Pro traits** | Generic runner | `MeshInteractionService/SendCommands` (`homegraph` scope) | Exposed via `gwifi mesh-command` (`WiFiMeshStatus` cluster `1611070600`) |
| **OOBE / Factory Reset** | Intentionally omitted | `OobeService`, `DeleteGroup`, `DeleteAccessPoint` | Excluded from CLI writes for safety |
