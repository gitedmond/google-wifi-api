# Phase 2 Findings — Google Home `4.42.29.2` gRPC Write Schemas

Static reverse engineering of **Google Home `4.42.29.2`** (`com.google.android.apps.chromecast.app`), decompiled with portable **JADX `1.5.7`** under OpenJDK `25.0.5.1+2-LTS`.

- **Archive**: `com.google.android.apps.chromecast.app_4.42.29.2-30597606_4arch_6dpi_24lang_7e3c1906760bf9893f304bc482e8bdc1_apkmirror.com.apkm`
- **SHA-256**: `8bde46311915a70ca2bf51c3b664344487b700b5c21efa46542eed0c9f363b9e`
- **DEX Split**: `base.apk` (8 DEX files; 54,322 Java files scanned)
- **Host / Transport**: `googlehomefoyer-pa.googleapis.com:443` (**gRPC**, Proto3 Lite) — **0 REST `v2/groups/...` or `v2/accesspoints/...` paths exist in Google Home `4.42.29.2`**.
- **Auth**: Same Bearer OAuth token from `gpsoauth` (`com.google.android.apps.chromecast.app`) already verified live against `googlehomefoyer-pa.googleapis.com`.

> Note: Every field number, wire type, enum integer, and message class below was extracted directly from `GeneratedMessageLite.newMessageInfo(...)` and verified against its decompiled caller sites under `work/decompiled/.../sources/defpackage/`.

---

## 1. Complete Discovered gRPC Services (9 Services; `NetworkSettingsService` 23/23 & `StationsService` 9/9)

- `google.wirelessaccess.accesspoints.v2.NetworkSettingsService` (**23/23 slots mapped**):
  `UpdateDns`, `CreatePortForwarding`, `CreateExposedPort`, `DeleteExposedPort`, `DeletePrioritizedStation`, `EnableLocalSpeedTest`, `StartMeshSpeedTest`, `StartWanSpeedTest`, `StartWifiblasterSpeedTest`, `UpdateBridgeMode`, `UpdateIpv6Config`, `UpdateUpnpConfig`, `UpdateLanAddresses`, `UpdateMeshNetwork`, `UpdatePrioritizedStation`, `UpdatePrimaryWirelessConfig`, `UpdateGuestWirelessConfig`, `UpdateGuestNetworkPskVisibility`, `UpdateWpa3`, `UpdateSpectrumConfig`, `GetPsks`, `CreateOperationForGetPsks`, `GetPpn`
- `google.wirelessaccess.accesspoints.v2.StationsService` (**9/9 slots mapped**):
  `ListStations`, `UpdateStationName`, `CreateOperationForListSensitiveInfo`, `ListSensitiveInfo`, `CreateStationSet`, `UpdateStationSet`, `DeleteStationSet`, `UpdatePpnStationExclusionRules`, `UpdateStationStaticIp`
- `google.wirelessaccess.accesspoints.v2.UtilityService`:
  `RebootGroup`, `RebootGroupWhenUpdateReady`, `UpdateDataCollection`
- `google.wirelessaccess.accesspoints.v2.OperationsService`:
  `GetOperationState`
- Other services present: `FamilyHubService`, `GroupsService`, `InsightsService`, `OobeService`, `VersionsService`.

---

## 2. Exact Verified Proto3 Request & Response Schemas

All standard write RPCs return a wrapper message containing `#1 Operation` (`bvvh`: `#1 string operation_id`, `#2 enum state`), except `UpdateLanAddresses` (oneof `#1` error enum `bvug` or `#4` `bvvh`) and `UpdateWpa3` (empty response `bvuu`).

### 2.1 Custom DNS — `NetworkSettingsService/UpdateDns`
- **Stub / Callers**: `brpp.java:373-398`, `adlc.java:40-90,163-210`, `adlb.java:106-210`
- **Request (`bvtx`)**:
  - `#1` (`string`): `group_id`
  - `#2` (`message bvqi`): `dns_config`
- **`DnsConfig` (`bvqi`)**:
  - `#1` (`enum`): `dns_mode` — `1` = `AUTOMATIC`, `2` = `ISP`, `3` = `CUSTOM` (verified in `adlc.java:42,165-169,187`)
  - `#2` (`repeated string`): `ipv4_servers` (verified in `adlc.java:56-60,204-206` & `adlb.java:190-196`)
  - `#3` (`repeated string`): `ipv6_servers` (verified in `adlc.java:74-78,208-210` & `adlb.java:202-208`)
- **Response (`bvty`)**: `#1` (`message bvvh`): `operation`

### 2.2 Port Forwarding (IPv4 Create) — `NetworkSettingsService/CreatePortForwarding`
- **Stub / Callers**: `aduq.java:237-291`, `aiis.java:103-110`, `adne.java`
- **Request (`bvtc`)**:
  - `#1` (`string`): `group_id`
  - `#2` (`message bvvm`): `port_forwarding`
- **`PortForwarding` (`bvvm`)**:
  - `#1` (`int32`): `wan_start_port` (`adnc.c.b`)
  - `#2` (`int32`): `wan_end_port` (`adnc.c.c`)
  - `#3` (`int32`): `lan_start_port` (`adnc.b.b`)
  - `#4` (`bool`): `forward_tcp` (`adne.b == TCP`)
  - `#5` (`bool`): `forward_udp` (`adne.a == UDP`)
  - `#6` (`string`): `ip_address` (from `bvvs.h`)
- **Response (`bvtd`)**: `#1` (`message bvvh`): `operation`

### 2.3 Exposed Port (IPv6 Create & IPv4/IPv6 Delete)
- **Create (IPv6)**: `NetworkSettingsService/CreateExposedPort` (`aduq.java:139-193`) → request `bvsy` (`#1 string group_id`, `#2 message bvqj`), response `bvsz` (`#1 bvvh`)
- **Delete (IPv4 or IPv6)**: `NetworkSettingsService/DeleteExposedPort` (`afjz.java:825-879`) → request `bvte` (`#1 string group_id`, `#2 message bvqj`), response `bvtf` (`#1 bvvh`)
- **`ExposedPort` (`bvqj`)**:
  - `#1` (`string`): `station_id`
  - `#2` (`enum`): `ip_version` — `1` = IPv4 (`admv`), `2` = IPv6 (`admw`) (verified in `afjz.java:832,844`)
  - `#3` (`int32`): `start_port` (external start port for IPv4; port start for IPv6)
  - `#4` (`int32`): `end_port` (external end port for IPv4; port end for IPv6)
  - `#5` (`int32`): `lan_start_port` (IPv4 only)
  - `#6` (`bool`): `forward_tcp` (`amlx.java:85-93`, `aduq.java:160-162`)
  - `#7` (`bool`): `forward_udp` (`afjz.java:826-829`, `aduq.java:163-165`)

### 2.4 Static IP / DHCP Reservation — `StationsService/UpdateStationStaticIp`
- **Stub / Callers**: `bvvw.java:21-36`, `bbn.java:949-976,1055-1070`
- **Request (`bvwo`)**:
  - `#1` (`string`): `group_id`
  - `#2` (`message bvvr`): `reservation`
    - `#1` (`string`): `station_id`
    - `#2` (`string`): `ip_address` (omitted when removing)
  - `#3` (`bool`): `remove` — `true` removes reservation (`bbn.java:976`), `false` sets/adds (`bbn.java:1065`)
- **Response (`bvwp`)**: `#1` (`message bvvh`): `operation`

### 2.5 IPv6 Toggle — `NetworkSettingsService/UpdateIpv6Config`
- **Stub / Callers**: `adlw.java:56-81`
- **Request (`bvud`)**: `#1` (`string`) `group_id`, `#2` (`bool`) `enabled`
- **Response (`bvue`)**: `#1` (`message bvvh`): `operation`

### 2.6 UPnP Toggle — `NetworkSettingsService/UpdateUpnpConfig`
- **Stub / Callers**: `adlw.java:112-137`
- **Request (`bvur`)**: `#1` (`string`) `group_id`, `#2` (`bool`) `enabled`
- **Response (`bvus`)**: `#1` (`message bvvh`): `operation`

### 2.7 LAN Addresses / DHCP Pool — `NetworkSettingsService/UpdateLanAddresses`
- **Stub / Callers**: `adlp.java:68-125`, `aci.java`
- **Request (`bvuh`)**:
  - `#1` (`string`): `group_id`
  - `#2` (`message bvsw`): `lan_addresses`
    - `#1` (`string`): `ip_address` (`bvrp.e`)
    - `#2` (`string`): `netmask` (`bvrp.f`, wrapped in `Netmask` / `aduc`)
    - `#3` (`string`): `dhcp_pool_begin` (`bvrp.g`)
    - `#4` (`string`): `dhcp_pool_end` (`bvrp.h`)
- **Response (`bvui`)**: oneof (`#1 message bvug` error with `#2 enum`, or `#4 message bvvh` operation)

### 2.8 Extended Mapped RPCs (Verified from Decompiled Java Callers)

- **`NetworkSettingsService/UpdateSpectrumConfig`** (`bvup` → `bvuq` empty; `adlv.java`, `AdvancedSettingsListView.java`):
  - Toggles **160 MHz 5 GHz channel width** (`advanced_settings_use_one_sixty_mhz_bandwidth_title`).
  - `#1` (`string`) `group_id`, `#2` (`google.protobuf.BoolValue` `btxa`: `#1 bool value`) `use_160mhz`
- **`NetworkSettingsService/UpdatePrimaryWirelessConfig`** (`bvul` → `bvum` `#1 Operation`; `akks.java:278-320`):
  - `#1` (`string`) `group_id`, `#2` (`bvuv`: `#1 string ssid`, `#2 string psk`)
- **`NetworkSettingsService/UpdateGuestWirelessConfig`** (`bvub` → `bvuc` `#1 Operation`; `aduq.java:698-771`):
  - `#1` (`string`) `group_id`, `#2` (`BoolValue` `btxa`) `enabled`, `#3` (`bvuv`: `#1 string ssid`, `#2 string psk`), `#4` (`repeated string`) `shared_station_ids`
- **`NetworkSettingsService/UpdateGuestNetworkPskVisibility`** (`bvtz` → `bvua` empty; `aduq.java:795-821`):
  - `#1` (`string`) `group_id`, `#2` (`bool`) `visible` (controls Guest Wi-Fi password display on Nest hubs)
- **`NetworkSettingsService/CreateOperationForGetPsks`** (`bvta` → `bvtb` `#1 Operation`) & **`GetPsks`** (`bvtn` → `bvto`; `akks.java:222-276`):
  - Request: `#1` (`string`) `group_id`. Response `bvto`: `#1 string primary_psk`, `#2 string guest_psk`, `#3 enum status`.
- **`NetworkSettingsService/UpdatePrioritizedStation`** (`bvun` → `bvuo` `#1 Operation`; `adva.java:164-210`):
  - `#1` (`string`) `group_id`, `#2` (`bvvn`: `#1 Timestamp(seconds, nanos)`, `#3 string station_id`)
- **`NetworkSettingsService/StartWifiblasterSpeedTest`** (`bvtt` → `bvtu` `#1 Operation`; `aduq.java:543-577`):
  - `#1` (`string`) `group_id`, `#2` (`repeated string`) `station_ids`
- **`InsightsService/GetWifiblasterSpeedTestResults`** (`bvso` → `bvsp`; `nki.java:913-962`):
  - Request: `#1 string group_id`, `#4 bool latest_only`. Response `bvsp`: `#1 repeated bvsv` (`#1 Timestamp`, `#2 string ap_id`, `#3 string station_id`, `#4 int64 throughput_bps`).
- **`UtilityService/UpdateDataCollection`** (`bvww` → `bvwx` `#1 Operation`; `akkt.java:48-117`):
  - `#1` (`string`) `group_id`, `#2` (`bvqh`: `#1 bool anonymous_stats_opt_in`, `#2 bool background_data_collection_opt_in` [Cloud Services], `#3 bool nlos_stats_opt_in`), `#3` (`google.protobuf.FieldMask` `btyb`: `#1 repeated string paths`):
    - `"data_collection_settings.background_data_collection_opt_in"`
    - `"data_collection_settings.anonymous_stats_opt_in"`
    - `"data_collection_settings.nlos_stats_opt_in"`
- **`StationsService/CreateStationSet`** (`bvvz` → `bvwa` `#1 bvvt`; `acze.java:200-245`):
  - Request: `#1 string group_id`, `#2 string name`, `#4 repeated bvvu(#1 string station_id)`. Response `bvvt`: `#1 id`, `#2 name`, `#3 repeated bvvu`.
- **`StationsService/UpdateStationSet`** (`bvwm` → `bvwn` `#1 Operation`; `aczi.java:134-198`):
  - Request: `#1 string group_id`, `#2 string set_id`, `#3 string name`, `#4 repeated bvvu`, `#5 FieldMask("name", "members")`.
- **`StationsService/DeleteStationSet`** (`bvwb` → `bvwc` `#1 Operation`; `acmx.java:1058-1092`):
  - Request: `#1 string group_id`, `#2 string set_id`.
- **`FamilyHubService/CreateContentFilteringPolicies`** (`bvqm` → empty) & **`UpdateContentFilteringPolicies`** (`bvqp` → empty; `akkq.java:34-68,130-174`, `aci.java:904-1114`, `b.java:cQ`):
  - `bvqg`: `#2 repeated string station_set_ids`, `#3 enum safe_filtering_mode` (`1` = `SAFE_SEARCH_ENABLED`, `2` = `SAFE_SEARCH_DISABLED`, verified via `b.cQ(3)=1`, `b.cQ(4)=2`).
  - `bvqm`: `#1 group_id`, `#2 repeated bvqg`. `bvqp`: `#1 group_id`, `#2 repeated bvqg`, `#3 FieldMask("station_set_ids", "safe_filtering_mode", "domain_policies")`.
- **`FamilyHubService/UpdateStationBlocking`** (`bvqq` → `bvqr` `#1 Operation`; `akkq.java:176-227`, `xlx.java`):
  - `#1 string group_id`, `#2 repeated string station_set_ids`, `#3 repeated string station_ids`, `#4 bool blocked`, `#5 Timestamp expiry` (empty/zero for indefinite).
- **`VersionsService/GetApSoftwareStatus`** (`bvwz` → `bvxa`; `aniq.java:29-55`, `adsj.java:31-48`):
  - **Corrected schema**: Request `bvwz`: `#1 string ap_version` (e.g. `14150.376.32`), `#2 string ap_model_id` (e.g. `BREEZE`). Response: `#1 bool update_required`.
- **`FamilyHubService/CreateBlockingSchedule`** (`bvql` → `bvqf`; `acmx.java:468-504`), **`UpdateBlockingSchedule`** (`bvqo` → `btxv`), **`DeleteBlockingSchedule`** (`bvqn` → `btxv`; `acmx.java:650-675`):
  - `bvqf`: `#1 string policy_id` (empty on create), `#2 repeated string station_set_ids`, `#3 bvvp schedule`.
  - `bvvp`: `#1 string name`, `#2 string timezone`, `#3 repeated bvvq intervals`, `#4 bvwq temporary_modification`.
  - `bvvq`: `#1 enum start_day` (`bvng`: `1`=Mon..`7`=Sun), `#2 bvnm start_tod` (`#1 hour`, `#2 minute`), `#3 enum end_day` (advances +1 day when wrapping midnight), `#4 bvnm end_tod`.
  - `bvqo` adds `#3 google.protobuf.FieldMask` (`station_set_ids`, `schedule.name`, `schedule.time_zone`, `schedule.intervals`).
- **`InsightsService/GetMeshSpeedTestResults`** (`bvsi` → `bvsj`; `bvse.java`):
  - Request: `#1 string group_id`. Response: `#1 repeated bvsq` (`#1 Timestamp`, `#2 string client_ap_id`, `#4 int64 receive_bps`).
- **`NetworkSettingsService/GetPpn`** (`bvtk` → `bvtm`; `adyt.java`):
  - Request: `#1 string group_id`. Response: `#1 bool enabled`, `#3 repeated bvtl` (`#1 string station_id`, `#2 bool excluded`).
- **`StationsService/UpdatePpnStationExclusionRules`** (`bvwi` → `bvwj`; `akks.java`):
  - Request: `#1 string group_id`, `#2 repeated string excluded_station_ids`, `#3 repeated string included_station_ids`.
- **`UtilityService/RebootGroupWhenUpdateReady`** (`bvwu` → `bvwv` empty; `anjf.java:18-45`):
  - `#1 string group_id`
- **`UtilityService/RebootGroup`** (`bvws` → `bvwt`): `#1 string group_id`
- **`OperationsService/GetOperationState`** (`bvvk` → `bvvl`): `#1 string operation_id` → `#1 enum state`

### 2.9 Additional Namespaces on `googlehomefoyer-pa.googleapis.com:443`
- **`home.cloud.fe.app.wifi.FrontendGroupsService/GetGroupOTAStatus`** (`bakb` → `bakc`; `anjj.java`, verified live):
  - Request: `#1 string group_id`. Response: `#1 enum status` (`1`=`NOT_REQUIRED`, `2`=`UPDATE_READY`, `3`=`UPDATING`), `#2 string title`, `#3 Duration eta`, `#4 string subtitle`, `#5 Duration poll_interval`.
- **`home.cloud.fe.app.wifi.FrontendMetricsService/GetHistoricalUsageMetrics`** (`bakf` → `bakg`; `akkr.java`, `aci.java:704-720`, verified live):
  - Request: `#1 string group_id`, `#2 string timezone`. Response: `#1 bakl day` (1h interval), `#2 bakl week` (1d interval), `#3 bakl month` (1d interval), `#4/#5/#6 repeated bake speed_samples`.
  - `bakl`: `#1 int64 tx_bytes`, `#2 int64 rx_bytes`, `#3 repeated bakj` (`#1 Timestamp`, `#2 tx_bytes`, `#3 rx_bytes`).
- **`home.cloud.fe.app.wifi.FrontendMetricsService/GetStationHistoricalUsageMetrics`** (`bakh` → `baki`; `akkr.java`, `adyy.java:2505-2533`, verified live):
  - Request: `#1 string group_id`, `#2 string timezone`. Response: `#1 map<string, bakk>` where `bakk` holds `#1 day`, `#2 week`, `#3 month` (`bakl`).
- **`home.cloud.fe.app.wifi.FrontendSchedulingService/ListCurrentPauses`** (`bakr` → `baks`; `adzd.java:203-228`, verified live):
  - Request: `#1 string group_id`. Response: `#1 map<string, bakt>` (`#1 enum reason`).
- **`google.internal.home.platform.mesh.interaction.v1.MeshInteractionService/SendCommands`** (`bryy` → `bryz`; `alig.java:59-88`, `abnv.java:373-455`):
  - **OAuth scope**: `oauth2:https://www.googleapis.com/auth/homegraph` (mintable with the same `gpsoauth` master token — verified live!).
  - Request `bryy`: `#1 brzb` (`#1 string structure_id`, `#2 enum resource_type=1`), `#2 brzp` (`#1 repeated brzk`: `#1 string target_path`, `#2 brzr`: `#1 string command_type`, `#2 string base64_payload`, `#5 google.protobuf.Any`).
  - Used by Google Home for Matter/Home Graph trait commands including `WiFiMeshStatus` (`cluster 1611070600`, `StartWifiMeshSpeedTestCommand`, `bjcf.java`).

### 2.10 Previously JADX-Overflowed RPCs & `v0.4.0` Additions (Verified from DEX Bytecode)

Five slots inside `bvsx` (`NetworkSettingsService`) and `bvvw` (`StationsService`) were missed in initial Java scanning due to `JadxOverflowException` (`Method dump skipped`). Inspecting the raw `base.apk` DEX bytecode closed **100%** of both services:

- **`NetworkSettingsService/DeletePrioritizedStation`** (`bvsx.e`, `xjy.invokeSuspend`):
  - Request `bvtg`: `#1 string group_id`. Response `bvth`: `#1 Operation (bvvh)`.
- **`NetworkSettingsService/EnableLocalSpeedTest`** (`bvsx.f`, `adfj.a`, verified live):
  - Request `bvti`: `#1 string root_ap_id`. Response `bvtj`: `#1 Operation (bvvh)`.
  - Dispatches `_apInsights._enableLocalSpeedTest` on `speed-test-daemon`.
- **`NetworkSettingsService/StartMeshSpeedTest`** (`bvsx.h`, `adfj.a`, verified live):
  - Request `bvtp`: `#1 string leaf_ap_id` (client AP), `#2 string root_ap_id` (server AP). Response `bvtq`: `#1 Operation (bvvh)`.
  - Dispatches `_apInsights._runLocalSpeedTest` on `speed-test-daemon`.
  - **2-step Google Home flow**: (1) `EnableLocalSpeedTest(root_ap_id)` + poll; (2) for each leaf AP, `StartMeshSpeedTest(leaf_ap_id, root_ap_id)` + poll; (3) read `InsightsService/GetMeshSpeedTestResults(group_id)`.
- **`NetworkSettingsService/StartWanSpeedTest`** (`bvsx.i`, `bbn.java`):
  - Request `bvtr`: `#1 string group_id`. Response `bvts`: `#1 Operation (bvvh)`.
- **`NetworkSettingsService/UpdateBridgeMode`** (`bvsx.k`, `abup.invokeSuspend` + `admm.java`):
  - Request `bvtv`: `#1 string ap_id` (root AP), `#2 bool is_bridged` (`true` = Bridge Mode, `false` = Standard NAT — verified via `admm.b()` and `abup` passing `admm.i != admf.BRIDGE`).
  - Response `bvtw`: `#1 Operation (bvvh)`.
  - **UI Constraint (`admm.c`)**: Google Home only allows Bridge Mode on a single standalone router (`accessPoints.size() == 1`, `isGroupRoot == true`, Guest Wi-Fi disabled).
- **`NetworkSettingsService/UpdateMeshNetwork`** (`bvsx.o`, `anjd.java`):
  - Request `bvuj`: `#1 string group_id`. Response `bvuk`: `#1 Operation (bvvh)`.
- **`StationsService/UpdateStationName`** (`bvvw.b`, `adph.invokeSuspend` + `advj.java`):
  - Request `bvwk`: `#1 string group_id`, `#2 string station_id`, `#3 string friendly_name`. Response `bvwl`: empty.

### 2.11 Local Router HTTPS `:8443` / HTTP `:80` `/api/v1/` API (WAN Configuration)

Verified directly from `aci.ab`, `aoei.java`, `adbn.java`, `adch.java`, `adci.java`, and `adcj.java`:

- **Base URL**: `https://<router_ip>:8443/api/v1/` (self-signed TLS; used when `cast-local-authorization-token` is provided) or `http://<router_ip>:80/api/v1/`.
- **Headers**:
  - `Origin: https://www.google.com`
  - `X-XSRF-Protection: 1` (required on `POST`)
  - `cast-local-authorization-token: <localAuthorizationToken>` (from root AP's `accessPointProperties.localAuthorizationToken` in `GET /v2/groups`)
- **`GET /api/v1/status`** (verified `200 OK` live on both `:80` and `:8443`): returns `dns`, `setupState`, `software`, `system`, `wan`.
- **`POST /api/v1/wan-configuration`**:
  - DHCP (`adch`): `{"type": "dhcp"}`
  - PPPoE (`adci`): `{"type": "pppoe", "username": "<user>", "password": "<pass>"}`
  - Static WAN (`adcj`): `{"type": "static", "ipAddress": "<ip>", "netmask": "<mask>", "gateway": "<gw>"}`

### 2.12 Home Graph Structure Preferences (`UsersService/{Get,Set}UserPreferences` — Mapped & Live-Verified Read/Write)

Verified directly from `achn.java`, `achk.java`, `bcax.java`, `bcbx.java`, `bcby.java`, `bcch.java`, `bcci.java`, `bclk.java`, `bcll.java`, `bclm.java`, `bcli.java`, `bcla.java`, `bckz.java`, `b.java:1004`, and live read-only calls against Google Wifi (`BREEZE`):

- **Host / OAuth Scope**: `googlehomefoyer-pa.googleapis.com:443`, `oauth2:https://www.googleapis.com/auth/homegraph` (same `gpsoauth` master token).
- **Structure ID**: returned directly by `GET /v2/groups` as `groups[i]["hgsStructureId"]`.
- **`GetUserPreferences` (`bcbx` → `bcby`)**:
  - Request `bcbx`: `#1 string structure_id`, `#2 repeated enum bcla`, `#3 message bawf(#1 string structure_id)`.
  - Response `bcby`: `#1 repeated message bclk` (`#1 bcli`, `#2 bclm`, `#3 string title`, `#4 string description`, `#6 repeated bclk children`, `#7 enum control_type`).
- **`SetUserPreferences` (`bcch` → `bcci`)**:
  - Request `bcch`: `#1 string structure_id`, `#2 repeated message bcll(#1 message bcli, #2 message bclm)`, `#4 enum bcla`, `#5 message bawf(#1 string structure_id)`.
  - Response `bcci`: `#1 bclk`, `#2 bclc`.
- **`bclm` value oneof**: `#1 enum ToggleState` (**`1` = `ON / ENABLED`**, **`2` = `OFF / DISABLED`**, verified via `b.bW` + `achk.java:459` + live `channel` and `notifications` payloads), `#2 int32`, `#3 string`.
- **Verified `bcla` selectors & `bckz` IDs**:
  - `82` (`qos` / `WIFI_APPLICATION_PRIORITIZATION_SETTINGS`): `919` Video conferencing (live-verified), `920` Gaming, `921` VoIP.
  - `84` (`labs` / `WIFI_LABS`): `1011` Safe Filtering Primary, `1012` Safe Filtering Guest (both live-verified).
  - `85` (`channel` / `WIFI_AP_SOFTWARE_CHANNEL`): `952` Stable, `953` Beta, `954` Dev, `955` Canary (live-verified).
  - `99` (`notifications` / `WIFI_NOTIFICATION_PREFERENCES`): `701` New device, `702` New device guest, `737` Password mismatches, `941` Lost connection (all live-verified).
  - `115` (`isp-access` / `WIFI_ISP_ACCESS_PREFERENCES`): `1264` Allow ISP to access your network (live-verified).
  - `142` (`afc` / `WIFI_AFC_SETTINGS`): `1588` AFC toggle (returns `INTERNAL` on non-6GHz `BREEZE`; supported gracefully).

### 2.13 Remaining Architectural Boundaries

- **Matter / Nest Wifi Pro Traits**: Route through `MeshInteractionService/SendCommands` (`homegraph` scope; already exposed via `gwifi mesh-command`), including `WiFiMeshStatus` cluster `1611070600`.
- **OOBE / BLE Setup & Destructive Factory Reset** (`DeleteGroup` / `DeleteAccessPoint`): Intentionally excluded from CLI writes for safety.
