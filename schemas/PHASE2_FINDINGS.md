# Phase 2 Findings — Google Home `4.42.29.2` gRPC Write Schemas

Static reverse engineering of **Google Home `4.42.29.2`** (`com.google.android.apps.chromecast.app`), decompiled with portable **JADX `1.5.7`** under OpenJDK `25.0.5.1+2-LTS`.

- **Archive**: `com.google.android.apps.chromecast.app_4.42.29.2-30597606_4arch_6dpi_24lang_7e3c1906760bf9893f304bc482e8bdc1_apkmirror.com.apkm`
- **SHA-256**: `8bde46311915a70ca2bf51c3b664344487b700b5c21efa46542eed0c9f363b9e`
- **DEX Split**: `base.apk` (8 DEX files; 54,322 Java files scanned)
- **Host / Transport**: `googlehomefoyer-pa.googleapis.com:443` (**gRPC**, Proto3 Lite) — **0 REST `v2/groups/...` or `v2/accesspoints/...` paths exist in Google Home `4.42.29.2`**.
- **Auth**: Same Bearer OAuth token from `gpsoauth` (`com.google.android.apps.chromecast.app`) already verified live against `googlehomefoyer-pa.googleapis.com`.

> Note: Every field number, wire type, enum integer, and message class below was extracted directly from `GeneratedMessageLite.newMessageInfo(...)` and verified against its decompiled caller sites under `work/decompiled/.../sources/defpackage/`.

---

## 1. Complete Discovered gRPC Services (9 Services, 27 Unique Methods)

- `google.wirelessaccess.accesspoints.v2.NetworkSettingsService`:
  `UpdateDns`, `CreatePortForwarding`, `CreateExposedPort`, `DeleteExposedPort`, `UpdateIpv6Config`, `UpdateUpnpConfig`, `UpdateLanAddresses`, `UpdatePrioritizedStation`, `UpdatePrimaryWirelessConfig`, `UpdateGuestWirelessConfig`, `UpdateGuestNetworkPskVisibility`, `UpdateWpa3`, `UpdateSpectrumConfig`, `UpdateMeshNetwork`, `StartWanSpeedTest`, `StartWifiblasterSpeedTest`, `GetPsks`, `CreateOperationForGetPsks`, `GetPpn`
- `google.wirelessaccess.accesspoints.v2.StationsService`:
  `UpdateStationStaticIp`, `ListStations`, `ListSensitiveInfo`, `CreateOperationForListSensitiveInfo`, `UpdatePpnStationExclusionRules`, `CreateStationSet`, `UpdateStationSet`, `DeleteStationSet`
- `google.wirelessaccess.accesspoints.v2.UtilityService`:
  `RebootGroup`, `RebootGroupWhenUpdateReady`, `UpdateDataCollection`
- `google.wirelessaccess.accesspoints.v2.OperationsService`:
  `GetOperationState`
- Other services present (not needed for Phase 3): `FamilyHubService`, `GroupsService`, `InsightsService`, `OobeService`, `VersionsService`.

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

### 2.8 Other Mapped Write RPCs
- **`NetworkSettingsService/UpdatePrioritizedStation`** (`bvun` → `bvuo`): `#1 string group_id`, `#2 bvvn` (`#1 Timestamp(seconds, nanos)`, `#3 string station_id`)
- **`NetworkSettingsService/UpdatePrimaryWirelessConfig`** (`bvul` → `bvum`): `#1 string group_id`, `#2 bvuv` (`#1 string ssid`, `#2 string psk`)
- **`NetworkSettingsService/UpdateGuestWirelessConfig`** (`bvub` → `bvuc`): `#1 string group_id`, `#2 BoolValue enabled`, `#3 bvuv` (`ssid`, `psk`), `#4 repeated string shared_station_ids`
- **`NetworkSettingsService/UpdateWpa3`** (`bvut` → `bvuu`): `#1 string group_id`, `#2 bool enabled`
- **`UtilityService/RebootGroup`** (`bvws` → `bvwt`): `#1 string group_id`
- **`OperationsService/GetOperationState`** (`bvvk` → `bvvl`): `#1 string operation_id` → `#1 enum state`
