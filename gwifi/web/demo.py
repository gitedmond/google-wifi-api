"""Placeholder demo dataset for `gwifi ui --demo` and `gwifi desktop --demo`.

Contains strictly synthetic values (`MyHomeWifi`, `192.168.86.x`, example IDs).
"""

from __future__ import annotations

import copy
import time
from typing import Any

DEMO_GROUP_ID = "demo-group-0001"
DEMO_ROOT_AP_ID = "DEMO-AP-ROOT-0001"
DEMO_LEAF_AP_ID = "DEMO-AP-LEAF-0002"

DEMO_GROUPS: dict[str, Any] = {
    "groups": [
        {
            "id": DEMO_GROUP_ID,
            "accessPoints": [
                {
                    "id": DEMO_ROOT_AP_ID,
                    "accessPointProperties": {
                        "isGroupRoot": True,
                        "ipAddress": "192.168.86.1",
                        "firmwareVersion": "14150.376.32",
                        "hardwareType": "BREEZE",
                        "localAuthorizationToken": "<REDACTED>",
                    },
                    "accessPointSettings": {
                        "accessPointOtherSettings": {"apName": "Living Room"},
                        "lightingSettings": {"intensity": 30, "automatic": False},
                    },
                },
                {
                    "id": DEMO_LEAF_AP_ID,
                    "accessPointProperties": {
                        "isGroupRoot": False,
                        "ipAddress": "192.168.86.2",
                        "firmwareVersion": "14150.376.32",
                        "hardwareType": "BREEZE",
                    },
                    "accessPointSettings": {
                        "accessPointOtherSettings": {"apName": "Office"},
                        "lightingSettings": {"intensity": 20, "automatic": True},
                    },
                },
            ],
            "groupSettings": {
                "lanSettings": {
                    "ipAddress": "192.168.86.1",
                    "netmask": "255.255.255.0",
                    "dhcpPoolBegin": "192.168.86.20",
                    "dhcpPoolEnd": "192.168.86.250",
                    "staticIpMappings": [
                        {"stationId": "st-nas-01", "ipAddress": "192.168.86.20"},
                        {"stationId": "st-dns-01", "ipAddress": "192.168.86.53"},
                    ],
                },
                "wanSettings": {
                    "dnsConfig": {
                        "dnsMode": "CUSTOM",
                        "servers": ["1.1.1.1", "1.0.0.1"],
                    },
                    "upnpEnabled": False,
                    "ipv6Enabled": False,
                },
                "wlanSettings": {
                    "privateSsid": "MyHomeWifi",
                    "privatePsk": "<REDACTED>",
                },
                "guestWirelessSettings": {
                    "enabled": False,
                    "guestSsid": "MyHomeWifi-Guest",
                },
                "wpa3Settings": {
                    "enabled": True,
                },
                "otherSettings": {
                    "updateChannel": "STABLE",
                    "dataCollectionSettings": {"backgroundDataCollectionOptIn": True},
                },
                "familyHubSettings": {
                    "stationSets": [
                        {"id": "lbl-kids-01", "name": "Kids Devices", "members": [{"stationId": "st-tablet-01"}]},
                    ],
                },
            },
        }
    ]
}

DEMO_STATUS: dict[str, Any] = {
    "wanConnectionStatus": "WAN_ONLINE",
    "apStatuses": [
        {"apId": DEMO_ROOT_AP_ID, "apState": "AP_ONLINE"},
        {"apId": DEMO_LEAF_AP_ID, "apState": "AP_ONLINE"},
    ],
}

DEMO_STATIONS: list[dict[str, Any]] = [
    {
        "id": "st-desktop-01",
        "apId": DEMO_ROOT_AP_ID,
        "friendlyName": "Workstation",
        "curatedOuiName": "Example PC",
        "ipAddress": "192.168.86.40",
        "connected": True,
        "wirelessBand": "ETHERNET",
    },
    {
        "id": "st-nas-01",
        "apId": DEMO_ROOT_AP_ID,
        "friendlyName": "Home Server",
        "curatedOuiName": "Linux Box",
        "ipAddress": "192.168.86.20",
        "connected": True,
        "wirelessBand": "ETHERNET",
    },
    {
        "id": "st-dns-01",
        "apId": DEMO_ROOT_AP_ID,
        "friendlyName": "AdGuard DNS",
        "curatedOuiName": "Raspberry Pi",
        "ipAddress": "192.168.86.53",
        "connected": True,
        "wirelessBand": "ETHERNET",
    },
    {
        "id": "st-tablet-01",
        "apId": DEMO_LEAF_AP_ID,
        "friendlyName": "Living Room Tablet",
        "curatedOuiName": "Tablet",
        "ipAddress": "192.168.86.65",
        "connected": True,
        "wirelessBand": "BAND_5_GHZ",
    },
    {
        "id": "st-tv-01",
        "apId": DEMO_LEAF_AP_ID,
        "friendlyName": "Smart TV",
        "curatedOuiName": "TV",
        "ipAddress": "192.168.86.72",
        "connected": False,
        "wirelessBand": "BAND_5_GHZ",
    },
]

DEMO_METRICS: dict[str, Any] = {
    "groupTraffic": {"receiveSpeedBps": 42_500_000, "transmitSpeedBps": 8_200_000},
    "stationMetrics": [
        {"station": {"id": "st-desktop-01"}, "traffic": {"receiveSpeedBps": 28_000_000, "transmitSpeedBps": 4_100_000}},
        {"station": {"id": "st-nas-01"}, "traffic": {"receiveSpeedBps": 9_500_000, "transmitSpeedBps": 3_400_000}},
        {"station": {"id": "st-tablet-01"}, "traffic": {"receiveSpeedBps": 5_000_000, "transmitSpeedBps": 700_000}},
    ],
}

DEMO_LOCAL_STATUS: dict[str, Any] = {
    "dns": {"mode": "custom", "servers": ["1.1.1.1", "1.0.0.1"]},
    "setupState": "GWIFI_OOBE_COMPLETE",
    "software": {"softwareVersion": "14150.376.32", "updateChannel": "stable-channel", "updateRequired": False},
    "system": {"groupRole": "root", "modelId": "BREEZE", "uptime": 86400, "ledIntensity": 30},
    "wan": {"online": True, "ipMethod": "dhcp", "ethernetLink": True, "localIpAddress": "203.0.113.10"},
}


def get_demo_usage() -> dict[str, Any]:
    return {
        "usage": {
            "day": {"tx_bytes": 4_200_000_000, "rx_bytes": 28_600_000_000, "tx_gb": 4.2, "rx_gb": 28.6, "total_gb": 32.8},
            "week": {"tx_bytes": 29_500_000_000, "rx_bytes": 192_400_000_000, "tx_gb": 29.5, "rx_gb": 192.4, "total_gb": 221.9},
            "month": {"tx_bytes": 118_000_000_000, "rx_bytes": 845_000_000_000, "tx_gb": 118.0, "rx_gb": 845.0, "total_gb": 963.0},
        }
    }


def get_demo_mesh_results() -> dict[str, Any]:
    now = int(time.time())
    return {
        "results": [
            {"timestamp_s": now - 600, "client_ap_id": DEMO_LEAF_AP_ID, "receive_bps": 248_000_000, "receive_mbps": 248.0},
        ],
        "count": 1,
    }


def get_demo_snapshot() -> dict[str, Any]:
    return {
        "groups": copy.deepcopy(DEMO_GROUPS),
        "status": copy.deepcopy(DEMO_STATUS),
        "stations": copy.deepcopy(DEMO_STATIONS),
        "metrics": copy.deepcopy(DEMO_METRICS),
        "local_status": copy.deepcopy(DEMO_LOCAL_STATUS),
    }


def get_demo_preferences(selector: str = "all") -> dict[str, Any]:
    """Synthetic Home Graph user preferences matching live Foyer shapes."""
    data: dict[str, Any] = {
        "qos": {
            "selector": "qos",
            "selector_id": 82,
            "supported": True,
            "items": [
                {"category_id": 919, "alias": "video_conferencing", "title": "Video conferencing", "description": "Includes Google Meet, Zoom and more", "control_type": 4, "value_type": "toggle", "enabled": False},
                {"category_id": 920, "alias": "gaming", "title": "Gaming", "description": "Prioritize gaming traffic", "control_type": 4, "value_type": "toggle", "enabled": False},
            ],
            "count": 2,
        },
        "labs": {
            "selector": "labs",
            "selector_id": 84,
            "supported": True,
            "items": [
                {"category_id": 1011, "alias": "safe_filtering_primary", "title": "Safe Filtering By Default - Primary Network", "description": "Block adult content on primary network devices by default", "control_type": 1, "value_type": "toggle", "enabled": False},
                {"category_id": 1012, "alias": "safe_filtering_guest", "title": "Safe Filtering By Default - Guest Network", "description": "Block adult content on guest network devices by default", "control_type": 1, "value_type": "toggle", "enabled": False},
            ],
            "count": 2,
        },
        "channel": {
            "selector": "channel",
            "selector_id": 85,
            "supported": True,
            "items": [
                {"category_id": 952, "alias": "channel_stable", "title": "Stable channel", "description": "", "control_type": 18, "value_type": "toggle", "enabled": True},
                {"category_id": 953, "alias": "channel_beta", "title": "Beta channel", "description": "", "control_type": 18, "value_type": "toggle", "enabled": False},
                {"category_id": 954, "alias": "channel_dev", "title": "Dev channel", "description": "", "control_type": 18, "value_type": "toggle", "enabled": False},
                {"category_id": 955, "alias": "channel_canary", "title": "Canary channel", "description": "", "control_type": 18, "value_type": "toggle", "enabled": False},
            ],
            "count": 4,
        },
        "notifications": {
            "selector": "notifications",
            "selector_id": 99,
            "supported": True,
            "items": [
                {"category_id": 701, "alias": "notify_new_device", "title": "New device", "description": "Get notified when a new device joins your main Wi-Fi network", "control_type": 1, "value_type": "toggle", "enabled": False},
                {"category_id": 702, "alias": "notify_new_device_guest", "title": "New device (guest network)", "description": "Get notified when a new device joins your guest network", "control_type": 1, "value_type": "toggle", "enabled": False},
                {"category_id": 737, "alias": "notify_psk_mismatch", "title": "Password mismatches", "description": "Receive a notification when a device cannot connect to the network", "control_type": 1, "value_type": "toggle", "enabled": True},
                {"category_id": 941, "alias": "notify_offline", "title": "Lost connection", "description": "Get notified when your network or a Wi-Fi point is offline", "control_type": 1, "value_type": "toggle", "enabled": True},
            ],
            "count": 4,
        },
        "isp-access": {
            "selector": "isp-access",
            "selector_id": 115,
            "supported": True,
            "items": [
                {"category_id": 1264, "alias": "isp_access", "title": "Allow ISP to access your network", "description": "", "control_type": 1, "value_type": "toggle", "enabled": False},
            ],
            "count": 1,
        },
        "afc": {
            "selector": "afc",
            "selector_id": 142,
            "supported": False,
            "items": [],
            "error": "Not supported on this hardware",
        },
    }
    if selector == "all":
        return copy.deepcopy(data)
    return copy.deepcopy(data.get(selector, {"selector": selector, "supported": False, "items": []}))
