"""Constants for the gwifi Home Assistant integration."""

from __future__ import annotations

DOMAIN = "gwifi"
PLATFORMS = ["sensor", "binary_sensor", "switch", "button", "device_tracker"]

CONF_EMAIL = "email"
CONF_MASTER_TOKEN = "master_token"
CONF_OAUTH_TOKEN = "oauth_token"
CONF_ANDROID_ID = "android_id"
CONF_GROUP_ID = "group_id"
CONF_SCAN_INTERVAL = "scan_interval"

DEFAULT_SCAN_INTERVAL = 60

SERVICE_PAUSE_DEVICE = "pause_device"
SERVICE_PRIORITIZE_DEVICE = "prioritize_device"
SERVICE_SET_DNS = "set_dns"
SERVICE_RUN_SPEEDTEST = "run_speedtest"
SERVICE_REBOOT_NETWORK = "reboot_network"
SERVICE_SET_AP_LIGHTING = "set_ap_lighting"
