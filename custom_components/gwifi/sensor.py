"""Sensor entities for Google Wifi / Nest Wifi (gwifi)."""

from __future__ import annotations

from homeassistant.components.sensor import SensorEntity, SensorStateClass
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import GWifiDataUpdateCoordinator


def _bps_to_mbps(value: int | float | None) -> float:
    return round(float(value or 0) / 1_000_000, 2)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: GWifiDataUpdateCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities(
        [
            GWifiTrafficSensor(coordinator, "download", "Download Speed", "receiveSpeedBps"),
            GWifiTrafficSensor(coordinator, "upload", "Upload Speed", "transmitSpeedBps"),
            GWifiConnectedCountSensor(coordinator),
            GWifiFirmwareSensor(coordinator),
        ]
    )


class GWifiTrafficSensor(CoordinatorEntity[GWifiDataUpdateCoordinator], SensorEntity):
    """Realtime group download/upload Mbps sensor."""

    _attr_native_unit_of_measurement = "Mbit/s"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: GWifiDataUpdateCoordinator, key: str, name: str, traffic_key: str) -> None:
        super().__init__(coordinator)
        self._traffic_key = traffic_key
        self._attr_unique_id = f"{coordinator.group_id}_{key}_mbps"
        self._attr_name = f"Google Wifi {name}"

    @property
    def native_value(self) -> float:
        traffic = ((self.coordinator.data or {}).get("metrics") or {}).get("groupTraffic") or {}
        return _bps_to_mbps(traffic.get(self._traffic_key))


class GWifiConnectedCountSensor(CoordinatorEntity[GWifiDataUpdateCoordinator], SensorEntity):
    """Count of currently connected client stations."""

    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: GWifiDataUpdateCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.group_id}_connected_devices"
        self._attr_name = "Google Wifi Connected Devices"

    @property
    def native_value(self) -> int:
        stations = (self.coordinator.data or {}).get("stations") or []
        return sum(1 for s in stations if s.get("connected"))


class GWifiFirmwareSensor(CoordinatorEntity[GWifiDataUpdateCoordinator], SensorEntity):
    """Root AP firmware version sensor."""

    def __init__(self, coordinator: GWifiDataUpdateCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.group_id}_firmware"
        self._attr_name = "Google Wifi Firmware Version"

    @property
    def native_value(self) -> str | None:
        aps = ((self.coordinator.data or {}).get("group") or {}).get("accessPoints") or []
        root = next(
            (a for a in aps if (a.get("accessPointProperties") or {}).get("isGroupRoot")),
            aps[0] if aps else None,
        )
        if not root:
            return None
        return (root.get("accessPointProperties") or {}).get("firmwareVersion")
