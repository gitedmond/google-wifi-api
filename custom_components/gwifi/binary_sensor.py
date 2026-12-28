"""Binary sensor entities for Google Wifi / Nest Wifi (gwifi)."""

from __future__ import annotations

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import GWifiDataUpdateCoordinator


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: GWifiDataUpdateCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([GWifiWanOnlineSensor(coordinator)])


class GWifiWanOnlineSensor(CoordinatorEntity[GWifiDataUpdateCoordinator], BinarySensorEntity):
    """Indicates whether the Google Wifi WAN connection is online."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY

    def __init__(self, coordinator: GWifiDataUpdateCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.group_id}_wan_online"
        self._attr_name = "Google Wifi WAN Online"

    @property
    def is_on(self) -> bool | None:
        wan = ((self.coordinator.data or {}).get("status") or {}).get("wanConnectionStatus")
        if wan is None:
            return None
        if isinstance(wan, str):
            return "ONLINE" in wan.upper()
        if isinstance(wan, dict) and "online" in wan:
            return bool(wan.get("online"))
        return None
