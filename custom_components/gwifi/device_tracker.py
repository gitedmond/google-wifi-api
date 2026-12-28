"""Device tracker entities for connected Google Wifi stations."""

from __future__ import annotations

from homeassistant.components.device_tracker import SourceType
from homeassistant.components.device_tracker.config_entry import ScannerEntity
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
    stations = (coordinator.data or {}).get("stations") or []
    async_add_entities(
        GWifiStationTracker(coordinator, str(s["id"]))
        for s in stations
        if s.get("id")
    )


class GWifiStationTracker(CoordinatorEntity[GWifiDataUpdateCoordinator], ScannerEntity):
    """Presence tracker for a single Google Wifi client station."""

    _attr_source_type = SourceType.ROUTER

    def __init__(self, coordinator: GWifiDataUpdateCoordinator, station_id: str) -> None:
        super().__init__(coordinator)
        self._station_id = station_id
        self._attr_unique_id = f"{coordinator.group_id}_station_{station_id}"

    def _station(self) -> dict:
        for s in (self.coordinator.data or {}).get("stations") or []:
            if s.get("id") == self._station_id:
                return s
        return {}

    @property
    def name(self) -> str:
        s = self._station()
        return str(s.get("friendlyName") or s.get("curatedOuiName") or self._station_id)

    @property
    def is_connected(self) -> bool:
        return bool(self._station().get("connected"))

    @property
    def ip_address(self) -> str | None:
        ip = self._station().get("ipAddress")
        return str(ip) if ip else None
