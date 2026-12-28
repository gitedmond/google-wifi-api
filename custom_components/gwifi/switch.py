"""Switch entities for Google Wifi / Nest Wifi (gwifi)."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from gwifi import settings

from .const import DOMAIN
from .coordinator import GWifiDataUpdateCoordinator


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: GWifiDataUpdateCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities(
        [
            GWifiSettingSwitch(coordinator, "upnp", "UPnP", "wanSettings", "upnpEnabled"),
            GWifiSettingSwitch(coordinator, "ipv6", "IPv6", "wanSettings", "ipv6Enabled"),
            GWifiSettingSwitch(coordinator, "wpa3", "WPA3", "wpa3Settings", "enabled"),
            GWifiSettingSwitch(coordinator, "guest_wifi", "Guest Wi-Fi", "guestWirelessSettings", "enabled"),
        ]
    )


class GWifiSettingSwitch(CoordinatorEntity[GWifiDataUpdateCoordinator], SwitchEntity):
    """Toggle UPnP, IPv6, WPA3, or Guest Wi-Fi on Google Wifi."""

    def __init__(
        self,
        coordinator: GWifiDataUpdateCoordinator,
        key: str,
        label: str,
        section: str,
        field: str,
    ) -> None:
        super().__init__(coordinator)
        self._key = key
        self._section = section
        self._field = field
        self._attr_unique_id = f"{coordinator.group_id}_switch_{key}"
        self._attr_name = f"Google Wifi {label}"

    @property
    def is_on(self) -> bool | None:
        gs = ((self.coordinator.data or {}).get("group") or {}).get("groupSettings") or {}
        sec = gs.get(self._section) or {}
        if self._field not in sec:
            return None
        return bool(sec.get(self._field))

    async def _set_state(self, enabled: bool) -> None:
        c = self.coordinator.client
        gid = self.coordinator.group_id
        if self._key == "upnp":
            await self.hass.async_add_executor_job(lambda: settings.set_upnp(c, gid, enabled))
        elif self._key == "ipv6":
            await self.hass.async_add_executor_job(lambda: settings.set_ipv6(c, gid, enabled))
        elif self._key == "wpa3":
            await self.hass.async_add_executor_job(lambda: settings.set_wpa3(c, gid, enabled))
        elif self._key == "guest_wifi":
            await self.hass.async_add_executor_job(lambda: settings.set_guest_wifi(c, gid, enabled))
        await self.coordinator.async_request_refresh()

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self._set_state(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._set_state(False)
