"""Button entities for Google Wifi / Nest Wifi (gwifi)."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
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
            GWifiActionButton(coordinator, "reboot", "Reboot Network"),
            GWifiActionButton(coordinator, "wan_speedtest", "Run WAN Speed Test"),
            GWifiActionButton(coordinator, "mesh_speedtest", "Run Mesh Speed Test"),
        ]
    )


class GWifiActionButton(CoordinatorEntity[GWifiDataUpdateCoordinator], ButtonEntity):
    """Trigger one-shot actions on Google Wifi."""

    def __init__(self, coordinator: GWifiDataUpdateCoordinator, action: str, label: str) -> None:
        super().__init__(coordinator)
        self._action = action
        self._attr_unique_id = f"{coordinator.group_id}_button_{action}"
        self._attr_name = f"Google Wifi {label}"

    async def async_press(self) -> None:
        c = self.coordinator.client
        gid = self.coordinator.group_id
        if self._action == "reboot":
            await self.hass.async_add_executor_job(c.reboot_group, gid)
            return
        if self._action == "wan_speedtest":
            await self.hass.async_add_executor_job(settings.start_wan_speedtest_grpc, c, gid)
            return
        aps = ((self.coordinator.data or {}).get("group") or {}).get("accessPoints") or []
        root = next(
            (a for a in aps if (a.get("accessPointProperties") or {}).get("isGroupRoot")),
            aps[0] if aps else None,
        )
        leaves = [
            str(a["id"])
            for a in aps
            if not (a.get("accessPointProperties") or {}).get("isGroupRoot")
        ]
        if root and leaves:
            await self.hass.async_add_executor_job(
                lambda: settings.run_mesh_speedtest_grpc(c, gid, str(root["id"]), leaves, wait=False)
            )
