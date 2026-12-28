"""Home Assistant integration entry point for gwifi."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, ServiceCall

from gwifi import settings
from gwifi.client import GoogleWifiClient

from .const import (
    CONF_ANDROID_ID,
    CONF_EMAIL,
    CONF_GROUP_ID,
    CONF_MASTER_TOKEN,
    DOMAIN,
    PLATFORMS,
    SERVICE_PAUSE_DEVICE,
    SERVICE_PRIORITIZE_DEVICE,
    SERVICE_REBOOT_NETWORK,
    SERVICE_RUN_SPEEDTEST,
    SERVICE_SET_AP_LIGHTING,
    SERVICE_SET_DNS,
)
from .coordinator import GWifiDataUpdateCoordinator


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up gwifi from a config entry."""
    client = GoogleWifiClient(
        email=entry.data[CONF_EMAIL],
        master_token=entry.data[CONF_MASTER_TOKEN],
        android_id=entry.data[CONF_ANDROID_ID],
    )
    group_id = entry.data[CONF_GROUP_ID]
    coordinator = GWifiDataUpdateCoordinator(hass, client, group_id)
    await coordinator.async_config_entry_first_refresh()

    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    if not hass.services.has_service(DOMAIN, SERVICE_REBOOT_NETWORK):
        def _default_coord() -> GWifiDataUpdateCoordinator:
            return next(iter(hass.data[DOMAIN].values()))

        async def handle_pause(call: ServiceCall) -> None:
            coord = _default_coord()
            station_id = call.data["station_id"]
            paused = bool(call.data["paused"])
            duration = call.data.get("duration_minutes")
            if duration:
                await hass.async_add_executor_job(
                    lambda: settings.set_family_blocking(
                        coord.client, coord.group_id, paused, station_ids=[station_id], duration_minutes=int(duration)
                    )
                )
            else:
                await hass.async_add_executor_job(
                    lambda: coord.client.set_station_blocking(coord.group_id, station_id, blocked=paused)
                )
            await coord.async_request_refresh()

        async def handle_prioritize(call: ServiceCall) -> None:
            coord = _default_coord()
            if call.data.get("clear"):
                await hass.async_add_executor_job(
                    lambda: settings.delete_prioritized_station_grpc(coord.client, coord.group_id)
                )
            else:
                await hass.async_add_executor_job(
                    lambda: settings.set_prioritized_station_grpc(
                        coord.client, coord.group_id, call.data["station_id"], duration_hours=int(call.data.get("hours", 1))
                    )
                )
            await coord.async_request_refresh()

        async def handle_dns(call: ServiceCall) -> None:
            coord = _default_coord()
            await hass.async_add_executor_job(
                lambda: settings.set_dns(
                    coord.client,
                    coord.group_id,
                    call.data["mode"],
                    ipv4_servers=call.data.get("ipv4_servers"),
                )
            )
            await coord.async_request_refresh()

        async def handle_speedtest(call: ServiceCall) -> None:
            coord = _default_coord()
            await hass.async_add_executor_job(coord.client.run_wan_speedtest, coord.group_id)
            await coord.async_request_refresh()

        async def handle_reboot(call: ServiceCall) -> None:
            coord = _default_coord()
            ap_id = call.data.get("ap_id")
            if ap_id:
                await hass.async_add_executor_job(coord.client.reboot_ap, ap_id)
            else:
                await hass.async_add_executor_job(coord.client.reboot_group, coord.group_id)

        async def handle_lighting(call: ServiceCall) -> None:
            coord = _default_coord()
            await hass.async_add_executor_job(
                lambda: coord.client.set_ap_lighting(
                    call.data["ap_id"], int(call.data["intensity"]), automatic=bool(call.data.get("automatic", False))
                )
            )

        hass.services.async_register(DOMAIN, SERVICE_PAUSE_DEVICE, handle_pause)
        hass.services.async_register(DOMAIN, SERVICE_PRIORITIZE_DEVICE, handle_prioritize)
        hass.services.async_register(DOMAIN, SERVICE_SET_DNS, handle_dns)
        hass.services.async_register(DOMAIN, SERVICE_RUN_SPEEDTEST, handle_speedtest)
        hass.services.async_register(DOMAIN, SERVICE_REBOOT_NETWORK, handle_reboot)
        hass.services.async_register(DOMAIN, SERVICE_SET_AP_LIGHTING, handle_lighting)

    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a gwifi config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        hass.data.get(DOMAIN, {}).pop(entry.entry_id, None)
    return unload_ok
