"""DataUpdateCoordinator for Google Wifi / Nest Wifi (gwifi)."""

from __future__ import annotations

from datetime import timedelta
import logging
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from gwifi import settings
from gwifi.auth import GoogleWifiError
from gwifi.client import GoogleWifiClient

from .const import DEFAULT_SCAN_INTERVAL, DOMAIN

_LOGGER = logging.getLogger(__name__)


class GWifiDataUpdateCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Fetch Google Wifi status, group settings, stations, metrics, and pauses."""

    def __init__(
        self,
        hass: HomeAssistant,
        client: GoogleWifiClient,
        group_id: str,
        *,
        scan_interval: int = DEFAULT_SCAN_INTERVAL,
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{group_id[:8]}",
            update_interval=timedelta(seconds=scan_interval),
        )
        self.client = client
        self.group_id = group_id

    def _fetch_sync(self) -> dict[str, Any]:
        groups_resp = self.client.get_groups()
        group = next(
            (g for g in groups_resp.get("groups", []) if g.get("id") == self.group_id),
            None,
        )
        if group is None:
            raise GoogleWifiError(f"Group {self.group_id} not found")
        status = self.client.get_status(self.group_id)
        stations_resp = self.client.get_stations(self.group_id)
        metrics = self.client.get_realtime_metrics(self.group_id)
        try:
            pauses = settings.list_current_pauses(self.client, self.group_id).get("pauses", {})
        except Exception:
            pauses = {}
        try:
            ota = settings.get_group_ota_status(self.client, self.group_id)
        except Exception:
            ota = {}
        return {
            "group": group,
            "status": status,
            "stations": stations_resp.get("stations", []),
            "metrics": metrics,
            "pauses": pauses,
            "ota": ota,
        }

    async def _async_update_data(self) -> dict[str, Any]:
        try:
            return await self.hass.async_add_executor_job(self._fetch_sync)
        except GoogleWifiError as exc:
            raise UpdateFailed(f"Failed updating Google Wifi state: {exc}") from exc
