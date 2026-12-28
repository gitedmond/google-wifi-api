"""Config flow for Google Wifi / Nest Wifi (gwifi)."""

from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant import config_entries

from gwifi.auth import GoogleWifiError, exchange_oauth_token, generate_android_id
from gwifi.client import GoogleWifiClient

from .const import (
    CONF_ANDROID_ID,
    CONF_EMAIL,
    CONF_GROUP_ID,
    CONF_MASTER_TOKEN,
    CONF_OAUTH_TOKEN,
    DOMAIN,
)


class GWifiConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle config flow for gwifi."""

    VERSION = 1

    def __init__(self) -> None:
        self._creds: dict[str, str] = {}
        self._groups: list[dict[str, Any]] = []

    async def async_step_user(self, user_input: dict[str, Any] | None = None):
        errors: dict[str, str] = {}
        if user_input is not None:
            email = str(user_input.get(CONF_EMAIL, "")).strip()
            oauth_token = str(user_input.get(CONF_OAUTH_TOKEN, "")).strip()
            master_token = str(user_input.get(CONF_MASTER_TOKEN, "")).strip()
            android_id = str(user_input.get(CONF_ANDROID_ID, "")).strip() or generate_android_id()

            if not oauth_token and not master_token:
                errors["base"] = "missing_token"
            else:
                try:
                    if not master_token:
                        master_token = await self.hass.async_add_executor_job(
                            exchange_oauth_token, email, oauth_token, android_id
                        )
                    client = GoogleWifiClient(email=email, master_token=master_token, android_id=android_id)
                    groups_data = await self.hass.async_add_executor_job(client.get_groups)
                    groups = groups_data.get("groups", [])
                    if not groups:
                        errors["base"] = "no_groups"
                    else:
                        self._creds = {
                            CONF_EMAIL: email,
                            CONF_MASTER_TOKEN: master_token,
                            CONF_ANDROID_ID: android_id,
                        }
                        self._groups = groups
                        if len(groups) == 1:
                            return await self._create_entry_for_group(groups[0])
                        return await self.async_step_select_group()
                except GoogleWifiError:
                    errors["base"] = "cannot_connect"

        schema = vol.Schema(
            {
                vol.Required(CONF_EMAIL): str,
                vol.Optional(CONF_OAUTH_TOKEN, default=""): str,
                vol.Optional(CONF_MASTER_TOKEN, default=""): str,
                vol.Optional(CONF_ANDROID_ID, default=""): str,
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    async def async_step_select_group(self, user_input: dict[str, Any] | None = None):
        if user_input is not None:
            gid = user_input[CONF_GROUP_ID]
            chosen = next((g for g in self._groups if g.get("id") == gid), self._groups[0])
            return await self._create_entry_for_group(chosen)

        options = {
            str(g["id"]): (
                ((g.get("groupSettings") or {}).get("wlanSettings") or {}).get("privateSsid")
                or str(g["id"])
            )
            for g in self._groups
        }
        return self.async_show_form(
            step_id="select_group",
            data_schema=vol.Schema({vol.Required(CONF_GROUP_ID): vol.In(options)}),
        )

    async def _create_entry_for_group(self, group: dict[str, Any]):
        gid = str(group["id"])
        ssid = (
            ((group.get("groupSettings") or {}).get("wlanSettings") or {}).get("privateSsid")
            or f"Google Wifi ({gid[:8]})"
        )
        await self.async_set_unique_id(gid)
        self._abort_if_unique_id_configured()
        return self.async_create_entry(
            title=ssid,
            data={**self._creds, CONF_GROUP_ID: gid},
        )
