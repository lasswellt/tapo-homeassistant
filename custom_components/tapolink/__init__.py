# SPDX-License-Identifier: Apache-2.0
# Provenance: original (docs/plans/tapolink-s310d/plan.md)
"""tapolink: TP-Link SMART devices, local-first. Device subentries -> devices."""

from __future__ import annotations

from dataclasses import dataclass

import aiohttp
from homeassistant.config_entries import ConfigEntry, ConfigSubentry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.aiohttp_client import async_create_clientsession
from tapolink_proto.profile import AuthMaterial, ConnectionProfile

from .const import (
    CONF_AUTH_MATERIAL,
    CONF_MODEL,
    CONF_PROFILE,
    DOMAIN,
    LOGGER,
    MANUFACTURER,
    SUBENTRY_TYPE_DEVICE,
)


@dataclass(slots=True)
class TapolinkRuntimeData:
    """Per-entry runtime state."""

    session: aiohttp.ClientSession
    auth_material: AuthMaterial
    password: str | None = None  # memory only; None after a restart


type TapolinkConfigEntry = ConfigEntry[TapolinkRuntimeData]


def _device_subentries(entry: TapolinkConfigEntry) -> dict[str, ConfigSubentry]:
    return {
        sub.subentry_id: sub
        for sub in entry.subentries.values()
        if sub.subentry_type == SUBENTRY_TYPE_DEVICE
    }


def _is_valid(subentry: ConfigSubentry) -> bool:
    try:
        ConnectionProfile.from_dict(subentry.data[CONF_PROFILE])
    except (KeyError, TypeError, ValueError):
        return False
    return isinstance(subentry.data.get(CONF_MODEL), str) and bool(subentry.unique_id)


def _sync_devices(
    hass: HomeAssistant, entry: TapolinkConfigEntry, *, strict: bool
) -> None:
    """Make the device registry mirror the device subentries."""
    registry = dr.async_get(hass)
    wanted = _device_subentries(entry)

    for sub in wanted.values():
        if not _is_valid(sub):
            if strict:
                raise ConfigEntryError(
                    translation_domain=DOMAIN,
                    translation_key="invalid_device_data",
                )
            LOGGER.warning("Ignoring device subentry %s: invalid data", sub.subentry_id)

    for sub in wanted.values():
        if not _is_valid(sub):
            continue
        mac = str(sub.unique_id)
        model = str(sub.data[CONF_MODEL])
        registry.async_get_or_create(
            config_entry_id=entry.entry_id,
            config_subentry_id=sub.subentry_id,
            identifiers={(DOMAIN, mac)},
            connections={(dr.CONNECTION_NETWORK_MAC, mac)},
            manufacturer=MANUFACTURER,
            model=model,
            model_id=model,
            name=sub.title,
        )

    for device in dr.async_entries_for_config_entry(registry, entry.entry_id):
        sub_id = device.config_subentry_id
        if sub_id is not None and sub_id not in wanted:
            registry.async_update_device(
                device.id,
                remove_config_entry_id=entry.entry_id,
                remove_config_subentry_id=sub_id,
            )


async def _async_update_listener(
    hass: HomeAssistant, entry: TapolinkConfigEntry
) -> None:
    """Diff subentries against the registry; never reloads."""
    _sync_devices(hass, entry, strict=False)


async def async_setup_entry(hass: HomeAssistant, entry: TapolinkConfigEntry) -> bool:
    """Validate stored data and register one device per device subentry."""
    try:
        auth_material = AuthMaterial.from_dict(entry.data[CONF_AUTH_MATERIAL])
    except (KeyError, TypeError, ValueError) as err:
        raise ConfigEntryError(
            translation_domain=DOMAIN, translation_key="invalid_auth_material"
        ) from err

    _sync_devices(hass, entry, strict=True)

    session = async_create_clientsession(
        hass, verify_ssl=False, cookie_jar=aiohttp.CookieJar(unsafe=True)
    )
    entry.runtime_data = TapolinkRuntimeData(session, auth_material)
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))
    return True


async def async_unload_entry(hass: HomeAssistant, entry: TapolinkConfigEntry) -> bool:
    """Unload; the listener unregisters itself, HA closes the session at shutdown."""
    entry.runtime_data.password = None
    return True
