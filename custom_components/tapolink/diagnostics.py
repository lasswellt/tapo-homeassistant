# SPDX-License-Identifier: Apache-2.0
# Provenance: original (docs/plans/tapolink-s310d/plan.md)
"""Diagnostics for tapolink: `auth_material`, identities and addresses redacted."""

from __future__ import annotations

import re
from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.const import CONF_PASSWORD
from homeassistant.core import HomeAssistant

from . import TapolinkConfigEntry, _device_subentries
from .const import (
    CONF_AUTH_MATERIAL,
    CONF_HOST,
    CONF_HOST_OVERRIDE,
    CONF_IGNORED_MACS,
    CONF_LOCAL_USERNAME,
    CONF_SUBNETS,
    CONF_USERNAME,
)

REDACTED = "**REDACTED**"

TO_REDACT = {
    CONF_AUTH_MATERIAL,
    CONF_USERNAME,
    CONF_LOCAL_USERNAME,
    CONF_PASSWORD,
    CONF_HOST,
    CONF_HOST_OVERRIDE,
    CONF_SUBNETS,
    CONF_IGNORED_MACS,
    "mac",
    "unique_id",
}

_MAC_KEY = re.compile(r"^[0-9a-f]{2}([:-]?[0-9a-f]{2}){5}$", re.IGNORECASE)


def _redact_mac_keys(value: Any) -> Any:
    """Replace dict keys that are MAC addresses, recursively."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if isinstance(key, str) and _MAC_KEY.match(key):
                key = f"{REDACTED}_{index}"
            out[key] = _redact_mac_keys(item)
        return out
    if isinstance(value, list):
        return [_redact_mac_keys(item) for item in value]
    return value


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: TapolinkConfigEntry
) -> dict[str, Any]:
    """Return redacted diagnostics; works when the entry is not loaded."""
    runtime = getattr(entry, "runtime_data", None)
    devices = [
        {
            "subentry_id": sub.subentry_id,
            "unique_id": sub.unique_id,
            "data": {
                key: value for key, value in sub.data.items() if key != "profile"
            },
            "profile_scheme": (sub.data.get("profile") or {}).get("scheme"),
        }
        for sub in _device_subentries(entry).values()
    ]
    return async_redact_data(
        _redact_mac_keys(
            {
                "entry": dict(entry.data),
                "devices": devices,
                "runtime": {
                    "device_count": len(devices),
                    "loaded": runtime is not None,
                    "password_in_memory": bool(runtime and runtime.password),
                },
            }
        ),
        TO_REDACT,
    )
