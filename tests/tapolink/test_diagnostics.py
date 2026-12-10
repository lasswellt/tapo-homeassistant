# SPDX-License-Identifier: Apache-2.0
# Provenance: original (docs/plans/tapolink-s310d/plan.md)
"""Diagnostics redact auth material, identities and addresses."""

from __future__ import annotations

import json
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.loader import async_get_integration
from pytest_homeassistant_custom_component.common import MockConfigEntry
from tapolink_proto.profile import AuthMaterial

from .test_init import DOMAIN, MAC, MAC2, _entry, _subentry

REDACTED = "**REDACTED**"


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: MockConfigEntry
) -> dict[str, Any]:
    """Call the integration's diagnostics platform as HA does."""
    integration = await async_get_integration(hass, DOMAIN)
    platform = await integration.async_get_platform("diagnostics")
    result: dict[str, Any] = await platform.async_get_config_entry_diagnostics(
        hass, entry
    )
    return result


def _forbidden(entry_auth: AuthMaterial) -> list[str]:
    hexes = [
        str(v)
        for v in entry_auth.to_dict().values()
        if isinstance(v, str) and len(v) >= 16
    ]
    macs = []
    for mac in (MAC, MAC2):
        macs += [mac, mac.upper(), mac.replace(":", "-"), mac.replace(":", "")]
    return [
        "user@example.com",
        "User@Example.com",
        "10.0.0.5",
        "10.0.0.6",
        "10.0.0.0/24",
        *macs,
        *hexes,
    ]


async def test_loaded_entry_is_redacted(hass: HomeAssistant) -> None:
    """No identifier, address or hash appears in the serialized output."""
    entry = _entry(
        [
            _subentry(MAC, "Dimmer"),
            _subentry(MAC2, "Bulb", model="L730", host="10.0.0.6"),
        ]
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    entry.runtime_data.password = "secret-pw"

    result = await async_get_config_entry_diagnostics(hass, entry)
    text = json.dumps(result)

    auth = AuthMaterial.from_dict(entry.data["auth_material"])
    forbidden = _forbidden(auth)
    assert any(len(f) >= 16 for f in forbidden)
    for value in forbidden:
        assert value not in text
    assert "secret-pw" not in text
    assert result["runtime"] == {
        "device_count": 2,
        "loaded": True,
        "password_in_memory": True,
    }
    assert {d["data"]["model"] for d in result["devices"]} == {"S310D", "L730"}


async def test_marker_present(hass: HomeAssistant) -> None:
    """Removed values are replaced by the redaction marker."""
    entry = _entry([_subentry(MAC, "Dimmer")])
    entry.add_to_hass(hass)

    result = await async_get_config_entry_diagnostics(hass, entry)

    assert result["entry"]["auth_material"] == REDACTED
    assert result["entry"]["username"] == REDACTED
    assert result["entry"]["subnets"] == REDACTED
    assert result["devices"][0]["unique_id"] == REDACTED
    assert result["devices"][0]["data"]["host"] == REDACTED


async def test_not_loaded_entry(hass: HomeAssistant) -> None:
    """An entry that was never set up has no runtime data and still works."""
    entry = _entry([_subentry(MAC, "Dimmer")])
    entry.add_to_hass(hass)

    result = await async_get_config_entry_diagnostics(hass, entry)

    assert result["runtime"] == {
        "device_count": 1,
        "loaded": False,
        "password_in_memory": False,
    }
    assert MAC not in json.dumps(result)


async def test_mac_dict_key_redacted(hass: HomeAssistant) -> None:
    """A MAC used as a dict key is replaced."""
    entry = _entry([])
    entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, "extra": {MAC: 1}}
    )

    result = await async_get_config_entry_diagnostics(hass, entry)

    assert MAC not in json.dumps(result)
    assert f"{REDACTED}_0" in result["entry"]["extra"]
