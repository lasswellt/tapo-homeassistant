# SPDX-License-Identifier: Apache-2.0
# Provenance: original (docs/plans/tapolink-s310d/plan.md)
"""Setup, device registry and subentry listener for tapolink."""

from __future__ import annotations

import tomllib
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from homeassistant.config_entries import ConfigEntryState, ConfigFlow, ConfigSubentry
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.loader import async_get_integration
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    mock_config_flow,
    mock_platform,
)
from tapolink_proto.profile import AuthMaterial, ConnectionProfile

DOMAIN = "tapolink"
MAC = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"
PYPROJECT = Path(__file__).parents[2] / "packages/tapolink-proto/pyproject.toml"

PROFILE = ConnectionProfile(
    profile_version=1,
    scheme="klap",
    port=80,
    tls=False,
    login_version=2,
    tpap=None,
    batch_size=1,
    source="tdp",
)


class _StubFlow(ConfigFlow):
    """Handler registration only; the real flow belongs to the next task."""

    VERSION = 1


@pytest.fixture(autouse=True)
async def _config_flow_platform(hass: HomeAssistant) -> AsyncIterator[None]:
    """The config flow module belongs to the next task; give HA an empty one."""
    await async_get_integration(hass, DOMAIN)  # keep the real manifest cached
    mock_platform(hass, f"{DOMAIN}.config_flow")
    with mock_config_flow(DOMAIN, _StubFlow):
        yield


def _sub_data(model: str = "S310D", host: str = "10.0.0.5") -> dict[str, Any]:
    return {
        "model": model,
        "host": host,
        "host_override": None,
        "profile": PROFILE.to_dict(),
    }


def _subentry(mac: str, title: str, **kw: str) -> ConfigSubentry:
    return ConfigSubentry(
        data=_sub_data(**kw), subentry_type="device", title=title, unique_id=mac
    )


def _entry(
    subentries: list[ConfigSubentry] | None = None, auth: Any = None
) -> MockConfigEntry:
    return MockConfigEntry(
        domain=DOMAIN,
        unique_id="user@example.com",
        data={
            "username": "user@example.com",
            "local_username": "User@Example.com",
            "auth_material": (
                AuthMaterial.from_credentials("User@Example.com", "pw").to_dict()
                if auth is None
                else auth
            ),
            "subnets": ["10.0.0.0/24"],
            "ignored_macs": [],
        },
        subentries_data=[
            {
                "data": s.data,
                "subentry_type": s.subentry_type,
                "title": s.title,
                "unique_id": s.unique_id,
            }
            for s in subentries or []
        ],
    )


def _devices(hass: HomeAssistant, entry: MockConfigEntry) -> list[dr.DeviceEntry]:
    return dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)


async def test_manifest(hass: HomeAssistant) -> None:
    """The manifest loads through the HA loader with the expected fields."""
    integration = await async_get_integration(hass, DOMAIN)

    assert integration.domain == DOMAIN
    assert "Tapo" in integration.name
    assert integration.integration_type == "hub"
    assert integration.iot_class == "local_polling"
    assert integration.config_flow is True
    assert integration.dependencies == ["network"]
    assert integration.manifest["loggers"] == ["tapolink_proto"]
    assert integration.version is not None
    assert str(integration.version) == "0.1.0"


async def test_requirement_matches_library_version(hass: HomeAssistant) -> None:
    """The manifest pin equals the version in the library's pyproject."""
    version = tomllib.loads(PYPROJECT.read_text())["project"]["version"]
    integration = await async_get_integration(hass, DOMAIN)

    assert integration.requirements == [f"tapolink-proto=={version}"]


async def test_setup_registers_devices(hass: HomeAssistant) -> None:
    """One device per device subentry, linked to the entry and subentry."""
    entry = _entry([_subentry(MAC, "Dimmer"), _subentry(MAC2, "Bulb", model="L730")])
    entry.add_to_hass(hass)

    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.password is None
    registry = dr.async_get(hass)
    for sub in entry.subentries.values():
        device = registry.async_get_device_by_identifier(
            (DOMAIN, str(sub.unique_id)), entry.entry_id
        )
        assert device is not None
        assert device.manufacturer == "TP-Link"
        assert device.model == sub.data["model"]
        assert device.model_id == sub.data["model"]
        assert device.via_device_id is None
        assert (dr.CONNECTION_NETWORK_MAC, str(sub.unique_id)) in device.connections
        assert device.config_entry_id == entry.entry_id
        assert device.config_subentry_id == sub.subentry_id
    assert len(_devices(hass, entry)) == 2


async def test_listener_add_remove_change(hass: HomeAssistant) -> None:
    """Subentry add, change and remove update the registry without a reload."""
    entry = _entry([_subentry(MAC, "Dimmer")])
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    registry = dr.async_get(hass)

    new = _subentry(MAC2, "Bulb", model="L730")
    hass.config_entries.async_add_subentry(entry, new)
    await hass.async_block_till_done()
    assert (
        registry.async_get_device_by_identifier((DOMAIN, MAC2), entry.entry_id)
        is not None
    )

    first = next(s for s in entry.subentries.values() if s.unique_id == MAC)
    hass.config_entries.async_update_subentry(
        entry, first, data=_sub_data(model="S310D-v2")
    )
    await hass.async_block_till_done()
    changed = registry.async_get_device_by_identifier((DOMAIN, MAC), entry.entry_id)
    assert changed is not None
    assert changed.model == "S310D-v2"
    assert len(_devices(hass, entry)) == 2

    hass.config_entries.async_remove_subentry(entry, new.subentry_id)
    await hass.async_block_till_done()
    assert (
        registry.async_get_device_by_identifier((DOMAIN, MAC2), entry.entry_id) is None
    )
    assert (
        registry.async_get_device_by_identifier((DOMAIN, MAC), entry.entry_id)
        is not None
    )
    assert entry.state is ConfigEntryState.LOADED


async def test_malformed_auth_material(hass: HomeAssistant) -> None:
    """Malformed stored auth material puts the entry in setup error."""
    entry = _entry([_subentry(MAC, "Dimmer")], auth={"klap_v2": "zz"})
    entry.add_to_hass(hass)

    assert not await hass.config_entries.async_setup(entry.entry_id)

    assert entry.state is ConfigEntryState.SETUP_ERROR
    assert _devices(hass, entry) == []


async def test_malformed_profile(hass: HomeAssistant) -> None:
    """A malformed device profile also fails setup, registering nothing."""
    bad = _subentry(MAC, "Dimmer")
    bad.data["profile"]["scheme"] = "bogus"  # type: ignore[index]
    entry = _entry([bad])
    entry.add_to_hass(hass)

    assert not await hass.config_entries.async_setup(entry.entry_id)

    assert entry.state is ConfigEntryState.SETUP_ERROR
    assert _devices(hass, entry) == []


async def test_unload_and_reload(hass: HomeAssistant) -> None:
    """Unload then setup again works; the password is never restored."""
    entry = _entry([_subentry(MAC, "Dimmer")])
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    entry.runtime_data.password = "in-memory"

    assert await hass.config_entries.async_unload(entry.entry_id)
    assert entry.state is ConfigEntryState.NOT_LOADED

    assert await hass.config_entries.async_setup(entry.entry_id)
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.password is None
    assert len(_devices(hass, entry)) == 1
