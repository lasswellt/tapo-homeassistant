# SPDX-License-Identifier: Apache-2.0
# Provenance: original (docs/plans/tapolink-s310d/plan.md)
"""Tests for the tapolink account flow (patching only the library boundary)."""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any
from unittest.mock import patch

import probatio as vol
import pytest
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import device_registry as dr
from pytest_homeassistant_custom_component.common import MockConfigEntry
from tapolink_proto.discovery import TdpInfo
from tapolink_proto.transport import DeviceAuthError, DeviceUnreachable, ProtocolError

DOMAIN = "tapolink"
EMAIL = "User@Example.com"
PASSWORD = "hunter2-secret"
CF = "custom_components.tapolink.config_flow"

ADAPTERS = [
    {"enabled": True, "ipv4": [{"address": "10.0.0.2", "network_prefix": 24}]},
    {"enabled": True, "ipv4": [{"address": "10.0.0.9", "network_prefix": 24}]},
    {"enabled": False, "ipv4": [{"address": "192.168.7.2", "network_prefix": 24}]},
    {"enabled": True, "ipv4": [{"address": "127.0.0.1", "network_prefix": 8}]},
    {"enabled": True, "ipv4": [{"address": "169.254.1.5", "network_prefix": 16}]},
    {"enabled": True, "ipv4": [{"address": "8.8.8.8", "network_prefix": 24}]},
    {"enabled": True, "ipv4": [{"address": "not-an-ip", "network_prefix": 24}]},
]


def _tdp(
    n: int,
    owner: str = EMAIL,
    scheme: str = "KLAP",
    lv: int = 2,
    model: str | None = "S310D",
) -> TdpInfo:
    result: dict[str, Any] = {
        "device_id": f"D{n}",
        "mac": f"AA-BB-CC-DD-EE-{n:02X}",
        "ip": f"10.0.0.{n}",
        "owner": hashlib.md5(owner.lower().encode()).hexdigest().upper(),  # noqa: S324
        "mgt_encrypt_schm": {"encrypt_type": scheme, "http_port": 80, "lv": lv},
    }
    if model:
        result["device_model"] = model
    info = TdpInfo.from_result(result)
    assert info is not None
    return info


class _Env:
    """Records handshakes; behaviour per host comes from `outcomes`."""

    def __init__(self, infos: list[TdpInfo], outcomes: dict[str, Exception | None]):
        self.infos = infos
        self.outcomes = outcomes
        self.handshakes: list[str] = []
        self.swept: list[list[str]] = []


async def _run(
    hass: HomeAssistant,
    infos: list[TdpInfo] | Exception,
    outcomes: dict[str, Exception | None] | None = None,
    subnets: str = "10.0.0.0/24",
    adapters: list[dict[str, Any]] | None = None,
) -> tuple[_Env, Any]:
    env = _Env([] if isinstance(infos, Exception) else infos, outcomes or {})

    async def _sweep(networks: list[str], *, query: bytes) -> list[TdpInfo]:
        env.swept.append(list(networks))
        if isinstance(infos, Exception):
            raise infos
        return env.infos

    async def _handshake(self: Any) -> None:
        host = self._base.split("//")[1].split(":")[0]
        env.handshakes.append(host)
        err = env.outcomes.get(host)
        if err is not None:
            raise err

    with (
        patch(
            "homeassistant.components.network.async_get_adapters",
            return_value=ADAPTERS if adapters is None else adapters,
        ),
        patch(f"{CF}.build_query", return_value=b"query"),
        patch(f"{CF}.async_sweep", _sweep),
        patch(f"{CF}.KlapTransport.handshake", _handshake),
    ):
        result = await hass.config_entries.flow.async_init(
            DOMAIN, context={"source": "user"}
        )
        assert result["type"] == FlowResultType.FORM
        assert result["step_id"] == "user"
        key = next(k for k in result["data_schema"].schema if k == "subnets")
        assert key.default() == "10.0.0.0/24"
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"],
            {"username": EMAIL, "password": PASSWORD, "subnets": subnets},
        )
        while result["type"] == FlowResultType.SHOW_PROGRESS:
            await hass.async_block_till_done()
            result = await hass.config_entries.flow.async_configure(result["flow_id"])
    return env, result


def _assert_no_password(hass: HomeAssistant, result: Any) -> None:
    assert PASSWORD not in repr(result.get("description_placeholders"))
    for flow in hass.config_entries.flow.async_progress():
        assert PASSWORD not in repr(flow["context"])
    assert PASSWORD not in repr(result.get("errors"))


async def test_happy_path_shows_pick_devices(hass: HomeAssistant) -> None:
    """Owned devices are listed; KLAP-ready ones are preselected."""
    infos = [_tdp(5), _tdp(6, scheme="TPAP", lv=1), _tdp(7, model=None)]
    env, result = await _run(hass, infos)

    assert result["type"] == FlowResultType.FORM
    assert result["step_id"] == "pick_devices"
    assert env.swept == [["10.0.0.0/24"]]
    assert env.handshakes == ["10.0.0.5"]
    schema = result["data_schema"].schema
    key = next(k for k in schema if k == "devices")
    labels = {o["value"]: o["label"] for o in schema[key].config["options"]}
    assert labels == {
        "aa:bb:cc:dd:ee:05": "S310D at 10.0.0.5",
        "aa:bb:cc:dd:ee:06": "S310D at 10.0.0.6 - not supported yet",
        "aa:bb:cc:dd:ee:07": "Tapo device at 10.0.0.7",
    }
    assert key.default() == ["aa:bb:cc:dd:ee:05", "aa:bb:cc:dd:ee:07"]
    _assert_no_password(hass, result)


async def test_prefill_without_adapters(hass: HomeAssistant) -> None:
    """No usable adapter leaves the subnets field without a default."""
    with patch("homeassistant.components.network.async_get_adapters", return_value=[]):
        result = await hass.config_entries.flow.async_init(
            DOMAIN, context={"source": "user"}
        )
    key = next(k for k in result["data_schema"].schema if k == "subnets")
    assert key.default is vol.UNDEFINED


@pytest.mark.parametrize("subnets", ["", "8.8.8.0/24", "10.0.0.0/8", "garbage"])
async def test_invalid_subnets(hass: HomeAssistant, subnets: str) -> None:
    """Bad subnets are rejected on the form before any sweep."""
    env, result = await _run(hass, [_tdp(5)], subnets=subnets or " ")

    assert result["type"] == FlowResultType.FORM
    assert result["step_id"] == "user"
    assert result["errors"] == {"subnets": "invalid_subnets"}
    assert env.swept == []


async def test_duplicate_account_aborts(hass: HomeAssistant) -> None:
    """An account that is already configured aborts."""
    MockConfigEntry(domain=DOMAIN, unique_id=EMAIL.lower()).add_to_hass(hass)
    env, result = await _run(hass, [_tdp(5)])

    assert result["type"] == FlowResultType.ABORT
    assert result["reason"] == "already_configured"
    assert env.swept == []


async def test_no_owned_devices(hass: HomeAssistant) -> None:
    """Nothing owned by the account: error on the user form."""
    env, result = await _run(hass, [])

    assert result["step_id"] == "user"
    assert result["errors"] == {"base": "no_devices_found"}
    assert env.handshakes == []
    _assert_no_password(hass, result)


async def test_owner_mismatch_never_handshaken(hass: HomeAssistant) -> None:
    """Foreign devices are ignored and never receive a handshake."""
    infos = [_tdp(4, owner="other@example.com"), _tdp(5)]
    env, result = await _run(hass, infos)

    assert result["step_id"] == "pick_devices"
    assert env.handshakes == ["10.0.0.5"]


async def test_only_foreign_devices(hass: HomeAssistant) -> None:
    """Only foreign replies count as no devices found, and nothing is sent."""
    env, result = await _run(hass, [_tdp(4, owner="other@example.com")])

    assert result["errors"] == {"base": "no_devices_found"}
    assert env.handshakes == []


async def test_first_rejects_second_accepts(hass: HomeAssistant) -> None:
    """One rejection is tolerated; the next device accepts."""
    env, result = await _run(
        hass, [_tdp(5), _tdp(6), _tdp(7)], {"10.0.0.5": DeviceAuthError()}
    )

    assert result["step_id"] == "pick_devices"
    assert env.handshakes == ["10.0.0.5", "10.0.0.6"]


async def test_two_rejections_stop(hass: HomeAssistant) -> None:
    """Two rejections with none accepted stop the run at exactly 2 handshakes."""
    env, result = await _run(
        hass,
        [_tdp(5), _tdp(6), _tdp(7)],
        {"10.0.0.5": DeviceAuthError(), "10.0.0.6": DeviceAuthError()},
    )

    assert result["step_id"] == "user"
    assert result["errors"] == {"base": "invalid_auth"}
    assert env.handshakes == ["10.0.0.5", "10.0.0.6"]
    _assert_no_password(hass, result)


async def test_unreachable_then_accept(hass: HomeAssistant) -> None:
    """An unreachable device is not a rejection; the next one accepts."""
    env, result = await _run(
        hass, [_tdp(5), _tdp(6)], {"10.0.0.5": DeviceUnreachable()}
    )

    assert result["step_id"] == "pick_devices"
    assert env.handshakes == ["10.0.0.5", "10.0.0.6"]


async def test_all_unreachable(hass: HomeAssistant) -> None:
    """No device reachable at all gives cannot_connect."""
    env, result = await _run(
        hass,
        [_tdp(5), _tdp(6), _tdp(7)],
        {h: DeviceUnreachable() for h in ("10.0.0.5", "10.0.0.6", "10.0.0.7")},
    )

    assert result["errors"] == {"base": "cannot_connect"}
    assert env.handshakes == ["10.0.0.5", "10.0.0.6", "10.0.0.7"]


async def test_only_unsupported_devices_abort(hass: HomeAssistant) -> None:
    """Owned devices without KLAP v2 cannot check the password: abort."""
    infos = [_tdp(5, scheme="TPAP", lv=1), _tdp(6, scheme="KLAP", lv=1)]
    env, result = await _run(hass, infos)

    assert result["type"] == FlowResultType.ABORT
    assert result["reason"] == "no_supported_devices"
    assert env.handshakes == []


async def test_sweep_failure(hass: HomeAssistant) -> None:
    """A failing sweep returns to the form with an error."""
    env, result = await _run(hass, OSError("boom"))

    assert result["step_id"] == "user"
    assert result["errors"] == {"base": "sweep_failed"}


async def test_protocol_error_is_not_a_rejection(hass: HomeAssistant) -> None:
    """A malformed answer is not a rejection; the next device accepts."""
    env, result = await _run(
        hass, [_tdp(5), _tdp(6)], {"10.0.0.5": ProtocolError("bad")}
    )

    assert result["step_id"] == "pick_devices"
    assert env.handshakes == ["10.0.0.5", "10.0.0.6"]


async def test_progress_while_sweep_runs(hass: HomeAssistant) -> None:
    """The sweep step shows progress until the task finishes."""
    gate = asyncio.Event()

    async def _slow(networks: list[str], *, query: bytes) -> list[TdpInfo]:
        await gate.wait()
        return []

    with (
        patch("homeassistant.components.network.async_get_adapters", return_value=[]),
        patch(f"{CF}.build_query", return_value=b"query"),
        patch(f"{CF}.async_sweep", _slow),
    ):
        result = await hass.config_entries.flow.async_init(
            DOMAIN, context={"source": "user"}
        )
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"],
            {"username": EMAIL, "password": PASSWORD, "subnets": "10.0.0.0/24"},
        )
        assert result["type"] == FlowResultType.SHOW_PROGRESS
        assert result["step_id"] == "sweep"
        gate.set()
        await hass.async_block_till_done()
        result = await hass.config_entries.flow.async_configure(result["flow_id"])

    assert result["errors"] == {"base": "no_devices_found"}


async def _submit(hass: HomeAssistant, result: Any, macs: list[str]) -> Any:
    return await hass.config_entries.flow.async_configure(
        result["flow_id"], {"devices": macs}
    )


def _all_strings(value: Any) -> str:
    return repr(value)


async def test_create_entry_with_subentries(hass: HomeAssistant) -> None:
    """Ticked devices become subentries; unticked supported MACs are ignored."""
    infos = [_tdp(5), _tdp(6), _tdp(7, model=None), _tdp(8, scheme="TPAP", lv=1)]
    _, result = await _run(hass, infos)
    with patch("homeassistant.components.network.async_get_adapters", return_value=[]):
        result = await _submit(
            hass,
            result,
            ["aa:bb:cc:dd:ee:05", "aa:bb:cc:dd:ee:07", "aa:bb:cc:dd:ee:08"],
        )
        await hass.async_block_till_done()

    assert result["type"] == FlowResultType.CREATE_ENTRY
    assert result["title"] == EMAIL
    entry = result["result"]
    assert entry.unique_id == EMAIL.lower()
    assert set(entry.data) == {
        "username",
        "local_username",
        "auth_material",
        "subnets",
        "ignored_macs",
    }
    assert entry.data["username"] == EMAIL.lower()
    assert entry.data["local_username"] == EMAIL
    assert entry.data["subnets"] == ["10.0.0.0/24"]
    assert entry.data["ignored_macs"] == ["aa:bb:cc:dd:ee:06"]
    subs = {s.unique_id: s for s in entry.subentries.values()}
    assert set(subs) == {"aa:bb:cc:dd:ee:05", "aa:bb:cc:dd:ee:07"}
    sub = subs["aa:bb:cc:dd:ee:05"]
    assert sub.subentry_type == "device"
    assert sub.title == "S310D"
    assert sub.data["model"] == "S310D"
    assert sub.data["host"] == "10.0.0.5"
    assert sub.data["host_override"] is None
    assert sub.data["profile"]["scheme"] == "klap"
    assert subs["aa:bb:cc:dd:ee:07"].data["model"] == "Tapo device"
    assert PASSWORD not in _all_strings(entry.data)
    assert PASSWORD not in _all_strings([s.data for s in subs.values()])

    assert entry.state == ConfigEntryState.LOADED
    devices = dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)
    assert {
        next(i[1] for i in d.identifiers if i[0] == DOMAIN) for d in devices
    } == set(subs)
    assert {d.config_subentry_id for d in devices} == set(entry.subentries)


async def test_zero_devices_still_creates_entry(hass: HomeAssistant) -> None:
    """Nothing ticked: entry without subentries, all supported MACs ignored."""
    _, result = await _run(hass, [_tdp(5), _tdp(6)])
    result = await _submit(hass, result, [])
    await hass.async_block_till_done()

    assert result["type"] == FlowResultType.CREATE_ENTRY
    entry = result["result"]
    assert not entry.subentries
    assert entry.data["ignored_macs"] == ["aa:bb:cc:dd:ee:05", "aa:bb:cc:dd:ee:06"]
    assert "auth_material" in entry.data
    assert entry.state == ConfigEntryState.LOADED


async def test_core_tplink_overlap_unticked(hass: HomeAssistant) -> None:
    """A MAC owned by a core tplink entry is labelled and unticked."""
    MockConfigEntry(domain="tplink", unique_id="aa:bb:cc:dd:ee:06").add_to_hass(hass)
    MockConfigEntry(domain="tplink", unique_id=None).add_to_hass(hass)
    _, result = await _run(hass, [_tdp(5), _tdp(6)])

    schema = result["data_schema"].schema
    key = next(k for k in schema if k == "devices")
    labels = {o["value"]: o["label"] for o in schema[key].config["options"]}
    assert labels["aa:bb:cc:dd:ee:06"] == (
        "S310D at 10.0.0.6 - already in TP-Link Smart Home"
    )
    assert labels["aa:bb:cc:dd:ee:05"] == "S310D at 10.0.0.5"
    assert key.default() == ["aa:bb:cc:dd:ee:05"]

    # The user may still tick it.
    result = await _submit(hass, result, ["aa:bb:cc:dd:ee:05", "aa:bb:cc:dd:ee:06"])
    assert {s.unique_id for s in result["result"].subentries.values()} == {
        "aa:bb:cc:dd:ee:05",
        "aa:bb:cc:dd:ee:06",
    }
    assert result["result"].data["ignored_macs"] == []


async def test_unsupported_submitted_is_ignored(hass: HomeAssistant) -> None:
    """An unsupported MAC in a submission is never stored anywhere."""
    _, result = await _run(hass, [_tdp(5), _tdp(8, scheme="TPAP", lv=1)])
    result = await _submit(hass, result, ["aa:bb:cc:dd:ee:05", "aa:bb:cc:dd:ee:08"])

    entry = result["result"]
    assert {s.unique_id for s in entry.subentries.values()} == {"aa:bb:cc:dd:ee:05"}
    assert entry.data["ignored_macs"] == []
