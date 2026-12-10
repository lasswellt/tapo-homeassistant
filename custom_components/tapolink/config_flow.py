# SPDX-License-Identifier: Apache-2.0
# Provenance: original (docs/plans/tapolink-s310d/plan.md)
"""Config flow: account email and password, subnets, local sweep, password check."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from dataclasses import dataclass
from typing import Any

import probatio as vol
from homeassistant.components import network
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigEntryState,
    ConfigFlow,
    ConfigFlowResult,
    ConfigSubentryData,
    ConfigSubentryFlow,
    SubentryFlowResult,
)
from homeassistant.const import CONF_PASSWORD
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.device_registry import format_mac
from homeassistant.helpers.selector import (
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)
from tapolink_proto.discovery import (
    SweepRangeError,
    TdpInfo,
    async_sweep,
    build_query,
    network_of,
    parse_networks,
)
from tapolink_proto.profile import AuthMaterial, ConnectionProfile, profile_from_tdp
from tapolink_proto.transport import (
    DeviceAuthError,
    DeviceUnreachable,
    KlapTransport,
    ProtocolError,
)

from .const import (
    CONF_AUTH_MATERIAL,
    CONF_HOST,
    CONF_HOST_OVERRIDE,
    CONF_IGNORED_MACS,
    CONF_LOCAL_USERNAME,
    CONF_MODEL,
    CONF_PROFILE,
    CONF_SUBNETS,
    CONF_USERNAME,
    DOMAIN,
    LOGGER,
    SUBENTRY_TYPE_DEVICE,
)

CONF_DEVICES = "devices"
CONF_DEVICE = "device"
TPLINK_DOMAIN = "tplink"
MAX_PASSWORD_REJECTIONS = 2


@dataclass(frozen=True, slots=True)
class _Found:
    """An owned device from the sweep; `profile` is set when it is KLAP-ready."""

    info: TdpInfo
    profile: ConnectionProfile | None

    @property
    def label(self) -> str:
        return f"{self.info.device_model or 'Tapo device'} at {self.info.ip}"


async def _sweep_owned(
    hass: HomeAssistant, networks: list[str], email: str
) -> list[_Found]:
    """Sweep `networks` and return the devices owned by `email`."""
    query = await hass.async_add_executor_job(build_query)
    infos = await async_sweep(networks, query=query)
    return [_Found(i, profile_from_tdp(i)) for i in infos if i.ip and i.owned_by(email)]


def _device_subentry_data(found: _Found) -> dict[str, Any]:
    """Return the data of a device subentry for a KLAP-ready device."""
    assert found.profile is not None  # noqa: S101
    return {
        CONF_MODEL: found.info.device_model or "Tapo device",
        CONF_HOST: found.info.ip,
        CONF_HOST_OVERRIDE: None,
        CONF_PROFILE: found.profile.to_dict(),
    }


def _valid_host(value: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return (
        addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_unspecified
    )


class TapolinkConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle the tapolink account flow."""

    VERSION = 1

    @classmethod
    @callback
    def async_get_supported_subentry_types(
        cls, config_entry: ConfigEntry
    ) -> dict[str, type[ConfigSubentryFlow]]:
        """Return the subentry flows of this integration."""
        return {SUBENTRY_TYPE_DEVICE: DeviceSubentryFlow}

    def __init__(self) -> None:
        """Initialise per-flow state; the password is dropped after the check."""
        self._email = ""
        self._password = ""
        self._subnets_text = ""
        self._networks: list[str] = []
        self._task: asyncio.Task[None] | None = None
        self._error: str | None = None
        self._abort: str | None = None
        self._found: list[_Found] = []
        self._auth: AuthMaterial | None = None

    async def _prefill_subnets(self) -> str:
        found: list[str] = []
        for adapter in await network.async_get_adapters(self.hass):
            if not adapter["enabled"]:
                continue
            for ip4 in adapter["ipv4"]:
                try:
                    net = network_of(ip4["address"])
                except SweepRangeError:
                    continue
                usable = net.is_private and not net.is_loopback
                if usable and not net.is_link_local and str(net) not in found:
                    found.append(str(net))
        return ", ".join(found)

    def _user_form(self, errors: dict[str, str]) -> ConfigFlowResult:
        subnets_key = (
            vol.Required(CONF_SUBNETS, default=self._subnets_text)
            if self._subnets_text
            else vol.Required(CONF_SUBNETS)
        )
        schema = vol.Schema(
            {
                vol.Required(CONF_USERNAME, default=self._email): TextSelector(
                    TextSelectorConfig(type=TextSelectorType.EMAIL)
                ),
                vol.Required(CONF_PASSWORD): TextSelector(
                    TextSelectorConfig(type=TextSelectorType.PASSWORD)
                ),
                subnets_key: TextSelector(TextSelectorConfig()),
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the account email, password and the subnets to search."""
        # A finished progress step hands its own earlier input on here.
        if self._error is not None:
            error, self._error = self._error, None
            return self._user_form({"base": error})
        if user_input is None:
            self._subnets_text = await self._prefill_subnets()
            return self._user_form({})
        self._email = str(user_input[CONF_USERNAME]).strip()
        self._subnets_text = str(user_input[CONF_SUBNETS]).strip()
        try:
            networks = parse_networks(
                v for v in re.split(r"[,\s]+", self._subnets_text) if v
            )
        except SweepRangeError:
            networks = ()
        if not networks:
            return self._user_form({CONF_SUBNETS: "invalid_subnets"})
        await self.async_set_unique_id(self._email.lower())
        self._abort_if_unique_id_configured(reload_on_update=False)
        self._password = user_input[CONF_PASSWORD]
        self._networks = [str(n) for n in networks]
        return await self.async_step_sweep()

    async def _sweep_and_check(self) -> None:
        """Sweep, keep owned devices, check the password on KLAP-ready ones."""
        try:
            self._found = await _sweep_owned(self.hass, self._networks, self._email)
            if not self._found:
                self._error = "no_devices_found"
                return
            ready = [f for f in self._found if f.profile is not None]
            if not ready:
                self._abort = "no_supported_devices"
                return
            await self._check_password(ready)
        finally:
            self._password = ""

    async def _check_password(self, ready: list[_Found]) -> None:
        auth = AuthMaterial.from_credentials(self._email, self._password)
        session = async_get_clientsession(self.hass, verify_ssl=False)
        rejections = 0
        for found in ready:
            assert found.profile is not None and found.info.ip is not None  # noqa: S101
            transport = KlapTransport(
                found.info.ip, found.profile.port, auth.klap_v2, session
            )
            try:
                await transport.handshake()
            except DeviceAuthError:
                rejections += 1
                if rejections >= MAX_PASSWORD_REJECTIONS:
                    break
            except (DeviceUnreachable, ProtocolError):
                LOGGER.debug("Password check could not reach a device")
            else:
                self._auth = auth
                return
        self._error = "invalid_auth" if rejections else "cannot_connect"

    async def async_step_sweep(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Run the sweep and password check as a progress step."""
        if self._task is None:
            self._task = self.hass.async_create_task(self._sweep_and_check())
        if not self._task.done():
            return self.async_show_progress(
                step_id="sweep", progress_action="sweep", progress_task=self._task
            )
        task, self._task = self._task, None
        if task.exception() is not None:
            LOGGER.debug("Sweep failed: %s", type(task.exception()).__name__)
            self._error = "sweep_failed"
        if self._abort is not None:
            return self.async_show_progress_done(next_step_id="unsupported")
        if self._error is not None:
            return self.async_show_progress_done(next_step_id="user")
        return self.async_show_progress_done(next_step_id="pick_devices")

    async def async_step_unsupported(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Abort: owned devices were found but none can check the password."""
        return self.async_abort(reason=self._abort or "no_supported_devices")

    def _tplink_macs(self) -> set[str]:
        """Return the MACs that core `tplink` entries already use as unique ID."""
        return {
            format_mac(entry.unique_id)
            for entry in self.hass.config_entries.async_entries(TPLINK_DOMAIN)
            if entry.unique_id
        }

    async def async_step_pick_devices(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Choose devices, then create the account entry with device subentries.

        Supported devices become device subentries when ticked; supported devices
        that are not ticked are stored in `ignored_macs` so they are not re-added.
        """
        supported = {f.info.mac: f for f in self._found if f.profile is not None}
        # A finished progress step hands its own earlier input on here.
        if user_input is not None and CONF_DEVICES in user_input:
            ticked = {str(m) for m in user_input[CONF_DEVICES]} & supported.keys()
            return self._create_account(supported, ticked)

        in_tplink = self._tplink_macs()
        options: list[SelectOptionDict] = []
        default: list[str] = []
        for found in self._found:
            mac = found.info.mac
            if found.profile is None:
                suffix = " - not supported yet"
            elif mac in in_tplink:
                suffix = " - already in TP-Link Smart Home"
            else:
                suffix = ""
                default.append(mac)
            options.append(SelectOptionDict(value=mac, label=found.label + suffix))
        return self.async_show_form(
            step_id="pick_devices",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_DEVICES, default=default): SelectSelector(
                        SelectSelectorConfig(
                            options=options,
                            multiple=True,
                            mode=SelectSelectorMode.LIST,
                        )
                    )
                }
            ),
        )

    def _create_account(
        self, supported: dict[str, _Found], ticked: set[str]
    ) -> ConfigFlowResult:
        assert self._auth is not None  # noqa: S101 - set by the password check
        subentries: list[ConfigSubentryData] = []
        for mac, found in supported.items():
            if mac not in ticked:
                continue
            data = _device_subentry_data(found)
            subentries.append(
                ConfigSubentryData(
                    data=data,
                    subentry_type=SUBENTRY_TYPE_DEVICE,
                    title=data[CONF_MODEL],
                    unique_id=mac,
                )
            )
        return self.async_create_entry(
            title=self._email,
            data={
                CONF_USERNAME: self._email.lower(),
                CONF_LOCAL_USERNAME: self._email,
                CONF_AUTH_MATERIAL: self._auth.to_dict(),
                CONF_SUBNETS: list(self._networks),
                CONF_IGNORED_MACS: sorted(set(supported) - ticked),
            },
            subentries=subentries,
        )


class DeviceSubentryFlow(ConfigSubentryFlow):
    """Add a device that is not a subentry yet, or set a fixed host for one."""

    def __init__(self) -> None:
        """Initialise per-flow state."""
        self._candidates: dict[str, _Found] = {}

    def _device_form(self, errors: dict[str, str]) -> SubentryFlowResult:
        options = [
            SelectOptionDict(value=mac, label=found.label)
            for mac, found in self._candidates.items()
        ]
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_DEVICE): SelectSelector(
                        SelectSelectorConfig(
                            options=options, mode=SelectSelectorMode.LIST
                        )
                    )
                }
            ),
            errors=errors,
        )

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> SubentryFlowResult:
        """Sweep again and let the user pick one owned device to add."""
        entry = self._get_entry()
        if entry.state is not ConfigEntryState.LOADED:
            return self.async_abort(reason="entry_not_loaded")
        known = {sub.unique_id for sub in entry.subentries.values()}
        if user_input is None:
            found = await _sweep_owned(
                self.hass, list(entry.data[CONF_SUBNETS]), entry.data[CONF_USERNAME]
            )
            self._candidates = {
                f.info.mac: f
                for f in found
                if f.profile is not None and f.info.mac not in known
            }
            if not self._candidates:
                return self.async_abort(reason="no_devices_to_add")
            return self._device_form({})

        mac = str(user_input[CONF_DEVICE])
        if mac in known:
            return self.async_abort(reason="already_configured")
        found_device = self._candidates[mac]
        assert found_device.profile is not None and found_device.info.ip is not None  # noqa: S101
        auth = entry.runtime_data.auth_material
        transport = KlapTransport(
            found_device.info.ip,
            found_device.profile.port,
            auth.klap_v2,
            entry.runtime_data.session,
        )
        try:
            await transport.handshake()
        except DeviceAuthError:
            return self._device_form({"base": "device_auth_failed"})
        except (DeviceUnreachable, ProtocolError):
            return self._device_form({"base": "cannot_connect"})

        data = _device_subentry_data(found_device)
        self.hass.config_entries.async_update_entry(
            entry,
            data={
                **entry.data,
                CONF_IGNORED_MACS: [
                    m for m in entry.data[CONF_IGNORED_MACS] if m != mac
                ],
            },
        )
        return self.async_create_entry(title=data[CONF_MODEL], data=data, unique_id=mac)

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> SubentryFlowResult:
        """Set or clear a fixed host that is used instead of the swept address."""
        entry = self._get_entry()
        subentry = self._get_reconfigure_subentry()
        errors: dict[str, str] = {}
        if user_input is not None:
            value = str(user_input.get(CONF_HOST_OVERRIDE) or "").strip()
            if not value or _valid_host(value):
                return self.async_update_and_abort(
                    entry,
                    subentry,
                    data_updates={CONF_HOST_OVERRIDE: value or None},
                )
            errors[CONF_HOST_OVERRIDE] = "invalid_host"
        return self.async_show_form(
            step_id="reconfigure",
            data_schema=vol.Schema(
                {
                    vol.Optional(
                        CONF_HOST_OVERRIDE,
                        description={
                            "suggested_value": subentry.data.get(CONF_HOST_OVERRIDE)
                        },
                    ): TextSelector(TextSelectorConfig())
                }
            ),
            errors=errors,
        )
