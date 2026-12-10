# SPDX-License-Identifier: Apache-2.0
# Provenance: original (docs/plans/tapolink-s310d/plan.md)
"""Config flow: account email and password, subnets, local sweep, password check."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Any

import probatio as vol
from homeassistant.components import network
from homeassistant.config_entries import (
    ConfigFlow,
    ConfigFlowResult,
    ConfigSubentryData,
)
from homeassistant.const import CONF_PASSWORD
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


class TapolinkConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle the tapolink account flow."""

    VERSION = 1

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
            query = await self.hass.async_add_executor_job(build_query)
            infos = await async_sweep(self._networks, query=query)
            owned = [i for i in infos if i.ip and i.owned_by(self._email)]
            self._found = [_Found(i, profile_from_tdp(i)) for i in owned]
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
            assert found.profile is not None  # noqa: S101
            model = found.info.device_model or "Tapo device"
            subentries.append(
                ConfigSubentryData(
                    data={
                        CONF_MODEL: model,
                        CONF_HOST: found.info.ip,
                        CONF_HOST_OVERRIDE: None,
                        CONF_PROFILE: found.profile.to_dict(),
                    },
                    subentry_type=SUBENTRY_TYPE_DEVICE,
                    title=model,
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
