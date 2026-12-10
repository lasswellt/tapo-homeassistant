# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/RESEARCH.md §1.2
"""KLAP (login_version 2) transport over a caller-supplied aiohttp session."""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
import time
from typing import Final

import aiohttp

from .errors import DeviceAuthError, DeviceUnreachable, ProtocolError
from .klap_session import (
    KlapSession,
    KlapSessionError,
    handshake1_hash,
    handshake2_hash,
)

_LOGGER = logging.getLogger(__name__)

_COOKIE_NAME: Final = "TP_SESSIONID"
_SEED_SIZE: Final = 16
_HASH_SIZE: Final = 32
_DEFAULT_TIMEOUT: Final = 10.0
_DEFAULT_HANDSHAKE_DELAY: Final = 0.3
_DEFAULT_EXPIRY_MARGIN: Final = 20.0
_DEFAULT_SESSION_LIFETIME: Final = 86400.0


def _parse_set_cookie(headers: list[str]) -> tuple[str, float] | None:
    """Return (session id, lifetime seconds) from Set-Cookie headers."""
    for header in headers:
        sid: str | None = None
        lifetime = _DEFAULT_SESSION_LIFETIME
        for part in header.split(";"):
            name, _, value = part.strip().partition("=")
            if name == _COOKIE_NAME:
                sid = value
            elif name.upper() == "TIMEOUT":
                try:
                    lifetime = float(value)
                except ValueError:
                    pass
        if sid:
            return sid, lifetime
    return None


class KlapTransport:
    """KLAP v2 client for one device. Never closes the injected session."""

    def __init__(
        self,
        host: str,
        port: int,
        auth_hash: bytes,
        session: aiohttp.ClientSession,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        handshake_delay: float = _DEFAULT_HANDSHAKE_DELAY,
        expiry_margin: float = _DEFAULT_EXPIRY_MARGIN,
    ) -> None:
        self._base = f"http://{host}:{port}/app"
        self._auth_hash = auth_hash
        self._http = session
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        self._handshake_delay = handshake_delay
        self._expiry_margin = expiry_margin
        self._klap: KlapSession | None = None
        self._cookie: str | None = None
        self._expires_at = 0.0

    async def _post(
        self,
        path: str,
        data: bytes,
        *,
        cookie: str | None = None,
        params: dict[str, str] | None = None,
    ) -> tuple[int, bytes, list[str]]:
        headers = {"Cookie": f"{_COOKIE_NAME}={cookie}"} if cookie else None
        try:
            async with self._http.post(
                f"{self._base}/{path}",
                data=data,
                params=params,
                headers=headers,
                timeout=self._timeout,
            ) as resp:
                body = await resp.read()
                set_cookies = resp.headers.getall("Set-Cookie", [])
                _LOGGER.debug("KLAP POST %s -> %s", path, resp.status)
                return resp.status, body, list(set_cookies)
        except (aiohttp.ClientError, TimeoutError) as err:
            raise DeviceUnreachable(
                f"KLAP {path} failed: {type(err).__name__}"
            ) from err

    async def handshake(self) -> None:
        """Run handshake1 and handshake2 against the single auth hash given."""
        self._klap = None
        self._cookie = None
        local_seed = os.urandom(_SEED_SIZE)
        status, body, set_cookies = await self._post("handshake1", local_seed)
        if status != 200 or len(body) != _SEED_SIZE + _HASH_SIZE:
            raise ProtocolError(f"KLAP handshake1 rejected (status {status})")
        parsed = _parse_set_cookie(set_cookies)
        if parsed is None:
            raise ProtocolError("KLAP handshake1 returned no session cookie")
        cookie, lifetime = parsed
        remote_seed, server_hash = body[:_SEED_SIZE], body[_SEED_SIZE:]
        expected = handshake1_hash(local_seed, remote_seed, self._auth_hash)
        if not hmac.compare_digest(server_hash, expected):
            raise DeviceAuthError("device did not accept the supplied credentials")
        status, _, _ = await self._post(
            "handshake2",
            handshake2_hash(local_seed, remote_seed, self._auth_hash),
            cookie=cookie,
        )
        if status != 200:
            raise DeviceAuthError(f"KLAP handshake2 rejected (status {status})")
        await asyncio.sleep(self._handshake_delay)
        self._klap = KlapSession(local_seed, remote_seed, self._auth_hash)
        self._cookie = cookie
        self._expires_at = time.monotonic() + lifetime - self._expiry_margin

    def _expired(self) -> bool:
        return self._klap is None or time.monotonic() >= self._expires_at

    async def _request(self, payload: bytes) -> bytes | None:
        """One request; None means the device answered 403."""
        if self._klap is None:
            raise ProtocolError("no KLAP session")
        seq, body = self._klap.encrypt(payload)
        status, response, _ = await self._post(
            "request", body, cookie=self._cookie, params={"seq": str(seq)}
        )
        if status == 403:
            return None
        if status != 200:
            raise ProtocolError(f"KLAP request failed (status {status})")
        try:
            return self._klap.decrypt(response, seq)
        except KlapSessionError as err:
            raise ProtocolError(str(err)) from err

    async def send(self, payload: bytes) -> bytes:
        """Send one encrypted request and return the decrypted reply."""
        if self._expired():
            await self.handshake()
        reply = await self._request(payload)
        if reply is None:
            await self.handshake()
            reply = await self._request(payload)
            if reply is None:
                raise ProtocolError("KLAP session rejected after re-handshake")
        return reply

    def close(self) -> None:
        """Drop session state. The injected aiohttp session stays open."""
        self._klap = None
        self._cookie = None
