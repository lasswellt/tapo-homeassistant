# SPDX-License-Identifier: Apache-2.0
# Provenance: original, tests for simulator.py (cross-check with klap_session)
"""Cross-check: the client KlapSession against the independent device simulator."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from dataclasses import dataclass

import aiohttp
import pytest
from tapolink_proto.transport.klap_session import (
    KlapSession,
    auth_hash_v2,
    handshake1_hash,
    handshake2_hash,
)

from .simulator import KlapDeviceSimulator

pytestmark = pytest.mark.usefixtures("socket_enabled")

USER = "user@example.com"
PASSWORD = "hunter2"


def _echo(payload: bytes) -> bytes:
    return b'{"echo":' + payload + b"}"


@dataclass
class Client:
    sim: KlapDeviceSimulator
    http: aiohttp.ClientSession
    local_seed: bytes = b""
    remote_seed: bytes = b""
    session: KlapSession | None = None

    def url(self, path: str) -> str:
        return f"http://{self.sim.host}:{self.sim.port}{path}"

    async def handshake1(self, password: str = PASSWORD) -> bool:
        self.local_seed = os.urandom(16)
        async with self.http.post(
            self.url("/app/handshake1"), data=self.local_seed
        ) as r:
            assert r.status == 200
            body = await r.read()
        self.remote_seed = body[:16]
        auth = auth_hash_v2(USER, password)
        return body[16:] == handshake1_hash(self.local_seed, self.remote_seed, auth)

    async def handshake2(self, password: str = PASSWORD) -> int:
        auth = auth_hash_v2(USER, password)
        digest = handshake2_hash(self.local_seed, self.remote_seed, auth)
        async with self.http.post(self.url("/app/handshake2"), data=digest) as r:
            status = r.status
        if status == 200:
            self.session = KlapSession(self.local_seed, self.remote_seed, auth)
        return status

    async def request(
        self, payload: bytes, *, seq: int | None = None
    ) -> aiohttp.ClientResponse:
        assert self.session is not None
        used, body = self.session.encrypt(payload)
        use = used if seq is None else seq
        return await self.http.post(self.url(f"/app/request?seq={use}"), data=body)

    async def ready(self) -> None:
        assert await self.handshake1()
        assert await self.handshake2() == 200


@pytest.fixture
async def client() -> AsyncIterator[Client]:
    async with (
        KlapDeviceSimulator(USER, PASSWORD, _echo) as sim,
        aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as http,
    ):
        yield Client(sim, http)


async def test_round_trip(client: Client) -> None:
    await client.ready()
    for text in (b'{"method":"get_device_info"}', b'{"method":"second"}'):
        resp = await client.request(text)
        assert resp.status == 200
        assert client.session is not None
        assert client.session.decrypt(await resp.read()) == _echo(text)
    assert client.sim.received == [
        b'{"method":"get_device_info"}',
        b'{"method":"second"}',
    ]
    sim = client.sim
    assert (sim.handshake1_calls, sim.handshake2_calls, sim.request_calls) == (1, 1, 2)


async def test_wrong_password_detected_at_handshake1(client: Client) -> None:
    assert await client.handshake1("other") is False
    assert await client.handshake2("other") == 403
    assert client.sim.received == []


async def test_request_before_handshake2(client: Client) -> None:
    assert await client.handshake1()
    auth = auth_hash_v2(USER, PASSWORD)
    client.session = KlapSession(client.local_seed, client.remote_seed, auth)
    resp = await client.request(b"{}")
    assert resp.status == 403
    assert client.sim.received == []


async def test_replayed_seq(client: Client) -> None:
    await client.ready()
    assert client.session is not None
    seq, body = client.session.encrypt(b"{}")
    url = client.url(f"/app/request?seq={seq}")
    assert (await client.http.post(url, data=body)).status == 200
    assert (await client.http.post(url, data=body)).status == 403
    assert client.sim.received == [b"{}"]


async def test_tampered_signature(client: Client) -> None:
    await client.ready()
    assert client.session is not None
    seq, body = client.session.encrypt(b"{}")
    bad = bytes([body[0] ^ 1]) + body[1:]
    resp = await client.http.post(client.url(f"/app/request?seq={seq}"), data=bad)
    assert resp.status == 403
    assert client.sim.received == []


async def test_expired_session() -> None:
    async with (
        KlapDeviceSimulator(USER, PASSWORD, _echo, session_timeout=0) as sim,
        aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as http,
    ):
        c = Client(sim, http)
        assert await c.handshake1()
        assert await c.handshake2() == 403


async def test_expired_after_handshake(client: Client) -> None:
    await client.ready()
    client.sim.session_timeout = 0
    assert (await client.request(b"{}")).status == 403
    assert client.sim.received == []


async def test_drop_session_forces_rehandshake(client: Client) -> None:
    await client.ready()
    client.sim.drop_session()
    assert (await client.request(b"{}")).status == 403
    await client.ready()
    assert (await client.request(b"{}")).status == 200
    assert client.sim.handshake1_calls == 2
    assert client.sim.handshake2_calls == 2


async def test_unscripted_handler_error_fails_teardown() -> None:
    def boom(_: bytes) -> bytes:
        raise RuntimeError("unscripted")

    with pytest.raises(AssertionError, match="handler raised"):
        async with (
            KlapDeviceSimulator(USER, PASSWORD, boom) as sim,
            aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as http,
        ):
            c = Client(sim, http)
            await c.ready()
            assert (await c.request(b"{}")).status == 500
