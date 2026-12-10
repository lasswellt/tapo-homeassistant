# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/RESEARCH.md §1.2
"""KlapTransport against the in-process device simulator."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
from collections.abc import AsyncIterator, Callable

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from tapolink_proto.transport import (
    DeviceAuthError,
    DeviceUnreachable,
    KlapTransport,
    ProtocolError,
    auth_hash_v2,
)
from tapolink_proto.transport.klap import _parse_set_cookie

from .simulator import KlapDeviceSimulator

pytestmark = pytest.mark.usefixtures("socket_enabled")

USER = "user@example.com"
PASSWORD = "s3cret-pw"


def _echo(payload: bytes) -> bytes:
    return b"re:" + payload


@pytest.fixture
async def http() -> AsyncIterator[aiohttp.ClientSession]:
    async with aiohttp.ClientSession() as session:
        yield session


def _transport(
    sim: KlapDeviceSimulator, http: aiohttp.ClientSession, **kwargs: float
) -> KlapTransport:
    return KlapTransport(
        sim.host,
        sim.port,
        auth_hash_v2(USER, PASSWORD),
        http,
        handshake_delay=0,
        **kwargs,
    )


async def test_round_trip(http: aiohttp.ClientSession) -> None:
    async with KlapDeviceSimulator(USER, PASSWORD, _echo) as sim:
        transport = _transport(sim, http)
        assert await transport.send(b"one") == b"re:one"
        assert await transport.send(b"two") == b"re:two"
        assert sim.handshake1_calls == 1
        assert sim.handshake2_calls == 1


async def test_wrong_credentials(http: aiohttp.ClientSession) -> None:
    async with KlapDeviceSimulator(USER, PASSWORD, _echo) as sim:
        transport = KlapTransport(
            sim.host, sim.port, auth_hash_v2(USER, "wrong"), http, handshake_delay=0
        )
        with pytest.raises(DeviceAuthError):
            await transport.send(b"x")
        assert sim.handshake1_calls == 1
        assert sim.handshake2_calls == 0
        assert sim.request_calls == 0


async def test_dropped_session_rehandshakes_once(
    http: aiohttp.ClientSession,
) -> None:
    async with KlapDeviceSimulator(USER, PASSWORD, _echo) as sim:
        transport = _transport(sim, http)
        await transport.send(b"a")
        sim.drop_session()
        assert await transport.send(b"b") == b"re:b"
        assert sim.handshake1_calls == 2
        assert sim.handshake2_calls == 2


async def test_expired_session_rehandshakes(http: aiohttp.ClientSession) -> None:
    async with KlapDeviceSimulator(USER, PASSWORD, _echo, session_timeout=1) as sim:
        transport = _transport(sim, http, expiry_margin=1)
        await transport.send(b"a")
        assert await transport.send(b"b") == b"re:b"
        assert sim.handshake1_calls == 2


@contextlib.asynccontextmanager
async def _proxy(
    http: aiohttp.ClientSession,
    sim: KlapDeviceSimulator,
    mutate: Callable[[str, int, bytes], tuple[int, bytes]],
    *,
    strip_cookie: bool = False,
) -> AsyncIterator[KlapTransport]:
    """Forward to the simulator, letting `mutate` rewrite (path, status, body)."""
    upstream = f"http://{sim.host}:{sim.port}"

    async def proxy(request: web.Request) -> web.Response:
        async with http.post(
            upstream + request.path_qs,
            data=await request.read(),
            headers={"Cookie": request.headers.get("Cookie", "")},
        ) as resp:
            status, body = mutate(request.path, resp.status, await resp.read())
            headers = {}
            if "Set-Cookie" in resp.headers and not strip_cookie:
                headers["Set-Cookie"] = resp.headers["Set-Cookie"]
            return web.Response(status=status, body=body, headers=headers)

    app = web.Application()
    app.router.add_post("/{tail:.*}", proxy)
    async with TestServer(app, host="127.0.0.1") as server:
        yield KlapTransport(
            "127.0.0.1",
            server.port or 0,
            auth_hash_v2(USER, PASSWORD),
            http,
            handshake_delay=0,
        )


async def test_tampered_response(http: aiohttp.ClientSession) -> None:
    def flip(path: str, status: int, body: bytes) -> tuple[int, bytes]:
        if path == "/app/request" and status == 200:
            return status, body[:-1] + bytes([body[-1] ^ 1])
        return status, body

    async with KlapDeviceSimulator(USER, PASSWORD, _echo) as sim:
        async with _proxy(http, sim, flip) as transport:
            with pytest.raises(ProtocolError):
                await transport.send(b"x")


async def test_session_rejected_after_retry(http: aiohttp.ClientSession) -> None:
    def forbid(path: str, status: int, body: bytes) -> tuple[int, bytes]:
        return (403, b"") if path == "/app/request" else (status, body)

    async with KlapDeviceSimulator(USER, PASSWORD, _echo) as sim:
        async with _proxy(http, sim, forbid) as transport:
            with pytest.raises(ProtocolError):
                await transport.send(b"x")
        assert sim.handshake1_calls == 2


async def test_request_server_error(http: aiohttp.ClientSession) -> None:
    def boom(path: str, status: int, body: bytes) -> tuple[int, bytes]:
        return (500, b"") if path == "/app/request" else (status, body)

    async with KlapDeviceSimulator(USER, PASSWORD, _echo) as sim:
        async with _proxy(http, sim, boom) as transport:
            with pytest.raises(ProtocolError):
                await transport.send(b"x")
        assert sim.handshake1_calls == 1


async def test_handshake1_failures(http: aiohttp.ClientSession) -> None:
    def short(path: str, status: int, body: bytes) -> tuple[int, bytes]:
        return (status, body[:10]) if path == "/app/handshake1" else (status, body)

    async with KlapDeviceSimulator(USER, PASSWORD, _echo) as sim:
        async with _proxy(http, sim, short) as transport:
            with pytest.raises(ProtocolError):
                await transport.handshake()
        async with _proxy(
            http, sim, lambda _p, s, b: (s, b), strip_cookie=True
        ) as transport:
            with pytest.raises(ProtocolError):
                await transport.handshake()


async def test_handshake2_rejected(http: aiohttp.ClientSession) -> None:
    def deny(path: str, status: int, body: bytes) -> tuple[int, bytes]:
        return (403, b"") if path == "/app/handshake2" else (status, body)

    async with KlapDeviceSimulator(USER, PASSWORD, _echo) as sim:
        async with _proxy(http, sim, deny) as transport:
            with pytest.raises(DeviceAuthError):
                await transport.handshake()


def test_parse_set_cookie() -> None:
    assert _parse_set_cookie(["TP_SESSIONID=AB;TIMEOUT=oops"]) == ("AB", 86400.0)
    assert _parse_set_cookie(["TP_SESSIONID=AB;TIMEOUT=30"]) == ("AB", 30.0)
    assert _parse_set_cookie(["other=1"]) is None


async def test_unreachable(http: aiohttp.ClientSession) -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    transport = KlapTransport(
        "127.0.0.1", port, auth_hash_v2(USER, PASSWORD), http, handshake_delay=0
    )
    with pytest.raises(DeviceUnreachable):
        await transport.send(b"x")


async def test_timeout(http: aiohttp.ClientSession) -> None:
    async def silent(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.read()
        writer.close()

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    try:
        port = server.sockets[0].getsockname()[1]
        transport = KlapTransport(
            "127.0.0.1",
            port,
            auth_hash_v2(USER, PASSWORD),
            http,
            timeout=0.2,
            handshake_delay=0,
        )
        with pytest.raises(DeviceUnreachable):
            await transport.send(b"x")
    finally:
        server.close()


async def test_close_keeps_injected_session(http: aiohttp.ClientSession) -> None:
    async with KlapDeviceSimulator(USER, PASSWORD, _echo) as sim:
        transport = _transport(sim, http)
        await transport.send(b"a")
        transport.close()
        assert not http.closed
        assert await transport.send(b"b") == b"re:b"
        assert sim.handshake1_calls == 2


async def test_no_secrets_in_logs(
    http: aiohttp.ClientSession, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="tapolink_proto")
    auth = auth_hash_v2(USER, PASSWORD)
    async with KlapDeviceSimulator(USER, PASSWORD, _echo) as sim:
        transport = _transport(sim, http)
        await transport.send(b"payload-secret")
    text = caplog.text
    assert "KLAP POST" in text
    for secret in (PASSWORD, USER, auth.hex(), "payload-secret", "TP_SESSIONID"):
        assert secret not in text
