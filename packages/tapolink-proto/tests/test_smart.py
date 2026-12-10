# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/RESEARCH.md §1.5
"""SmartProtocol over KlapTransport against the device simulator."""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator, Callable

import aiohttp
import pytest
from tapolink_proto.protocol import (
    SessionExpiredError,
    SmartError,
    SmartProtocol,
    UnsupportedMethodError,
)
from tapolink_proto.transport import (
    DeviceAuthError,
    KlapTransport,
    ProtocolError,
    auth_hash_v2,
)

from .simulator import KlapDeviceSimulator

pytestmark = pytest.mark.usefixtures("socket_enabled")

USER = "user@example.com"
PASSWORD = "s3cret-pw"


@pytest.fixture
async def http() -> AsyncIterator[aiohttp.ClientSession]:
    async with aiohttp.ClientSession() as session:
        yield session


class _Script:
    """Records decoded requests and answers with a fixed reply."""

    def __init__(self, reply: bytes | dict[str, object]) -> None:
        self.reply = reply
        self.seen: list[dict[str, object]] = []

    def __call__(self, payload: bytes) -> bytes:
        self.seen.append(json.loads(payload))
        if isinstance(self.reply, bytes):
            return self.reply
        return json.dumps(self.reply).encode()


async def _run(
    http: aiohttp.ClientSession,
    script: Callable[[bytes], bytes],
    call: Callable[[SmartProtocol], object],
) -> object:
    async with KlapDeviceSimulator(USER, PASSWORD, script) as sim:
        transport = KlapTransport(
            sim.host, sim.port, auth_hash_v2(USER, PASSWORD), http, handshake_delay=0
        )
        return await call(SmartProtocol(transport))  # type: ignore[misc]


async def test_result_and_envelope(http: aiohttp.ClientSession) -> None:
    script = _Script({"error_code": 0, "result": {"device_id": "abc"}})
    out = await _run(http, script, lambda p: p.query("get_device_info"))
    assert out == {"device_id": "abc"}
    assert script.seen == [{"method": "get_device_info", "params": None}]


async def test_params_passed_through(http: aiohttp.ClientSession) -> None:
    script = _Script({"error_code": 0, "result": {"x": 1}})
    await _run(http, script, lambda p: p.query("component_nego", {}))
    assert script.seen == [{"method": "component_nego", "params": {}}]


async def test_set_device_info_carries_timing_fields(
    http: aiohttp.ClientSession,
) -> None:
    script = _Script({"error_code": 0})
    before = int(time.time() * 1000)
    out = await _run(http, script, lambda p: p.query("set_device_info", {"k": 1}))
    after = int(time.time() * 1000)
    assert out == {}
    sent = script.seen[0]
    assert sent["method"] == "set_device_info"
    assert sent["params"] == {"k": 1}
    assert sent["terminalUUID"] == "00-00-00-00-00-00"
    stamp = sent["requestTimeMils"]
    assert isinstance(stamp, int)
    assert before <= stamp <= after


@pytest.mark.parametrize("code", [-1501, -2203, -2101])
async def test_auth_codes(http: aiohttp.ClientSession, code: int) -> None:
    script = _Script({"error_code": code})
    with pytest.raises(DeviceAuthError):
        await _run(http, script, lambda p: p.query("get_device_info"))


@pytest.mark.parametrize("code", [-1002, -40106])
async def test_unsupported_codes(http: aiohttp.ClientSession, code: int) -> None:
    script = _Script({"error_code": code})
    with pytest.raises(UnsupportedMethodError) as exc:
        await _run(http, script, lambda p: p.query("nope"))
    assert exc.value.code == code
    assert exc.value.method == "nope"


@pytest.mark.parametrize("code", [9999, -40401])
async def test_session_codes(http: aiohttp.ClientSession, code: int) -> None:
    script = _Script({"error_code": code})
    with pytest.raises(SessionExpiredError):
        await _run(http, script, lambda p: p.query("get_device_info"))


async def test_other_code(http: aiohttp.ClientSession) -> None:
    script = _Script({"error_code": -1008})
    with pytest.raises(SmartError) as exc:
        await _run(http, script, lambda p: p.query("get_device_info"))
    assert type(exc.value) is SmartError
    assert exc.value.code == -1008


@pytest.mark.parametrize(
    "reply",
    [
        b"not json",
        b"[1]",
        b'{"result": {}}',
        b'{"error_code": "0"}',
        b'{"error_code": true}',
        b'{"error_code": 0, "result": [1]}',
    ],
)
async def test_malformed_reply(http: aiohttp.ClientSession, reply: bytes) -> None:
    script = _Script(reply)
    with pytest.raises(ProtocolError):
        await _run(http, script, lambda p: p.query("get_device_info"))


async def test_query_many(http: aiohttp.ClientSession) -> None:
    script = _Script(
        {
            "error_code": 0,
            "result": {
                "responses": [
                    {"error_code": 0, "result": {"a": 1}},
                    {"error_code": 0},
                ]
            },
        }
    )
    out = await _run(
        http,
        script,
        lambda p: p.query_many([("get_device_info", None), ("get_x", {"y": 2})]),
    )
    assert out == [{"a": 1}, {}]
    assert script.seen == [
        {
            "method": "multipleRequest",
            "params": {
                "requests": [
                    {"method": "get_device_info", "params": None},
                    {"method": "get_x", "params": {"y": 2}},
                ]
            },
        }
    ]


async def test_query_many_inner_error(http: aiohttp.ClientSession) -> None:
    script = _Script(
        {"error_code": 0, "result": {"responses": [{"error_code": -40106}]}}
    )
    with pytest.raises(UnsupportedMethodError) as exc:
        await _run(http, script, lambda p: p.query_many([("get_x", None)]))
    assert exc.value.method == "get_x"


@pytest.mark.parametrize("result", [{}, {"responses": "no"}, {"responses": []}])
async def test_query_many_bad_shape(
    http: aiohttp.ClientSession, result: dict[str, object]
) -> None:
    script = _Script({"error_code": 0, "result": result})
    with pytest.raises(ProtocolError):
        await _run(http, script, lambda p: p.query_many([("get_x", None)]))
