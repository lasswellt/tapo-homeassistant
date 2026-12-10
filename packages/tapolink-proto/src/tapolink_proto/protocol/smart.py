# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/RESEARCH.md §1.5
"""SMART request layer: JSON envelope, response envelope, error_code classes."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Mapping, Sequence
from typing import Final, Protocol

from tapolink_proto.transport.errors import DeviceAuthError, DeviceError, ProtocolError

_LOGGER = logging.getLogger(__name__)

# RESEARCH §1.5 error_code classes.
_AUTH_CODES: Final = frozenset({-1501, -2203, -2101})
_SESSION_CODES: Final = frozenset({9999, -40401})
_UNSUPPORTED_CODES: Final = frozenset({-1002, -40106})
# State-changing methods that carry requestTimeMils and terminalUUID (§1.5).
_TIMED_METHODS: Final = frozenset({"set_device_info"})
_TERMINAL_UUID: Final = "00-00-00-00-00-00"
_MULTIPLE: Final = "multipleRequest"


class SmartTransport(Protocol):
    """Anything that carries one request payload and returns the reply."""

    async def send(self, payload: bytes) -> bytes: ...


class SmartError(DeviceError):
    """The device answered with a non-zero error_code."""

    def __init__(self, code: int, method: str) -> None:
        super().__init__(f"{method}: error_code {code}")
        self.code = code
        self.method = method


class UnsupportedMethodError(SmartError):
    """The device does not implement the requested method."""


class SessionExpiredError(SmartError):
    """The transport session expired; a re-handshake may succeed."""


def _check(code: int, method: str) -> None:
    if code == 0:
        return
    if code in _AUTH_CODES:
        raise DeviceAuthError(f"{method}: error_code {code}")
    if code in _UNSUPPORTED_CODES:
        raise UnsupportedMethodError(code, method)
    if code in _SESSION_CODES:
        raise SessionExpiredError(code, method)
    raise SmartError(code, method)


def _unpack(entry: object, method: str) -> dict[str, object]:
    """Validate one response envelope and return its result object."""
    if not isinstance(entry, dict):
        raise ProtocolError(f"{method}: reply is not a JSON object")
    code = entry.get("error_code")
    if not isinstance(code, int) or isinstance(code, bool):
        raise ProtocolError(f"{method}: reply lacks an integer error_code")
    _check(code, method)
    result = entry.get("result")
    if result is None:
        return {}
    if not isinstance(result, dict):
        raise ProtocolError(f"{method}: result is not a JSON object")
    return result


def _request(method: str, params: Mapping[str, object] | None) -> dict[str, object]:
    return {"method": method, "params": None if params is None else dict(params)}


class SmartProtocol:
    """Sends SMART requests over an already-authenticated transport. No retries."""

    def __init__(self, transport: SmartTransport) -> None:
        self._transport = transport

    async def _exchange(self, envelope: dict[str, object], method: str) -> object:
        _LOGGER.debug("smart request %s", method)
        raw = await self._transport.send(json.dumps(envelope).encode())
        try:
            return json.loads(raw)
        except ValueError as err:
            raise ProtocolError(f"{method}: reply is not valid JSON") from err

    async def query(
        self, method: str, params: Mapping[str, object] | None = None
    ) -> dict[str, object]:
        """Run one method and return its `result` object ({} when absent).

        Raises DeviceAuthError, SmartError (and subclasses) or ProtocolError.
        """
        envelope = _request(method, params)
        if method in _TIMED_METHODS:
            envelope["requestTimeMils"] = int(time.time() * 1000)
            envelope["terminalUUID"] = _TERMINAL_UUID
        return _unpack(await self._exchange(envelope, method), method)

    async def query_many(
        self, requests: Sequence[tuple[str, Mapping[str, object] | None]]
    ) -> list[dict[str, object]]:
        """Run several methods in one multipleRequest; results keep request order."""
        envelope = _request(
            _MULTIPLE, {"requests": [_request(m, p) for m, p in requests]}
        )
        result = _unpack(await self._exchange(envelope, _MULTIPLE), _MULTIPLE)
        responses = result.get("responses")
        if not isinstance(responses, list) or len(responses) != len(requests):
            raise ProtocolError(f"{_MULTIPLE}: responses do not match the requests")
        return [
            _unpack(entry, method)
            for entry, (method, _) in zip(responses, requests, strict=True)
        ]
