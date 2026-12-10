# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/RESEARCH.md §1.2 and §1.2.1
"""Device side of KLAP v2 for library tests.

Crypto is computed here with hashlib and cryptography directly and never imports
the client's session crypto module, so a client mistake is not mirrored silently.
Decrypted request payloads go to a handler callback supplied by the test.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from types import TracebackType
from typing import Self

from aiohttp import web
from aiohttp.test_utils import TestServer
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

COOKIE_NAME = "TP_SESSIONID"


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


@dataclass(slots=True)
class _Session:
    local_seed: bytes
    remote_seed: bytes
    created: float
    authenticated: bool = False
    seen_seqs: set[int] = field(default_factory=set)


class KlapDeviceSimulator:
    """aiohttp server answering /app/handshake1, /app/handshake2, /app/request."""

    def __init__(
        self,
        username: str,
        password: str,
        handler: Callable[[bytes], bytes],
        *,
        session_timeout: float = 86400.0,
    ) -> None:
        user = hashlib.sha1(username.encode()).digest()
        self._auth_hash = _sha256(user + hashlib.sha1(password.encode()).digest())
        self._handler = handler
        self.session_timeout = session_timeout
        self.handshake1_calls = 0
        self.handshake2_calls = 0
        self.request_calls = 0
        self.received: list[bytes] = []
        self.handler_errors: list[Exception] = []
        self._sessions: dict[str, _Session] = {}
        app = web.Application()
        app.router.add_post("/app/handshake1", self._handshake1)
        app.router.add_post("/app/handshake2", self._handshake2)
        app.router.add_post("/app/request", self._request)
        self._server = TestServer(app, host="127.0.0.1")

    @property
    def host(self) -> str:
        return "127.0.0.1"

    @property
    def port(self) -> int:
        return self._server.port or 0

    def drop_session(self) -> None:
        """Forget every session so the next request gets 403."""
        self._sessions.clear()

    async def __aenter__(self) -> Self:
        await self._server.start_server()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self._server.close()
        if exc_type is None and self.handler_errors:
            raise AssertionError(f"handler raised: {self.handler_errors!r}")

    def _session(self, request: web.Request) -> _Session | None:
        cookie = request.cookies.get(COOKIE_NAME)
        session = self._sessions.get(cookie) if cookie else None
        if session is None:
            return None
        if time.monotonic() - session.created >= self.session_timeout:
            del self._sessions[cookie or ""]
            return None
        return session

    async def _handshake1(self, request: web.Request) -> web.Response:
        self.handshake1_calls += 1
        local_seed = await request.read()
        if len(local_seed) != 16:
            return web.Response(status=400)
        remote_seed = os.urandom(16)
        sid = os.urandom(8).hex().upper()
        self._sessions[sid] = _Session(local_seed, remote_seed, time.monotonic())
        body = remote_seed + _sha256(local_seed + remote_seed + self._auth_hash)
        response = web.Response(body=body)
        response.headers["Set-Cookie"] = (
            f"{COOKIE_NAME}={sid};TIMEOUT={int(self.session_timeout)}"
        )
        return response

    async def _handshake2(self, request: web.Request) -> web.Response:
        self.handshake2_calls += 1
        session = self._session(request)
        if session is None:
            return web.Response(status=403)
        expected = _sha256(session.remote_seed + session.local_seed + self._auth_hash)
        if not hmac.compare_digest(await request.read(), expected):
            return web.Response(status=403)
        session.authenticated = True
        return web.Response()

    async def _request(self, request: web.Request) -> web.Response:
        self.request_calls += 1
        session = self._session(request)
        if session is None or not session.authenticated:
            return web.Response(status=403)
        try:
            seq = int(request.query["seq"])
            seq_bytes = seq.to_bytes(4, "big", signed=True)
        except (KeyError, ValueError, OverflowError):
            return web.Response(status=403)
        if seq in session.seen_seqs:
            return web.Response(status=403)
        base = session.local_seed + session.remote_seed + self._auth_hash
        key = _sha256(b"lsk" + base)[:16]
        iv_full = _sha256(b"iv" + base)
        iv = iv_full[:12] + seq_bytes
        sig_key = _sha256(b"ldk" + base)[:28]
        body = await request.read()
        signature, ciphertext = body[:32], body[32:]
        if len(ciphertext) == 0 or len(ciphertext) % 16:
            return web.Response(status=403)
        if not hmac.compare_digest(
            signature, _sha256(sig_key + seq_bytes + ciphertext)
        ):
            return web.Response(status=403)
        session.seen_seqs.add(seq)
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        try:
            padded = decryptor.update(ciphertext) + decryptor.finalize()
            plaintext = unpadder.update(padded) + unpadder.finalize()
        except ValueError:
            return web.Response(status=403)
        self.received.append(plaintext)
        try:
            reply = self._handler(plaintext)
        except Exception as err:
            self.handler_errors.append(err)
            return web.Response(status=500)
        padder = padding.PKCS7(128).padder()
        encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        out = encryptor.update(padder.update(reply) + padder.finalize())
        out += encryptor.finalize()
        return web.Response(body=_sha256(sig_key + seq_bytes + out) + out)
