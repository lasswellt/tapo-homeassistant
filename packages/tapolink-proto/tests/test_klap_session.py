# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/RESEARCH.md §1.2
from __future__ import annotations

import hashlib

import pytest
from tapolink_proto.transport import (
    KlapSession,
    KlapSessionError,
    auth_hash_v1,
    auth_hash_v2,
    handshake1_hash,
    handshake2_hash,
)

LOCAL = bytes(range(16))
REMOTE = bytes(range(100, 116))
AUTH = hashlib.sha256(b"auth").digest()


def _sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def test_auth_hashes() -> None:
    m = hashlib.md5
    s1 = hashlib.sha1
    assert auth_hash_v1("u", "p") == m(m(b"u").digest() + m(b"p").digest()).digest()
    assert len(auth_hash_v1("u", "p")) == 16
    assert auth_hash_v2("u", "p") == _sha(s1(b"u").digest() + s1(b"p").digest())
    assert len(auth_hash_v2("u", "p")) == 32


def test_handshake_hashes() -> None:
    assert handshake1_hash(LOCAL, REMOTE, AUTH) == _sha(LOCAL + REMOTE + AUTH)
    assert handshake2_hash(LOCAL, REMOTE, AUTH) == _sha(REMOTE + LOCAL + AUTH)


def test_derivation_matches_hashlib() -> None:
    base = LOCAL + REMOTE + AUTH
    iv_full = _sha(b"iv" + base)
    seq0 = int.from_bytes(iv_full[28:], "big", signed=True)
    session = KlapSession(LOCAL, REMOTE, AUTH)
    seq, body = session.encrypt(b'{"method":"get_device_info"}')
    assert seq == seq0 + 1 or (seq0 == 2**31 - 1 and seq == -(2**31))
    ciphertext = body[32:]
    assert len(body[:32]) == 32 and len(ciphertext) % 16 == 0
    assert body[:32] == _sha(
        _sha(b"ldk" + base)[:28] + seq.to_bytes(4, "big", signed=True) + ciphertext
    )
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = _sha(b"lsk" + base)[:16]
    iv = iv_full[:12] + seq.to_bytes(4, "big", signed=True)
    plain = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = plain.update(ciphertext) + plain.finalize()
    assert padded[: -padded[-1]] == b'{"method":"get_device_info"}'


def test_round_trip_and_sequence_advance() -> None:
    session = KlapSession(LOCAL, REMOTE, AUTH)
    first, body1 = session.encrypt(b"one")
    second, body2 = session.encrypt(b"two")
    assert second == first + 1 == session.seq
    assert body1 != body2
    assert session.decrypt(body2) == b"two"
    assert session.decrypt(body1, seq=first) == b"one"


def test_sequence_wraps_int32() -> None:
    session = KlapSession(LOCAL, REMOTE, AUTH)
    session._seq = 2**31 - 1
    seq, body = session.encrypt(b"x")
    assert seq == -(2**31)
    assert session.decrypt(body) == b"x"


def test_tampered_signature_rejected() -> None:
    session = KlapSession(LOCAL, REMOTE, AUTH)
    _, body = session.encrypt(b"payload")
    bad_sig = bytes([body[0] ^ 1]) + body[1:]
    bad_ct = body[:-1] + bytes([body[-1] ^ 1])
    for bad in (bad_sig, bad_ct):
        with pytest.raises(KlapSessionError):
            session.decrypt(bad)


@pytest.mark.parametrize("body", [b"", b"\x00" * 32, b"\x00" * 40])
def test_malformed_body_rejected(body: bytes) -> None:
    with pytest.raises(KlapSessionError):
        KlapSession(LOCAL, REMOTE, AUTH).decrypt(body)
