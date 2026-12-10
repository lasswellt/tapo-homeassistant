# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/RESEARCH.md §1.2
"""KLAP session crypto (RESEARCH §1.2, §1.2.1). Pure functions, no I/O."""

from __future__ import annotations

import hashlib
import hmac
from typing import Final

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_SIGNATURE_SIZE: Final = 32
_INT32_MOD: Final = 1 << 32


class KlapSessionError(Exception):
    """Raised when a KLAP response fails signature, padding or length checks."""


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def auth_hash_v1(username: str, password: str) -> bytes:
    """md5(md5(username) || md5(password)), 16 bytes."""
    user = hashlib.md5(username.encode()).digest()
    return hashlib.md5(user + hashlib.md5(password.encode()).digest()).digest()


def auth_hash_v2(username: str, password: str) -> bytes:
    """sha256(sha1(username) || sha1(password)), 32 bytes."""
    user = hashlib.sha1(username.encode()).digest()
    return _sha256(user + hashlib.sha1(password.encode()).digest())


def handshake1_hash(local_seed: bytes, remote_seed: bytes, auth_hash: bytes) -> bytes:
    """Hash the device returns after its seed: sha256(local || remote || auth)."""
    return _sha256(local_seed + remote_seed + auth_hash)


def handshake2_hash(local_seed: bytes, remote_seed: bytes, auth_hash: bytes) -> bytes:
    """Handshake2 body: sha256(remote || local || auth)."""
    return _sha256(remote_seed + local_seed + auth_hash)


def _to_int32(value: int) -> int:
    value %= _INT32_MOD
    return value - _INT32_MOD if value >= 1 << 31 else value


class KlapSession:
    """Keys, IV and sequence state for one KLAP session."""

    __slots__ = ("_iv_prefix", "_key", "_seq", "_sig_key")

    def __init__(self, local_seed: bytes, remote_seed: bytes, auth_hash: bytes) -> None:
        base = local_seed + remote_seed + auth_hash
        iv_full = _sha256(b"iv" + base)
        self._key = _sha256(b"lsk" + base)[:16]
        self._iv_prefix = iv_full[:12]
        self._sig_key = _sha256(b"ldk" + base)[:28]
        self._seq = int.from_bytes(iv_full[28:], "big", signed=True)

    @property
    def seq(self) -> int:
        """Sequence number of the most recent request."""
        return self._seq

    def _iv(self, seq: int) -> bytes:
        return self._iv_prefix + seq.to_bytes(4, "big", signed=True)

    def _signature(self, seq: int, ciphertext: bytes) -> bytes:
        return _sha256(self._sig_key + seq.to_bytes(4, "big", signed=True) + ciphertext)

    def encrypt(self, payload: bytes) -> tuple[int, bytes]:
        """Advance the sequence and return (seq, signature || ciphertext)."""
        self._seq = _to_int32(self._seq + 1)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(payload) + padder.finalize()
        cbc = modes.CBC(self._iv(self._seq))
        encryptor = Cipher(algorithms.AES(self._key), cbc).encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
        return self._seq, self._signature(self._seq, ciphertext) + ciphertext

    def decrypt(self, body: bytes, seq: int | None = None) -> bytes:
        """Verify and decrypt a response to request `seq` (default: the latest)."""
        use_seq = self._seq if seq is None else seq
        signature, ciphertext = body[:_SIGNATURE_SIZE], body[_SIGNATURE_SIZE:]
        if len(body) <= _SIGNATURE_SIZE or len(ciphertext) % 16:
            raise KlapSessionError("malformed KLAP body")
        if not hmac.compare_digest(signature, self._signature(use_seq, ciphertext)):
            raise KlapSessionError("KLAP signature mismatch")
        cbc = modes.CBC(self._iv(use_seq))
        decryptor = Cipher(algorithms.AES(self._key), cbc).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        try:
            return unpadder.update(padded) + unpadder.finalize()
        except ValueError as err:
            raise KlapSessionError("invalid KLAP padding") from err
