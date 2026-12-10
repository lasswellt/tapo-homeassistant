# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/RESEARCH.md §1.2
"""Device transports. Currently the pure KLAP session crypto (no I/O)."""

from __future__ import annotations

from .errors import DeviceAuthError, DeviceError, DeviceUnreachable, ProtocolError
from .klap import KlapTransport
from .klap_session import (
    KlapSession,
    KlapSessionError,
    auth_hash_v1,
    auth_hash_v2,
    handshake1_hash,
    handshake2_hash,
)

__all__ = [
    "DeviceAuthError",
    "DeviceError",
    "DeviceUnreachable",
    "KlapTransport",
    "ProtocolError",
    "KlapSession",
    "KlapSessionError",
    "auth_hash_v1",
    "auth_hash_v2",
    "handshake1_hash",
    "handshake2_hash",
]
