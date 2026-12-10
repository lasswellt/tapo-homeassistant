# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/ARCHITECTURE.md §5.3 and §6.2
"""Persisted connection profile and local auth material value types."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal

from tapolink_proto.discovery.tdp import TdpInfo
from tapolink_proto.transport.klap_session import auth_hash_v2

PROFILE_VERSION: Final = 1
DEFAULT_BATCH_SIZE: Final = 5
_DEFAULT_HTTP_PORT: Final = 80
_SCHEMES: Final = ("aes", "klap", "tpap")
_SOURCES: Final = ("tdp", "cascade", "cached")


@dataclass(frozen=True, slots=True)
class ConnectionProfile:
    """How to reach one device locally (ARCHITECTURE §5.3)."""

    profile_version: int
    scheme: Literal["aes", "klap", "tpap"]
    port: int
    tls: bool
    login_version: int | None
    tpap: Mapping[str, object] | None
    batch_size: int
    source: Literal["tdp", "cascade", "cached"]

    def to_dict(self) -> dict[str, Any]:
        """Serialise to JSON-compatible data."""
        return {
            "profile_version": self.profile_version,
            "scheme": self.scheme,
            "port": self.port,
            "tls": self.tls,
            "login_version": self.login_version,
            "tpap": dict(self.tpap) if self.tpap is not None else None,
            "batch_size": self.batch_size,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ConnectionProfile:
        """Rebuild from ``to_dict`` output.

        Raises:
            ValueError: unknown profile_version or malformed data.
        """
        try:
            version = data["profile_version"]
            scheme = data["scheme"]
            port = data["port"]
            tls = data["tls"]
            login_version = data["login_version"]
            tpap = data["tpap"]
            batch_size = data["batch_size"]
            source = data["source"]
        except (KeyError, TypeError) as err:
            raise ValueError("malformed connection profile") from err
        if not _is_int(version) or version != PROFILE_VERSION:
            raise ValueError("unsupported profile_version")
        if scheme not in _SCHEMES or source not in _SOURCES:
            raise ValueError("malformed connection profile")
        if not _is_int(port) or not _is_int(batch_size) or not isinstance(tls, bool):
            raise ValueError("malformed connection profile")
        if login_version is not None and not _is_int(login_version):
            raise ValueError("malformed connection profile")
        if tpap is not None and not isinstance(tpap, Mapping):
            raise ValueError("malformed connection profile")
        return cls(
            profile_version=version,
            scheme=scheme,
            port=port,
            tls=tls,
            login_version=login_version,
            tpap=dict(tpap) if tpap is not None else None,
            batch_size=batch_size,
            source=source,
        )


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True, slots=True)
class AuthMaterial:
    """KLAP v2 auth hash for a device (ARCHITECTURE §6.2). Offline-guessable."""

    klap_v2: bytes

    @classmethod
    def from_credentials(cls, username: str, password: str) -> AuthMaterial:
        """Derive from credentials; the username is case-sensitive, as typed."""
        return cls(klap_v2=auth_hash_v2(username, password))

    def to_dict(self) -> dict[str, str]:
        """Serialise with the hash as a hex string."""
        return {"klap_v2": self.klap_v2.hex()}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuthMaterial:
        """Rebuild from ``to_dict`` output.

        Raises:
            ValueError: missing or non-hex data.
        """
        try:
            raw = data["klap_v2"]
            if not isinstance(raw, str):
                raise ValueError("malformed auth material")
            value = bytes.fromhex(raw)
        except (KeyError, TypeError) as err:
            raise ValueError("malformed auth material") from err
        if len(value) != 32:
            raise ValueError("malformed auth material")
        return cls(klap_v2=value)

    def __repr__(self) -> str:
        return "AuthMaterial(klap_v2=<redacted>)"


def profile_from_tdp(info: TdpInfo) -> ConnectionProfile | None:
    """Profile for a KLAP v2 device from its TDP reply; None otherwise."""
    if info.encrypt_type is None or info.encrypt_type.lower() != "klap":
        return None
    if info.login_version != 2 or info.tpap:
        return None
    return ConnectionProfile(
        profile_version=PROFILE_VERSION,
        scheme="klap",
        port=info.http_port or _DEFAULT_HTTP_PORT,
        tls=info.https,
        login_version=2,
        tpap=None,
        batch_size=DEFAULT_BATCH_SIZE,
        source="tdp",
    )
