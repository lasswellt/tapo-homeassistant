# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/ARCHITECTURE.md §5.3 and §6.2
"""Tests for ConnectionProfile, AuthMaterial and profile_from_tdp."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest
from tapolink_proto.discovery.tdp import TdpInfo
from tapolink_proto.profile import (
    AuthMaterial,
    ConnectionProfile,
    profile_from_tdp,
)
from tapolink_proto.transport.klap_session import auth_hash_v2


def _info(**over: Any) -> TdpInfo:
    base: dict[str, Any] = {
        "device_id": "ABC",
        "owner": "OWN",
        "mac": "aa:bb:cc:dd:ee:ff",
        "ip": "192.168.1.5",
        "device_type": "SMART.TAPOPLUG",
        "device_model": "P110",
        "encrypt_type": "KLAP",
        "login_version": 2,
        "http_port": 80,
        "https": False,
        "tpap": None,
    }
    base.update(over)
    return TdpInfo(**base)


def test_profile_round_trip() -> None:
    profile = profile_from_tdp(_info())
    assert profile is not None
    assert ConnectionProfile.from_dict(profile.to_dict()) == profile


def test_profile_round_trip_with_tpap_mapping() -> None:
    profile = ConnectionProfile(1, "klap", 80, False, 2, {"a": 1}, 5, "cached")
    assert ConnectionProfile.from_dict(profile.to_dict()) == profile


def _good() -> dict[str, Any]:
    profile = profile_from_tdp(_info())
    assert profile is not None
    return profile.to_dict()


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("profile_version", 2),
        ("profile_version", True),
        ("scheme", "xor"),
        ("source", "other"),
        ("port", "80"),
        ("port", True),
        ("tls", 1),
        ("batch_size", None),
        ("login_version", "2"),
        ("tpap", [1]),
    ],
)
def test_from_dict_rejects_bad_values(key: str, value: object) -> None:
    data = _good()
    data[key] = value
    with pytest.raises(ValueError):
        ConnectionProfile.from_dict(data)


def test_from_dict_rejects_missing_key() -> None:
    data = _good()
    del data["port"]
    with pytest.raises(ValueError):
        ConnectionProfile.from_dict(data)


def test_from_dict_rejects_non_mapping() -> None:
    with pytest.raises(ValueError):
        ConnectionProfile.from_dict(None)  # type: ignore[arg-type]


def test_profile_frozen() -> None:
    profile = profile_from_tdp(_info())
    assert profile is not None
    with pytest.raises(dataclasses.FrozenInstanceError):
        profile.port = 1  # type: ignore[misc]


def test_auth_hash_matches_and_round_trips() -> None:
    auth = AuthMaterial.from_credentials("User@Example.com", "pw")
    assert auth.klap_v2 == auth_hash_v2("User@Example.com", "pw")
    assert auth.klap_v2 != auth_hash_v2("user@example.com", "pw")
    assert AuthMaterial.from_dict(auth.to_dict()) == auth
    assert auth.to_dict() == {"klap_v2": auth.klap_v2.hex()}


@pytest.mark.parametrize(
    "data", [{}, {"klap_v2": 5}, {"klap_v2": "zz"}, {"klap_v2": "ab"}]
)
def test_auth_from_dict_rejects(data: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        AuthMaterial.from_dict(data)


def test_auth_repr_redacted() -> None:
    auth = AuthMaterial.from_credentials("u", "p")
    assert auth.klap_v2.hex() not in repr(auth)
    assert auth.klap_v2.hex() not in str(auth)
    assert str(auth.klap_v2) not in repr(auth)


def test_profile_from_tdp_klap_v2() -> None:
    profile = profile_from_tdp(_info(encrypt_type="klap", http_port=8080, https=True))
    assert profile is not None
    assert (profile.scheme, profile.port, profile.tls) == ("klap", 8080, True)
    assert (profile.login_version, profile.source, profile.tpap) == (2, "tdp", None)
    assert profile.batch_size > 0


def test_profile_from_tdp_default_port() -> None:
    profile = profile_from_tdp(_info(http_port=None))
    assert profile is not None
    assert profile.port == 80


@pytest.mark.parametrize(
    "over",
    [
        {"login_version": 1},
        {"login_version": None},
        {"encrypt_type": "AES"},
        {"encrypt_type": "TPAP"},
        {"tpap": {"port": 4433}},
        {"encrypt_type": None},
    ],
)
def test_profile_from_tdp_none(over: dict[str, Any]) -> None:
    assert profile_from_tdp(_info(**over)) is None
