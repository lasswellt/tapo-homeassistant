# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/RESEARCH.md §1.2, §1.5, §2 and §11.6
"""Tests for tools/spike_s310d_capture.py, driven by fakes (no sockets)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from tapolink_proto.discovery import TdpInfo
from tapolink_proto.protocol import SmartError
from tapolink_proto.transport import DeviceAuthError

_PATH = Path(__file__).resolve().parents[2] / "tools" / "spike_s310d_capture.py"
_spec = importlib.util.spec_from_file_location("spike_s310d_capture", _PATH)
assert _spec is not None and _spec.loader is not None
tool: ModuleType = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

EMAIL = "Owner@Example.com"
OWNER_HASH = hashlib.md5(EMAIL.encode()).hexdigest().upper()  # noqa: S324


def _info(**over: Any) -> TdpInfo:
    fields: dict[str, Any] = {
        "device_id": "A" * 40,
        "owner": OWNER_HASH,
        "mac": "AA-BB-CC-DD-EE-FF",
        "ip": "192.0.2.10",
        "device_type": "SMART.TAPOSWITCH",
        "device_model": "S310D(US)",
        "encrypt_type": "KLAP",
        "login_version": 2,
        "http_port": 80,
        "https": False,
        "tpap": None,
    }
    fields.update(over)
    return TdpInfo(**fields)


class FakeProtocol:
    def __init__(self, infos: list[dict[str, object]]) -> None:
        self.infos = list(infos)
        self.methods: list[str] = []

    async def query(
        self, method: str, params: Mapping[str, object] | None = None
    ) -> dict[str, object]:
        self.methods.append(method)
        if method == "component_nego":
            return {"component_list": [{"id": "device", "ver_code": 2}]}
        return self.infos.pop(0) if len(self.infos) > 1 else self.infos[0]


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


async def _no_probe(host: str) -> bool:
    return True


def _args(**over: Any) -> Any:
    argv = ["--host", "192.0.2.10", "-u", EMAIL]
    ns = tool.build_parser().parse_args(argv)
    for key, value in over.items():
        setattr(ns, key, value)
    return ns


async def _gate(info: TdpInfo | None) -> tuple[int, list[str]]:
    calls: list[str] = []

    async def probe_tdp(host: str) -> TdpInfo | None:
        return info

    def prompt() -> str:
        calls.append("prompt")
        return "pw"

    @asynccontextmanager
    async def connect(host: str, port: int, auth_hash: bytes) -> AsyncIterator[Any]:
        calls.append("connect")
        yield FakeProtocol([{}])

    clock = Clock()
    code = await tool.run(
        _args(duration=2.0),
        probe_tdp=probe_tdp,
        probe=_no_probe,
        prompt=prompt,
        connect=connect,
        clock=clock,
        sleep=clock.sleep,
        sink=lambda r: None,
    )
    return code, calls


@pytest.mark.parametrize(
    "info",
    [
        None,
        _info(owner="0" * 32),
        _info(device_model="L730(US)"),
        _info(encrypt_type="TPAP", login_version=None, tpap={"port": 4433}),
        _info(encrypt_type="AES", login_version=None),
        _info(login_version=1),
    ],
)
async def test_identity_gate_refuses(info: TdpInfo | None) -> None:
    code, calls = await _gate(info)
    assert code == 2
    assert calls == []


async def test_identity_gate_accepts_klap_s310d() -> None:
    code, calls = await _gate(_info())
    assert code == 0
    assert calls == ["prompt", "connect"]


def test_diff_flat_nested_added_removed() -> None:
    prev = {"a": 1, "n": {"x": 1, "y": 2}, "gone": True}
    cur = {"a": 2, "n": {"x": 1, "y": 3}, "new": "v"}
    assert tool.diff_snapshots(prev, cur) == {
        "a": {"old": 1, "new": 2},
        "gone": {"old": True, "new": None},
        "n.y": {"old": 2, "new": 3},
        "new": {"old": None, "new": "v"},
    }
    assert tool.diff_snapshots(prev, prev) == {}


@pytest.mark.parametrize(
    "key",
    [
        "mac",
        "device_id",
        "hw_id",
        "fw_id",
        "oem_id",
        "owner",
        "ssid",
        "ip",
        "nickname",
        "latitude",
        "longitude",
        "region",
    ],
)
def test_redact_named_keys(key: str) -> None:
    assert tool.redact({key: "plain", "keep": 5}) == {key: tool.REDACTED, "keep": 5}
    assert tool.redact("x", f"outer.{key}") == tool.REDACTED


def test_redact_values() -> None:
    out = tool.redact(
        {"a": "aa:bb:cc:dd:ee:ff", "b": "F" * 32, "c": ["0" * 40, "ok"], "d": "hello"}
    )
    assert out == {
        "a": tool.REDACTED,
        "b": tool.REDACTED,
        "c": [tool.REDACTED, "ok"],
        "d": "hello",
    }


def test_interval_below_minimum_rejected() -> None:
    with pytest.raises(SystemExit):
        tool.build_parser().parse_args(["--host", "h", "-u", "e", "--interval", "0.5"])
    assert tool.build_parser().parse_args(["--host", "h", "-u", "e"]).interval == 1.0


async def test_watch_records_only_changes_and_no_secrets() -> None:
    mac = "aa:bb:cc:dd:ee:ff"
    snaps: list[dict[str, object]] = [
        {
            "device_on": False,
            "brightness": 10,
            "mac": mac,
            "ssid": "HomeNet",
            "x": {"h": "e" * 40},
        },
        {
            "device_on": False,
            "brightness": 10,
            "mac": mac,
            "ssid": "HomeNet",
            "x": {"h": "e" * 40},
        },
        {
            "device_on": True,
            "brightness": 10,
            "mac": "11:22:33:44:55:66",
            "ssid": "Other",
            "x": {"h": "d" * 40},
        },
        {
            "device_on": True,
            "brightness": 55,
            "mac": "11:22:33:44:55:66",
            "ssid": "Other",
            "x": {"h": "d" * 40},
        },
    ]
    proto = FakeProtocol(snaps)
    clock = Clock()
    records: list[dict[str, Any]] = []
    await tool.watch(
        proto, _no_probe, clock, clock.sleep, records.append, interval=1.0, duration=3.0
    )
    kinds = [r["kind"] for r in records]
    assert kinds == ["component_nego", "snapshot", "change", "change"]
    assert [r["t"] for r in records if r["kind"] == "change"] == [2.0, 3.0]
    assert set(proto.methods) == {"component_nego", "get_device_info"}
    assert proto.methods.count("component_nego") == 1
    dumped = json.dumps(records)
    for secret in (mac, "11:22:33:44:55:66", "HomeNet", "Other", "e" * 40, "d" * 40):
        assert secret not in dumped


async def test_watch_light_transitions_once_per_change() -> None:
    states = iter([True, True, False, False, True])
    seen: list[str] = []

    async def probe(host: str) -> bool:
        seen.append(host)
        return next(states)

    clock = Clock()
    records: list[dict[str, Any]] = []
    await tool.watch(
        FakeProtocol([{"a": 1}]),
        probe,
        clock,
        clock.sleep,
        records.append,
        interval=1.0,
        duration=4.0,
        light_hosts=["192.0.2.20"],
    )
    lights = [r["reachable"] for r in records if r["kind"] == "light"]
    assert lights == [True, False, True]
    assert "192.0.2.20" not in json.dumps(records)


async def test_run_device_error_exit_code_and_cleanup(
    capsys: pytest.CaptureFixture[str],
) -> None:
    closed: list[bool] = []

    class Failing:
        async def query(
            self, method: str, params: Mapping[str, object] | None = None
        ) -> dict[str, object]:
            raise DeviceAuthError("secret-hash-value")

    @asynccontextmanager
    async def connect(host: str, port: int, auth_hash: bytes) -> AsyncIterator[Any]:
        try:
            yield Failing()
        finally:
            closed.append(True)

    async def probe_tdp(host: str) -> TdpInfo | None:
        return _info()

    clock = Clock()
    code = await tool.run(
        _args(duration=2.0),
        probe_tdp=probe_tdp,
        probe=_no_probe,
        prompt=lambda: "pw",
        connect=connect,
        clock=clock,
        sleep=clock.sleep,
        sink=lambda r: None,
    )
    assert code == 1
    assert closed == [True]
    err = capsys.readouterr().err
    assert "DeviceAuthError" in err
    assert "secret-hash-value" not in err


class WriteProtocol(FakeProtocol):
    def __init__(self, error: int | None = None) -> None:
        super().__init__(
            [{"device_on": False, "brightness": 10, "mac": "aa:bb:cc:dd:ee:ff"}]
        )
        self.error = error
        self.sent: list[tuple[str, Mapping[str, object] | None]] = []

    async def query(
        self, method: str, params: Mapping[str, object] | None = None
    ) -> dict[str, object]:
        self.sent.append((method, params))
        if method.startswith("set_"):
            if self.error is not None:
                raise SmartError(self.error, method)
            self.infos = [{**self.infos[0], **(params or {})}]
            return {"mac": "11:22:33:44:55:66"}
        return await super().query(method, params)


async def _run_write(
    proto: WriteProtocol, set_arg: tuple[str, object] | None, answer: str = "s310d"
) -> tuple[int, list[dict[str, Any]]]:
    records: list[dict[str, Any]] = []

    async def probe_tdp(host: str) -> TdpInfo | None:
        return _info()

    @asynccontextmanager
    async def connect(host: str, port: int, auth_hash: bytes) -> AsyncIterator[Any]:
        yield proto

    clock = Clock()
    code = await tool.run(
        _args(duration=8.0, set=set_arg),
        probe_tdp=probe_tdp,
        probe=_no_probe,
        prompt=lambda: "pw",
        connect=connect,
        clock=clock,
        sleep=clock.sleep,
        sink=records.append,
        confirm=lambda _text: answer,
    )
    return code, records


def _sets(proto: WriteProtocol) -> list[tuple[str, Mapping[str, object] | None]]:
    return [s for s in proto.sent if s[0].startswith("set_")]


async def test_set_unknown_key_refused_before_write() -> None:
    proto = WriteProtocol()
    code, _ = await _run_write(proto, ("nope", 1))
    assert code == 2
    assert _sets(proto) == []
    assert [m for m, _ in proto.sent] == ["component_nego", "get_device_info"]


async def test_set_wrong_confirmation_sends_nothing() -> None:
    proto = WriteProtocol()
    code, records = await _run_write(proto, ("device_on", True), answer="yes")
    assert code == 0
    assert _sets(proto) == []
    assert "write_declined" in [r["kind"] for r in records]


async def test_set_accepted_sent_once_with_exact_params() -> None:
    proto = WriteProtocol()
    code, records = await _run_write(proto, ("brightness", 50))
    assert code == 0
    assert _sets(proto) == [("set_device_info", {"brightness": 50})]
    kinds = [r["kind"] for r in records]
    assert kinds.index("snapshot") < kinds.index("write") < kinds.index("change")
    write = next(r for r in records if r["kind"] == "write")
    assert write["request"] == {
        "method": "set_device_info",
        "params": {"brightness": 50},
    }
    assert "11:22:33:44:55:66" not in json.dumps(records)


async def test_set_device_error_recorded_and_watch_continues() -> None:
    proto = WriteProtocol(error=-1008)
    code, records = await _run_write(proto, ("device_on", True))
    assert code == 0
    assert len(_sets(proto)) == 1
    write = next(r for r in records if r["kind"] == "write")
    assert write["error_code"] == -1008
    assert [m for m, _ in proto.sent].count("get_device_info") > 3


async def test_without_set_no_set_method_is_sent() -> None:
    proto = WriteProtocol()
    code, _ = await _run_write(proto, None)
    assert code == 0
    assert _sets(proto) == []


def test_set_twice_rejected() -> None:
    with pytest.raises(SystemExit):
        tool.build_parser().parse_args(
            ["--host", "h", "-u", "e", "--set", "a=1", "--set", "b=2"]
        )


@pytest.mark.parametrize("bad", ["device_on", "=1", "a={nope"])
def test_set_malformed_rejected(bad: str) -> None:
    with pytest.raises(SystemExit):
        tool.build_parser().parse_args(["--host", "h", "-u", "e", "--set", bad])


def test_set_parses_json_value() -> None:
    ns = tool.build_parser().parse_args(["--host", "h", "-u", "e", "--set", "x=true"])
    assert ns.set == ("x", True)
