# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/RESEARCH.md §1.2, §1.5, §2 and §11.6
"""Watch of one S310D dimmer on our own KLAP stack, read-only unless ``--set`` is given.

Run from the repo root (workspace install, no inline dependencies)::

    uv run python tools/spike_s310d_capture.py --host 192.0.2.10 -u you@example.com

The tool probes the host over TDP first and refuses to ask for a password unless
the reply is from the account's own S310D speaking KLAP v2. It then sends only
``component_nego`` (once) and ``get_device_info`` (every ``--interval`` seconds),
and prints or appends only the keys that changed, redacted.

``--set KEY=JSON`` (at most once; the value is JSON, e.g. ``device_on=true`` or
``brightness=50``) adds one guarded write to test whether the switch accepts LAN
control. KEY must be a top-level key of the first ``get_device_info`` snapshot,
otherwise the tool refuses and exits non-zero. After a few settle ticks it prints
the exact request (``set_device_info`` with ``{KEY: value}``) to stderr and asks you
to type the model base (``S310D``); any other input sends nothing and the run stays
read-only. Otherwise exactly one ``set_device_info`` is sent, no retry. Its redacted
response, or the device error code if the device rejects it, is recorded as a
``write`` record and the watch continues so later diffs show the effect. Without
``--set`` no ``set_`` method is ever sent.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import json
import re
import sys
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Any, Final, Protocol

import aiohttp
from tapolink_proto.discovery import TdpInfo, async_probe, build_query
from tapolink_proto.profile import AuthMaterial, profile_from_tdp
from tapolink_proto.protocol import SmartError, SmartProtocol
from tapolink_proto.transport import DeviceError, KlapTransport

MIN_INTERVAL: Final = 1.0
EXIT_DEVICE_ERROR: Final = 1
EXIT_REFUSED: Final = 2
REDACTED: Final = "<redacted>"
LIGHT_PROBE_TIMEOUT: Final = 0.8
SETTLE_TICKS: Final = 3
SET_METHOD: Final = "set_device_info"
_MODEL: Final = "S310D"
_REDACT_KEYS: Final = frozenset(
    {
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
    }
)
_MAC_LIKE: Final = re.compile(
    r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$|^[0-9a-fA-F]{12}$"
)
_LONG_HEX: Final = re.compile(r"^[0-9a-fA-F]{32,}$")

Record = dict[str, Any]


class Smart(Protocol):
    """The slice of SmartProtocol the watch loop uses."""

    async def query(
        self, method: str, params: Mapping[str, object] | None = None
    ) -> dict[str, object]: ...


Probe = Callable[[str], Awaitable[bool]]
Sleep = Callable[[float], Awaitable[None]]
Sink = Callable[[Record], None]
Connect = Callable[[str, int, bytes], AbstractAsyncContextManager[Smart]]
Confirm = Callable[[str], str]
WriteSpec = tuple[str, object]


class WriteRefusedError(Exception):
    """The requested --set key is not in the first snapshot; nothing was written."""


def redact(value: object, key: str | None = None) -> object:
    """Copy `value` with sensitive keys and secret-looking strings masked."""
    if key is not None and key.rsplit(".", 1)[-1].lower() in _REDACT_KEYS:
        return REDACTED
    if isinstance(value, Mapping):
        return {str(k): redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact(v) for v in value]
    if isinstance(value, str) and (_MAC_LIKE.match(value) or _LONG_HEX.match(value)):
        return REDACTED
    return value


def _flatten(data: Mapping[str, object], prefix: str = "") -> dict[str, object]:
    flat: dict[str, object] = {}
    for key, value in data.items():
        path = f"{prefix}{key}"
        if isinstance(value, Mapping):
            flat.update(_flatten(value, f"{path}."))
        else:
            flat[path] = value
    return flat


def diff_snapshots(
    prev: Mapping[str, object], cur: Mapping[str, object]
) -> dict[str, dict[str, object]]:
    """Changed dotted keys mapped to {"old", "new"}; a missing side is None."""
    old, new = _flatten(prev), _flatten(cur)
    changes: dict[str, dict[str, object]] = {}
    for key in sorted(old.keys() | new.keys()):
        if key not in old or key not in new or old[key] != new[key]:
            changes[key] = {"old": old.get(key), "new": new.get(key)}
    return changes


def refusal_reason(info: TdpInfo | None, username: str) -> str | None:
    """Why the TDP reply is not an acceptable target, or None when it is."""
    if info is None:
        return "no TDP reply from the host; nothing was sent"
    if not info.owned_by(username):
        return "device owner does not match the given account; credentials not used"
    base = (info.device_model or "").split("(", 1)[0].strip().upper()
    if base != _MODEL:
        return f"model is not {_MODEL}; this tool watches an {_MODEL} only"
    if profile_from_tdp(info) is None:
        return (
            f"saw scheme {info.encrypt_type} (login v{info.login_version}); "
            "this tool supports KLAP v2 only"
        )
    return None


async def _guarded_write(
    protocol: Smart, write: WriteSpec, confirm: Confirm, elapsed: float, sink: Sink
) -> None:
    """Send the one confirmed set_device_info; a device error is recorded."""
    key, value = write
    params = {key: value}
    print(
        f"about to send {SET_METHOD} with params {json.dumps(params)}", file=sys.stderr
    )
    answer = confirm(
        f"type the model base ({_MODEL}) to send it, anything else skips: "
    )
    if answer.strip().upper() != _MODEL:
        sink({"t": elapsed, "kind": "write_declined"})
        return
    request = {"method": SET_METHOD, "params": redact(params)}
    try:
        response = await protocol.query(SET_METHOD, params)
    except SmartError as err:
        sink(
            {"t": elapsed, "kind": "write", "request": request, "error_code": err.code}
        )
        return
    sink(
        {
            "t": elapsed,
            "kind": "write",
            "request": request,
            "response": redact(response),
        }
    )


async def watch(
    protocol: Smart,
    probe: Probe,
    clock: Callable[[], float],
    sleep: Sleep,
    sink: Sink,
    *,
    interval: float,
    duration: float,
    light_hosts: Sequence[str] = (),
    write: WriteSpec | None = None,
    confirm: Confirm = input,
    settle_ticks: int = SETTLE_TICKS,
) -> None:
    """Poll `get_device_info` and emit only changes.

    Sends nothing else but one nego, plus at most one confirmed `write` after
    `settle_ticks` ticks. Raises WriteRefusedError if the key is not in the first
    snapshot.
    """
    start = clock()
    sink(
        {
            "t": 0.0,
            "kind": "component_nego",
            "data": redact(await protocol.query("component_nego")),
        }
    )
    prev: dict[str, object] | None = None
    lights: dict[str, bool] = {}
    ticks = 0
    while True:
        elapsed = round(clock() - start, 3)
        info = await protocol.query("get_device_info")
        if prev is None:
            sink({"t": elapsed, "kind": "snapshot", "data": redact(info)})
            if write is not None and write[0] not in info:
                raise WriteRefusedError(write[0])
        else:
            changes = diff_snapshots(prev, info)
            if changes:
                sink(
                    {
                        "t": elapsed,
                        "kind": "change",
                        "changes": {k: redact(v, k) for k, v in changes.items()},
                    }
                )
        prev = info
        if light_hosts:
            results = await asyncio.gather(*(probe(h) for h in light_hosts))
            for index, (host, reachable) in enumerate(
                zip(light_hosts, results, strict=True)
            ):
                if lights.get(host) != reachable:
                    lights[host] = reachable
                    sink(
                        {
                            "t": elapsed,
                            "kind": "light",
                            "light": index,
                            "reachable": reachable,
                        }
                    )
        ticks += 1
        if write is not None and ticks == settle_ticks:
            await _guarded_write(protocol, write, confirm, elapsed, sink)
        if clock() - start + interval > duration:
            return
        await sleep(interval)


def _interval(text: str) -> float:
    try:
        value = float(text)
    except ValueError as err:
        raise argparse.ArgumentTypeError("interval must be a number") from err
    if value < MIN_INTERVAL:
        raise argparse.ArgumentTypeError(f"interval must be at least {MIN_INTERVAL} s")
    return value


def _set_arg(text: str) -> WriteSpec:
    key, sep, raw = text.partition("=")
    if not sep or not key:
        raise argparse.ArgumentTypeError("expected KEY=JSON")
    try:
        return key, json.loads(raw)
    except ValueError as err:
        raise argparse.ArgumentTypeError("value is not valid JSON") from err


class _SetOnce(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: str | Sequence[Any] | None,
        option_string: str | None = None,
    ) -> None:
        if getattr(namespace, self.dest, None) is not None:
            parser.error("--set may be given only once")
        setattr(namespace, self.dest, values)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="S310D watch (KLAP v2), read-only unless --set is given."
    )
    parser.add_argument("--host", required=True, help="LAN IP of the S310D")
    parser.add_argument(
        "-u", "--username", required=True, help="TP-Link account email, as typed"
    )
    parser.add_argument(
        "--interval", type=_interval, default=1.0, help="seconds, >= 1.0"
    )
    parser.add_argument("--duration", type=float, default=120.0, help="seconds")
    parser.add_argument(
        "--probe-light",
        action="append",
        default=[],
        metavar="IP",
        help="TDP-probe this host every tick (repeatable)",
    )
    parser.add_argument(
        "--set",
        action=_SetOnce,
        type=_set_arg,
        default=None,
        metavar="KEY=JSON",
        help="one guarded set_device_info of a top-level key, once per run",
    )
    parser.add_argument("--out", help="append JSONL records to this path")
    return parser


async def run(
    args: argparse.Namespace,
    *,
    probe_tdp: Callable[[str], Awaitable[TdpInfo | None]],
    probe: Probe,
    prompt: Callable[[], str],
    connect: Connect,
    clock: Callable[[], float],
    sleep: Sleep,
    sink: Sink,
    confirm: Confirm = input,
) -> int:
    """Identity gate, prompt, connect, watch. Returns the process exit code."""
    info = await probe_tdp(args.host)
    reason = refusal_reason(info, args.username)
    if reason is not None or info is None:
        print(f"refusing: {reason}", file=sys.stderr)
        return EXIT_REFUSED
    profile = profile_from_tdp(info)
    if profile is None:
        return EXIT_REFUSED
    auth_hash = AuthMaterial.from_credentials(args.username, prompt()).klap_v2
    try:
        async with connect(args.host, profile.port, auth_hash) as protocol:
            await watch(
                protocol,
                probe,
                clock,
                sleep,
                sink,
                interval=args.interval,
                duration=args.duration,
                light_hosts=args.probe_light,
                write=args.set,
                confirm=confirm,
            )
    except WriteRefusedError as err:
        print(f"refusing: {err} is not a key of get_device_info", file=sys.stderr)
        return EXIT_REFUSED
    except DeviceError as err:
        print(f"device error: {type(err).__name__}", file=sys.stderr)
        return EXIT_DEVICE_ERROR
    return 0


@asynccontextmanager
async def _real_connect(host: str, port: int, auth_hash: bytes) -> AsyncIterator[Smart]:
    async with aiohttp.ClientSession() as session:
        transport = KlapTransport(host, port, auth_hash, session)
        try:
            yield SmartProtocol(transport)
        finally:
            transport.close()


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    query = build_query()

    async def probe_tdp(host: str) -> TdpInfo | None:
        return await async_probe(host, query=query)

    async def probe_light(host: str) -> bool:
        return (
            await async_probe(host, query=query, timeout=LIGHT_PROBE_TIMEOUT)
            is not None
        )

    with contextlib.ExitStack() as stack:
        out = (
            stack.enter_context(open(args.out, "a", encoding="utf-8"))
            if args.out
            else None
        )

        def sink(record: Record) -> None:
            line = json.dumps(record, sort_keys=True, default=str)
            print(line)
            if out is not None:
                out.write(line + "\n")
                out.flush()

        try:
            return asyncio.run(
                run(
                    args,
                    probe_tdp=probe_tdp,
                    probe=probe_light,
                    prompt=lambda: getpass.getpass("TP-Link account password: "),
                    connect=_real_connect,
                    clock=time.monotonic,
                    sleep=asyncio.sleep,
                    sink=sink,
                )
            )
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    sys.exit(main())
