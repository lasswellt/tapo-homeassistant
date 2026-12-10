# SPDX-License-Identifier: Apache-2.0
# Provenance: original, from docs/RESEARCH.md §1.2
"""Device-side error taxonomy (docs/ARCHITECTURE.md §10.1)."""

from __future__ import annotations


class DeviceError(Exception):
    """Base class for errors talking to a device on the LAN."""


class DeviceUnreachable(DeviceError):
    """Connection failed or timed out."""


class DeviceAuthError(DeviceError):
    """The device rejected, or could not prove, the supplied credentials."""


class ProtocolError(DeviceError):
    """The device answered in a way the protocol does not allow."""
