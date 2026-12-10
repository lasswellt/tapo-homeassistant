# SPDX-License-Identifier: Apache-2.0
# Provenance: original (docs/plans/tapolink-s310d/plan.md)
"""Constants for the tapolink integration."""

from __future__ import annotations

import logging
from typing import Final

DOMAIN: Final = "tapolink"
LOGGER: Final = logging.getLogger(__package__)

# Account entry data (local-first, no cloud fields).
CONF_USERNAME: Final = "username"  # lowercased; also the entry unique_id
CONF_LOCAL_USERNAME: Final = "local_username"  # as typed (case-sensitive)
CONF_AUTH_MATERIAL: Final = "auth_material"
CONF_SUBNETS: Final = "subnets"
CONF_IGNORED_MACS: Final = "ignored_macs"

# Device subentry data.
SUBENTRY_TYPE_DEVICE: Final = "device"
CONF_MODEL: Final = "model"
CONF_HOST: Final = "host"
CONF_HOST_OVERRIDE: Final = "host_override"
CONF_PROFILE: Final = "profile"

MANUFACTURER: Final = "TP-Link"
