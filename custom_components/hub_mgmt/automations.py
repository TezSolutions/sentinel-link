"""Hub Mgmt P3 (TEZ-670 plan rev 1): rules, routines, Runs, templates and virtual devices for the node portal.

This module grows command by command in hub_mgmt 0.15.0. Every command re-checks its cap server-side (plan 3.3):
`scenes` for today's simple rules, `automate` for the full editor, `infra` for the support code view.
HA commands run in-process only; the browser never sees HA config (plan 3.1).
"""
from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api

from . import inventory_util as iu
from .entities import _cap

_LOGGER = logging.getLogger(__name__)
_automate = _cap("automate", "Not allowed to manage automations")


def _device_cmds() -> dict[str, dict[str, tuple]]:
    from .api_bridge import _load
    m = _load()
    return m.COMMANDS if m else {}


# ---------------------------------------------------------------- migration report (plan 5, step 1; read-only)

@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_inventory"})
@websocket_api.async_response
@_automate
async def ws_automation_inventory(hass, connection, msg):
    """Class counts A-E for automations, routines and scenes, plus helper counts. Owner and Tez support only.
    Reads automations.yaml, scripts.yaml, scenes.yaml, configuration.yaml and the helper storage; writes nothing.
    !include / !secret are never followed. Item ids (never names) only for Tez support."""
    from . import _role
    role = _role(hass, connection.user)
    if role not in ("admin", "superadmin"):
        connection.send_error(msg["id"], "unauthorized", "Not allowed to see the migration report")
        return
    cmds = _device_cmds()

    def run() -> dict[str, Any]:
        rep = iu.inventory_dir(hass.config.path(), ids=role == "superadmin", device_cmds=cmds)
        return rep

    try:
        rep = await hass.async_add_executor_job(run)
    except Exception:  # noqa: BLE001 - a broken YAML file must not leak HA text to the portal
        _LOGGER.exception("automation_inventory failed")
        connection.send_error(msg["id"], "inventory_failed", "The report could not be made")
        return
    connection.send_result(msg["id"], rep)


COMMANDS = (ws_automation_inventory,)
