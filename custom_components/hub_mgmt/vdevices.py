"""Hub Mgmt P3: virtual devices (HA storage helpers) for the node portal (TEZ-670 plan rev 1, 3.2; D-P3-5).

Cap `automate` (owner, installer, support; not members, D-P3-2). Setting a virtual device's value stays on the Devices
page (cap `entities`, P2-A). Items are changed through HA's own storage collection for each type, in-process (the
collection behind `<type>/list|create|update|delete`); the browser never calls those commands.
"""
from __future__ import annotations

import inspect
import logging
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.helpers import entity_registry as er

from . import helper_util as hu
from . import scenes as sc
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_automate = _cap("automate", "Not allowed to manage virtual devices")


def _collection(hass, typ: str):
    """The DictStorageCollection behind `<typ>/list` (HA keeps it only on its websocket handler)."""
    from homeassistant.components.websocket_api.const import DOMAIN as WS
    h = (hass.data.get(WS) or {}).get(f"{typ}/list")
    if not h:
        return None
    fn = inspect.unwrap(h[0])
    return getattr(getattr(fn, "__self__", None), "storage_collection", None)


def _eid(hass, typ: str, item_id: str) -> str | None:
    return er.async_get(hass).async_get_entity_id(typ, typ, item_id)


def _err(connection, msg, key: str, **args: Any) -> None:
    connection.send_error(msg["id"], key, key if not args else f"{key} {args}")


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/helper_list", vol.Optional("types"): [vol.In(hu.TYPES)]})
@websocket_api.async_response
@_automate
async def ws_helper_list(hass, connection, msg):
    """-> {items:[{type, id, entity_id, name, fields, editable, state}], yaml: n, limits}. YAML-defined helpers are
    listed as not editable (they come from the image or Tez support)."""
    out, yaml_n = [], 0
    for typ in msg.get("types") or hu.TYPES:
        coll = _collection(hass, typ)
        stored = coll.async_items() if coll else []
        ids = set()
        for it in stored:
            iid = str(it.get("id", ""))
            ids.add(iid)
            eid = _eid(hass, typ, iid)
            st = hass.states.get(eid) if eid else None
            out.append({"type": typ, "id": iid, "entity_id": eid, "name": str(it.get("name", iid))[:120],
                        "fields": hu.view(typ, it), "editable": hu.fits(typ, it), "state": st.state if st else None})
        for st in hass.states.async_all(typ):
            ent = er.async_get(hass).async_get(st.entity_id)
            if ent is None or ent.unique_id not in ids:
                yaml_n += 1
    out.sort(key=lambda x: (x["type"], x["name"].casefold()))
    connection.send_result(msg["id"], {"items": out, "yaml": yaml_n, "limits": {"per_type": hu.MAX_PER_TYPE}})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/helper_save", vol.Required("helper_type"): vol.In(hu.TYPES),
    vol.Optional("helper_id"): str, vol.Required("fields"): dict,
})
@websocket_api.async_response
@_automate
async def ws_helper_save(hass, connection, msg):
    typ = msg["helper_type"]
    try:
        data = hu.clean_fields(typ, msg["fields"])
    except hu.Invalid as e:
        _err(connection, msg, e.key, **e.info)
        return
    coll = _collection(hass, typ)
    if coll is None:
        _err(connection, msg, "not_available")
        return
    items = coll.async_items()
    hid = msg.get("helper_id")
    if any(str(it.get("name", "")).casefold() == data["name"].casefold() and it.get("id") != hid for it in items):
        _err(connection, msg, "duplicate_name")
        return
    try:
        if hid:
            cur = next((it for it in items if it.get("id") == hid), None)
            if cur is None or not hu.valid_id(hid):
                _err(connection, msg, "not_found")
                return
            if not hu.fits(typ, cur):
                _err(connection, msg, "not_editable")
                return
            item = await coll.async_update_item(hid, data)
        else:
            if len(items) >= hu.MAX_PER_TYPE:
                _err(connection, msg, "limit", max=hu.MAX_PER_TYPE)
                return
            item = await coll.async_create_item(data)
    except Exception:  # noqa: BLE001 - HA's validator text stays on the hub
        _LOGGER.info("helper_save %s rejected", typ, exc_info=True)
        _audit(hass, connection.user, "helper_save", f"{typ}.{hid or 'new'}", "rejected")
        _err(connection, msg, "rejected")
        return
    iid = str(item.get("id"))
    _audit(hass, connection.user, "helper_save", f"{typ}.{iid}", "ok", {"new": not hid})
    connection.send_result(msg["id"], {"id": iid, "entity_id": _eid(hass, typ, iid)})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/helper_delete", vol.Required("helper_type"): vol.In(hu.TYPES),
    vol.Required("helper_id"): str, vol.Optional("force"): bool,
})
@websocket_api.async_response
@_automate
async def ws_helper_delete(hass, connection, msg):
    """Refused with `in_use` while a rule or routine names it, unless `force` (the portal asks first)."""
    typ, hid = msg["helper_type"], msg["helper_id"]
    coll = _collection(hass, typ)
    if coll is None or not any(it.get("id") == hid for it in coll.async_items()):
        _err(connection, msg, "not_found")
        return
    eid = _eid(hass, typ, hid)
    if eid and not msg.get("force"):
        from .automations import _read_scripts
        _, ap = sc._paths(hass)
        autos = await hass.async_add_executor_job(sc._read, ap)
        scripts = await hass.async_add_executor_job(_read_scripts, hass)
        n = hu.used_by(eid, autos, scripts)
        if n:
            _err(connection, msg, "in_use", count=n)
            return
    try:
        await coll.async_delete_item(hid)
    except Exception:  # noqa: BLE001
        _LOGGER.info("helper_delete %s.%s failed", typ, hid, exc_info=True)
        _err(connection, msg, "failed")
        return
    _audit(hass, connection.user, "helper_delete", f"{typ}.{hid}", "ok")
    connection.send_result(msg["id"], {"ok": True})


COMMANDS = (ws_helper_list, ws_helper_save, ws_helper_delete)
