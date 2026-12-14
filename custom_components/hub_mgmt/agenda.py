"""Hub Mgmt P2-D: Calendar and To-do pages for the node portal (TEZ-640, plan TEZ-636 p2d-plan rev 1 §3).

Cap `entities` for reads and writes (D-D5: add / change / delete events, add / tick off / rename / reorder / remove items).
Every write checks the calendar's or list's own supported features first, so read-only calendars stay read-only.
A new calendar or list is not made here: the owner adds the hub's local calendar or local to-do list through the
existing integ_flow_start (Integrations), so nothing new goes into the image.
"""
from __future__ import annotations

import dataclasses
import logging
from datetime import datetime
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.util import dt as dt_util

from . import agenda_util as au
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_entities = _cap("entities", "Not allowed to use calendars and lists")
NEW_CALENDAR_DOMAIN = "local_calendar"
NEW_LIST_DOMAIN = "local_todo"


def _component(hass, domain: str):
    return hass.data.get(domain) if domain in hass.config.components else None


def _entity(hass, domain: str, entity_id: str):
    comp = _component(hass, domain)
    if comp is None or not entity_id.startswith(domain + "."):
        return None
    return comp.get_entity(entity_id)


def _bits(hass, eid: str) -> int:
    st = hass.states.get(eid)
    return int(st.attributes.get("supported_features") or 0) if st else 0


def _can_add(hass, user, domain: str) -> bool:
    from . import _has_cap
    from . import integ_util as iu
    return _has_cap(hass, user, "integrations") and domain in iu.CATALOG_BY_DOMAIN


def _local(v: datetime) -> datetime:
    return v.replace(tzinfo=dt_util.get_default_time_zone()) if v.tzinfo is None else v


# ---------- calendar ----------
@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/calendars"})
@websocket_api.async_response
@_entities
async def ws_calendars(hass, connection, msg):
    out = []
    for st in hass.states.async_all("calendar"):
        out.append({"entity_id": st.entity_id, "name": str(st.name)[:80], **au.features(st.attributes.get("supported_features"), "calendar")})
    out.sort(key=lambda c: c["name"].casefold())
    connection.send_result(msg["id"], {"calendars": out, "can_add": _can_add(hass, connection.user, NEW_CALENDAR_DOMAIN),
                                       "add_domain": NEW_CALENDAR_DOMAIN})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/calendar_events", vol.Required("start"): str, vol.Required("end"): str,
    vol.Optional("calendars"): [str],
})
@websocket_api.async_response
@_entities
async def ws_calendar_events(hass, connection, msg):
    try:
        start, end = au.clean_range(msg["start"], msg["end"])
    except au.Invalid as err:
        connection.send_error(msg["id"], "invalid", str(err))
        return
    start, end = _local(start), _local(end)
    comp = _component(hass, "calendar")
    rows: list[dict[str, Any]] = []
    failed = []
    if comp is not None:
        wanted = set(msg["calendars"]) if msg.get("calendars") is not None else None
        for st in hass.states.async_all("calendar"):
            if wanted is not None and st.entity_id not in wanted:
                continue
            ent = comp.get_entity(st.entity_id)
            if ent is None:
                continue
            try:
                events = await ent.async_get_events(hass, start, end)
            except Exception:  # noqa: BLE001
                _LOGGER.debug("calendar read failed for %s", st.entity_id, exc_info=True)
                failed.append(st.entity_id)
                continue
            rows.extend(au.event_view(st.entity_id, e) for e in events)
    connection.send_result(msg["id"], {"events": au.sort_events(rows), "failed": failed})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/calendar_event_save", vol.Required("entity_id"): str, vol.Optional("uid"): str,
    vol.Optional("recurrence_id"): vol.Any(str, None), vol.Required("event"): dict,
})
@websocket_api.async_response
@_entities
async def ws_calendar_event_save(hass, connection, msg):
    eid = msg["entity_id"]
    ent = _entity(hass, "calendar", eid)
    if ent is None:
        connection.send_error(msg["id"], "not_found", "Unknown calendar")
        return
    feats = au.features(_bits(hass, eid), "calendar")
    if not feats["can_update" if msg.get("uid") else "can_create"]:
        connection.send_error(msg["id"], "not_supported", "This calendar is read-only")
        return
    try:
        fields = au.clean_event(msg["event"])
    except au.Invalid as err:
        connection.send_error(msg["id"], "invalid", str(err))
        return
    from homeassistant.components.calendar import WEBSOCKET_EVENT_SCHEMA
    try:
        fields = WEBSOCKET_EVENT_SCHEMA(fields)
    except Exception:  # noqa: BLE001
        connection.send_error(msg["id"], "invalid", "Check the dates and times")
        return
    try:
        if msg.get("uid"):
            await ent.async_update_event(msg["uid"], fields, recurrence_id=msg.get("recurrence_id") or None, recurrence_range=None)
        else:
            await ent.async_create_event(**fields)
    except Exception as err:  # noqa: BLE001
        _LOGGER.info("calendar write rejected: %s", err)
        connection.send_error(msg["id"], "rejected", "The calendar did not accept that event")
        return
    _audit(hass, connection.user, "calendar_event_save", eid, "ok", {"new": not msg.get("uid")})
    connection.send_result(msg["id"], {"ok": True})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/calendar_event_delete", vol.Required("entity_id"): str, vol.Required("uid"): str,
    vol.Optional("recurrence_id"): vol.Any(str, None),
})
@websocket_api.async_response
@_entities
async def ws_calendar_event_delete(hass, connection, msg):
    eid = msg["entity_id"]
    ent = _entity(hass, "calendar", eid)
    if ent is None:
        connection.send_error(msg["id"], "not_found", "Unknown calendar")
        return
    if not au.features(_bits(hass, eid), "calendar")["can_delete"]:
        connection.send_error(msg["id"], "not_supported", "This calendar is read-only")
        return
    try:
        await ent.async_delete_event(msg["uid"], recurrence_id=msg.get("recurrence_id") or None, recurrence_range=None)
    except Exception as err:  # noqa: BLE001
        _LOGGER.info("calendar delete rejected: %s", err)
        connection.send_error(msg["id"], "rejected", "The calendar did not remove that event")
        return
    _audit(hass, connection.user, "calendar_event_delete", eid, "ok")
    connection.send_result(msg["id"], {"ok": True})


# ---------- to-do ----------
@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/todo_lists"})
@websocket_api.async_response
@_entities
async def ws_todo_lists(hass, connection, msg):
    out = []
    for st in hass.states.async_all("todo"):
        try:
            open_n = int(float(st.state))
        except (TypeError, ValueError):
            open_n = None
        out.append({"entity_id": st.entity_id, "name": str(st.name)[:80], "open": open_n,
                    **au.features(st.attributes.get("supported_features"), "todo")})
    out.sort(key=lambda c: c["name"].casefold())
    connection.send_result(msg["id"], {"lists": out, "can_add": _can_add(hass, connection.user, NEW_LIST_DOMAIN),
                                       "add_domain": NEW_LIST_DOMAIN})


def _items(ent) -> list:
    return list(ent.todo_items or [])


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/todo_items", vol.Required("entity_id"): str})
@websocket_api.async_response
@_entities
async def ws_todo_items(hass, connection, msg):
    ent = _entity(hass, "todo", msg["entity_id"])
    if ent is None:
        connection.send_error(msg["id"], "not_found", "Unknown list")
        return
    items = [au.item_view(i) for i in _items(ent)][:au.ITEMS_MAX]
    connection.send_result(msg["id"], {"items": items, **au.features(_bits(hass, msg["entity_id"]), "todo")})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/todo_item_save", vol.Required("entity_id"): str, vol.Optional("uid"): str, vol.Required("item"): dict,
})
@websocket_api.async_response
@_entities
async def ws_todo_item_save(hass, connection, msg):
    from homeassistant.components.todo import TodoItem, TodoItemStatus
    eid, uid = msg["entity_id"], msg.get("uid")
    ent = _entity(hass, "todo", eid)
    if ent is None:
        connection.send_error(msg["id"], "not_found", "Unknown list")
        return
    feats = au.features(_bits(hass, eid), "todo")
    if not feats["can_update" if uid else "can_create"]:
        connection.send_error(msg["id"], "not_supported", "This list cannot be changed here")
        return
    try:
        upd = au.clean_item(msg["item"], new=not uid)
    except au.Invalid as err:
        connection.send_error(msg["id"], "invalid", str(err))
        return
    status = None if "done" not in upd else (TodoItemStatus.COMPLETED if upd["done"] else TodoItemStatus.NEEDS_ACTION)
    try:
        if uid:
            cur = next((i for i in _items(ent) if i.uid == uid), None)
            if cur is None:
                connection.send_error(msg["id"], "not_found", "That item is no longer on the list")
                return
            changes: dict[str, Any] = {}
            if "summary" in upd:
                changes["summary"] = upd["summary"]
            if status is not None:
                changes["status"] = status
            await ent.async_update_todo_item(dataclasses.replace(cur, **changes))
        else:
            await ent.async_create_todo_item(TodoItem(summary=upd["summary"], status=status or TodoItemStatus.NEEDS_ACTION))
    except Exception as err:  # noqa: BLE001
        _LOGGER.info("to-do write rejected: %s", err)
        connection.send_error(msg["id"], "rejected", "The list did not accept that change")
        return
    _audit(hass, connection.user, "todo_item_save", eid, "ok", {"new": not uid})
    connection.send_result(msg["id"], {"ok": True})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/todo_item_delete", vol.Required("entity_id"): str,
    vol.Required("uids"): vol.All([str], vol.Length(min=1, max=200)),
})
@websocket_api.async_response
@_entities
async def ws_todo_item_delete(hass, connection, msg):
    eid = msg["entity_id"]
    ent = _entity(hass, "todo", eid)
    if ent is None:
        connection.send_error(msg["id"], "not_found", "Unknown list")
        return
    if not au.features(_bits(hass, eid), "todo")["can_delete"]:
        connection.send_error(msg["id"], "not_supported", "Items cannot be removed from this list here")
        return
    have = {i.uid for i in _items(ent)}
    uids = [u for u in dict.fromkeys(msg["uids"]) if u in have]
    if not uids:
        connection.send_error(msg["id"], "not_found", "Those items are no longer on the list")
        return
    try:
        await ent.async_delete_todo_items(uids)
    except Exception as err:  # noqa: BLE001
        _LOGGER.info("to-do delete rejected: %s", err)
        connection.send_error(msg["id"], "rejected", "The list did not remove those items")
        return
    _audit(hass, connection.user, "todo_item_delete", eid, "ok", {"n": len(uids)})
    connection.send_result(msg["id"], {"ok": True, "removed": len(uids)})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/todo_item_move", vol.Required("entity_id"): str, vol.Required("uid"): str,
    vol.Optional("previous_uid"): vol.Any(str, None),
})
@websocket_api.async_response
@_entities
async def ws_todo_item_move(hass, connection, msg):
    eid = msg["entity_id"]
    ent = _entity(hass, "todo", eid)
    if ent is None:
        connection.send_error(msg["id"], "not_found", "Unknown list")
        return
    if not au.features(_bits(hass, eid), "todo")["can_move"]:
        connection.send_error(msg["id"], "not_supported", "This list cannot be reordered")
        return
    have = {i.uid for i in _items(ent)}
    prev = msg.get("previous_uid") or None
    if msg["uid"] not in have or (prev is not None and prev not in have) or prev == msg["uid"]:
        connection.send_error(msg["id"], "not_found", "That item is no longer on the list")
        return
    try:
        await ent.async_move_todo_item(uid=msg["uid"], previous_uid=prev)
    except Exception as err:  # noqa: BLE001
        _LOGGER.info("to-do move rejected: %s", err)
        connection.send_error(msg["id"], "rejected", "The list could not be reordered")
        return
    connection.send_result(msg["id"], {"ok": True})


COMMANDS = (ws_calendars, ws_calendar_events, ws_calendar_event_save, ws_calendar_event_delete,
            ws_todo_lists, ws_todo_items, ws_todo_item_save, ws_todo_item_delete, ws_todo_item_move)
