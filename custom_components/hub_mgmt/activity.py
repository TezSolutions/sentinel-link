"""Hub Mgmt: `hub_mgmt/activity`, the household activity feed for the node portal (capability `entities`).

One-shot read (no subscription).  The rows come from the hub's own logbook query (the recorder database, run in the
recorder's executor exactly like the logbook's websocket command does) plus the Sentinel sign-in history; the pure mapping
to Sentinel keys lives in `activity_util.py`.  The output never carries the hub's English sentences or the hub's product
name: the portal turns `kind`/`key`/`args` into words.

Params: {start, end?, cursor?, direction?, limit?, area_id?, device_id?, entity_ids?, user_id?, kinds?}
  start/end   ISO-8601 times (end defaults to now; the window is at most 31 days).
  cursor      opaque string from a previous answer.  It remembers the newest and the oldest item the caller has seen.
              direction "older" (default) = "Load earlier": items older than the oldest one already shown, still >= start.
              direction "newer" = "what is new since the last poll": items newer than the newest one already shown, <= end
              (when more than `limit` are new, the oldest of them come first and `more` is true - poll again).
              Every answer returns an updated cursor that keeps the other bound, so the caller always stores just the last one.
  limit       1..200 (default 100).
  area_id / device_id / entity_ids / user_id (the person who did it) / kinds (activity_util.KINDS) narrow the feed.
Result: {items:[{ts, kind, key, args, subject{type,id,name,area}, actor{type,id,name}}], cursor, more}  (items newest first)
"""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.helpers import area_registry as ar, device_registry as dr, entity_registry as er
from homeassistant.util import dt as dt_util

from . import activity_util as au
from .entities import _cap, _sees

_LOGGER = logging.getLogger(__name__)
_entities = _cap("entities", "Not allowed to see the activity")
MAX_WINDOW = timedelta(days=31)
PAD = timedelta(milliseconds=1)


def _info_lookup(hass, ok):
    ereg, dreg, areg = er.async_get(hass), dr.async_get(hass), ar.async_get(hass)
    cache: dict[str, dict[str, Any] | None] = {}

    def info(eid: str) -> dict[str, Any] | None:
        if eid in cache:
            return cache[eid]
        e = ereg.async_get(eid)
        st = hass.states.get(eid)
        if e is None and st is None:
            cache[eid] = None if ok(eid) else {"hidden": True}
            return cache[eid]
        if not ok(eid):                      # also as the cause of a change: then the hub did it, without a name
            cache[eid] = {"hidden": True}
            return cache[eid]
        dev = dreg.async_get(e.device_id) if e is not None and e.device_id else None
        area_id = (e.area_id if e is not None else None) or (dev.area_id if dev is not None else None)
        area = areg.async_get_area(area_id) if area_id else None
        name = ((e.name if e is not None else None) or (st.attributes.get("friendly_name") if st else None)
                or (e.original_name if e is not None else None))
        cache[eid] = {
            "name": name,
            "area": area.name if area else None,
            "area_id": area_id,
            "device_id": dev.id if dev is not None else None,
            "device_name": (dev.name_by_user or dev.name) if dev is not None else None,
            "device_class": (st.attributes.get("device_class") if st else None) or (e.device_class or e.original_device_class if e is not None else None),
            "platform": e.platform if e is not None else None,
            "hidden": False,
        }
        return cache[eid]

    return info


async def _user_lookup(hass, viewer):
    users = {u.id: u for u in await hass.auth.async_get_users()}
    from . import _role
    viewer_is_vendor = _role(hass, viewer) == "superadmin"

    def user(uid: str) -> dict[str, Any] | None:
        u = users.get(uid)
        if u is None or u.system_generated:
            return None
        if not viewer_is_vendor and _role(hass, u) == "superadmin":   # the vendor account stays anonymous (as in users_list)
            return {"type": "support", "id": None, "name": None}
        return {"type": "person", "id": u.id, "name": u.name}

    return user, users, _role


def _area_entities(hass, area_id: str) -> list[str]:
    ereg, dreg = er.async_get(hass), dr.async_get(hass)
    out = []
    for e in ereg.entities.values():
        a = e.area_id
        if a is None and e.device_id:
            d = dreg.async_get(e.device_id)
            a = d.area_id if d else None
        if a == area_id:
            out.append(e.entity_id)
    return out


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/activity",
    vol.Required("start"): str,
    vol.Optional("end"): vol.Any(None, str),
    vol.Optional("cursor"): vol.Any(None, str),
    vol.Optional("direction", default="older"): vol.In(("older", "newer")),
    vol.Optional("limit", default=au.DEFAULT_LIMIT): vol.All(int, vol.Range(min=1, max=au.MAX_LIMIT)),
    vol.Optional("area_id"): vol.Any(None, str),
    vol.Optional("device_id"): vol.Any(None, str),
    vol.Optional("entity_ids"): vol.Any(None, vol.All([str], vol.Length(max=50))),
    vol.Optional("user_id"): vol.Any(None, str),
    vol.Optional("kinds"): vol.Any(None, vol.All([vol.In(au.KINDS)], vol.Length(max=len(au.KINDS)))),
})
@websocket_api.async_response
@_entities
async def ws_activity(hass, connection, msg):
    now = dt_util.utcnow()
    start = dt_util.parse_datetime(msg["start"])
    end = dt_util.parse_datetime(msg["end"]) if msg.get("end") else now
    if start is None or end is None:
        connection.send_error(msg["id"], "invalid", "start and end must be ISO-8601 times")
        return
    start, end = dt_util.as_utc(start), min(dt_util.as_utc(end), now)
    if end - start > MAX_WINDOW:
        start = end - MAX_WINDOW
    try:
        cursor = au.decode_cursor(msg.get("cursor"))
    except ValueError:
        connection.send_error(msg["id"], "invalid", "Unknown cursor")
        return
    limit, direction = msg["limit"], msg["direction"]
    kinds = set(msg.get("kinds") or ()) or None
    # narrow the time window to what the cursor still allows
    q_start, q_end = start, end
    if cursor and direction == "newer" and cursor.get("n"):
        q_start = max(start, dt_util.utc_from_timestamp(cursor["n"][0]) - PAD)
    elif cursor and cursor.get("o"):
        q_end = min(end, dt_util.utc_from_timestamp(cursor["o"][0]) + PAD)
    ok = _sees(hass, connection.user)
    empty = {"items": [], "cursor": au.encode_cursor(cursor or {"n": None, "o": None}), "more": False}
    if q_start >= q_end:
        connection.send_result(msg["id"], empty)
        return

    # which entities / devices
    entity_ids: list[str] | None = list(msg["entity_ids"]) if msg.get("entity_ids") else None
    device_ids = [msg["device_id"]] if msg.get("device_id") else None
    if msg.get("area_id"):
        in_area = _area_entities(hass, msg["area_id"])
        entity_ids = [e for e in entity_ids if e in set(in_area)] if entity_ids is not None else in_area
        if not entity_ids:
            connection.send_result(msg["id"], empty)
            return
        if device_ids:   # device + area: entities of that device inside the area
            ereg = er.async_get(hass)
            entity_ids = [e for e in entity_ids if (x := ereg.async_get(e)) is not None and x.device_id == msg["device_id"]]
            device_ids = None
            if not entity_ids:
                connection.send_result(msg["id"], empty)
                return
    if entity_ids is not None:
        entity_ids = [e for e in entity_ids if not au.entity_hidden(e) and ok(e)]
        if not entity_ids and not device_ids:
            connection.send_result(msg["id"], empty)
            return

    info = _info_lookup(hass, ok)
    user, users, role_of = await _user_lookup(hass, connection.user)
    want_hub_rows = kinds is None or bool(kinds - {"sign_in"})
    rows: list[dict[str, Any]] = []
    if want_hub_rows:
        try:
            rows = await _logbook_rows(hass, q_start, q_end, entity_ids, device_ids)
        except Exception:  # noqa: BLE001
            _LOGGER.warning("activity: logbook query failed", exc_info=True)
            connection.send_error(msg["id"], "unavailable", "The activity history is not available right now")
            return
    items = []
    for row in rows:
        it = au.map_row(row, info, user)
        if it is not None and au.keep(it, kinds, msg.get("user_id")):
            items.append(it)

    # sign-ins: only in the unfiltered (whole home) view, visible by the same privacy rule as the sign-in history page
    if (kinds is None or "sign_in" in kinds) and not (entity_ids or device_ids or msg.get("area_id")):
        items.extend(_sign_ins(hass, connection.user, role_of, q_start.timestamp(), q_end.timestamp(), kinds, msg.get("user_id")))

    sel, new_cursor, more = au.page(items, cursor, direction, limit)
    connection.send_result(msg["id"], {"items": au.finish(sel), "cursor": au.encode_cursor(new_cursor), "more": more})


def _sign_ins(hass, viewer, role_of, t0: float, t1: float, kinds, user_id) -> list[dict[str, Any]]:
    svc = hass.data.get("hub_mgmt", {}).get("logins")
    if svc is None:
        return []
    role = role_of(hass, viewer)
    out = []
    for e in reversed(svc.log.entries):
        if e["ts"] < t0:
            break
        if e["ts"] > t1 or not svc.log.visible(e, viewer.id, role):
            continue
        it = au.sign_in_item(svc.log.present(e, role))
        if it is not None and au.keep(it, kinds, user_id):
            out.append(it)
    return out


async def _logbook_rows(hass, start, end, entity_ids, device_ids) -> list[dict[str, Any]]:
    """The logbook's own query (homeassistant.components.logbook.processor.EventProcessor), in the recorder's executor."""
    from homeassistant.components.logbook.helpers import async_determine_event_types, async_filter_entities
    from homeassistant.components.logbook.processor import EventProcessor
    from homeassistant.components.recorder import get_instance

    if entity_ids:
        entity_ids = async_filter_entities(hass, entity_ids)
        if not entity_ids and not device_ids:
            return []
    event_types = async_determine_event_types(hass, entity_ids, device_ids)
    proc = EventProcessor(hass, event_types, entity_ids or None, device_ids or None, None,
                          timestamp=True, include_entity_name=False)
    return await get_instance(hass).async_add_executor_job(proc.get_events, start, end)


COMMANDS = (ws_activity,)
