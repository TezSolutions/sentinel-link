"""Hub Mgmt P2-D: People & places for the node portal (TEZ-640, plan TEZ-636 p2d-plan rev 1 §3).

hub_mgmt/places (cap `entities`): people with Home / Away / place name and places with their radius. Coordinates, ids,
linked users and tracking devices only in the owner's answer (cap `system`, D-D3 a).
Owner writes (D-D5): place_save / place_delete (places stored on the hub; the home place comes from System › Settings and
places defined in the hub's configuration file are read-only) and person_save (link a user and the devices that track them).
"""
from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.helpers import entity_registry as er

from . import places_util as pu
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_entities = _cap("entities", "Not allowed to see people and places")
_system = _cap("system", "Only the owner can change people and places")


def _is_owner(hass, user) -> bool:
    from . import _has_cap
    return _has_cap(hass, user, "system")


def _zones(hass):
    """The hub's stored places. Hubs before 2026.9 keep the collection itself there, not an object around it (TEZ-1019)."""
    z = hass.data.get("zone")
    return z if hasattr(z, "async_create_item") else getattr(z, "storage_collection", None)


def _persons(hass):
    return getattr(hass.data.get("person"), "storage_collection", None)


def _zone_storage_ids(hass) -> dict[str, str]:
    """zone entity_id -> storage item id, for places stored on the hub."""
    coll = _zones(hass)
    if coll is None:
        return {}
    reg = er.async_get(hass)
    out = {}
    for item in coll.async_items():
        eid = reg.async_get_entity_id("zone", "zone", item["id"])
        if eid:
            out[eid] = item["id"]
    return out


def _user_visible(hass, caller, u) -> bool:
    from . import _role
    if u.system_generated:
        return False
    return not (_role(hass, u) == "superadmin" and _role(hass, caller) != "superadmin")


async def collect(hass, caller) -> dict[str, Any]:
    owner = _is_owner(hass, caller)
    storage = _zone_storage_ids(hass)
    zones, names = [], set()
    for st in hass.states.async_all("zone"):
        a = st.attributes
        home = st.entity_id == "zone.home"
        name = str(a.get("friendly_name") or st.name)
        if not home:
            names.add(name)
        zones.append({"id": storage.get(st.entity_id) or st.entity_id, "home": home, "name": name, "radius": a.get("radius"),
                      "passive": a.get("passive"), "latitude": a.get("latitude"), "longitude": a.get("longitude"),
                      "editable": st.entity_id in storage})
    users = {u.id: u for u in await hass.auth.async_get_users()}
    pcoll = _persons(hass)
    stored = {item["id"]: item for item in pcoll.async_items()} if pcoll is not None else {}
    reg = er.async_get(hass)
    people = []
    for st in hass.states.async_all("person"):
        a = st.attributes
        ent = reg.async_get(st.entity_id)
        pid = (ent.unique_id if ent else None) or a.get("id")
        item = stored.get(pid)
        uid = (item or {}).get("user_id") or a.get("user_id")
        u = users.get(uid) if uid else None
        trackers = list((item or {}).get("device_trackers") or a.get("device_trackers") or [])
        people.append(pu.person_view({
            "id": pid, "name": str(a.get("friendly_name") or st.name), "state": st.state, "place_names": names,
            "since": st.last_changed.isoformat(), "user_id": uid if u and _user_visible(hass, caller, u) else None,
            "user_name": u.name if u and _user_visible(hass, caller, u) else None,
            "trackers": [{"entity_id": t, "name": _name(hass, t)} for t in trackers], "editable": item is not None,
            "latitude": a.get("latitude"), "longitude": a.get("longitude")}, owner))
    people.sort(key=lambda p: p["name"].casefold())
    # people there now: counted from the same presence the page shows (the zone's own counter can lag a place edit)
    for z in zones:
        z["people"] = pu.count_at(people, z["home"], z["name"])
    places = [pu.place_view(z, owner) for z in zones]
    places.sort(key=lambda p: (not p["home"], (p["name"] or "").casefold()))
    out: dict[str, Any] = {"people": people, "places": places}
    if owner:
        out["users"] = sorted(({"id": u.id, "name": u.name} for u in users.values() if _user_visible(hass, caller, u)),
                              key=lambda x: (x["name"] or "").casefold())
        out["trackers"] = sorted(({"entity_id": s.entity_id, "name": _name(hass, s.entity_id)}
                                  for s in hass.states.async_all("device_tracker")), key=lambda x: x["name"].casefold())
        out["can_edit_places"] = _zones(hass) is not None
        out["can_edit_people"] = pcoll is not None
    return out


def _name(hass, eid: str) -> str:
    st = hass.states.get(eid)
    return str((st.attributes.get("friendly_name") if st else None) or eid)[:80]


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/places"})
@websocket_api.async_response
@_entities
async def ws_places(hass, connection, msg):
    connection.send_result(msg["id"], await collect(hass, connection.user))


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/place_save", vol.Optional("place_id"): str, vol.Required("place"): dict})
@websocket_api.async_response
@_system
async def ws_place_save(hass, connection, msg):
    coll = _zones(hass)
    if coll is None:
        connection.send_error(msg["id"], "unavailable", "Places are not available on this hub")
        return
    try:
        data = pu.clean_place(msg["place"])
    except pu.Invalid as err:
        connection.send_error(msg["id"], "invalid", str(err))
        return
    pid = msg.get("place_id")
    items = {i["id"]: i for i in coll.async_items()}
    if pid and pid not in items:
        connection.send_error(msg["id"], "not_found", "That place cannot be edited here")
        return
    if not pid and len(items) >= pu.MAX_PLACES:
        connection.send_error(msg["id"], "limit", f"At most {pu.MAX_PLACES} places")
        return
    others = [str(s.attributes.get("friendly_name") or s.name) for s in hass.states.async_all("zone")
              if s.entity_id != "zone.home" and not (pid and _zone_storage_ids(hass).get(s.entity_id) == pid)]
    if pu.duplicate(data["name"], others):
        connection.send_error(msg["id"], "duplicate", "A place with that name already exists")
        return
    try:
        item = await coll.async_update_item(pid, data) if pid else await coll.async_create_item(data)
    except Exception as err:  # noqa: BLE001
        _LOGGER.info("place rejected: %s", err)
        connection.send_error(msg["id"], "rejected", "The hub rejected that place")
        return
    _audit(hass, connection.user, "place_save", item["id"], "ok", {"new": not pid})
    connection.send_result(msg["id"], {"id": item["id"]})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/place_delete", vol.Required("place_id"): str})
@websocket_api.async_response
@_system
async def ws_place_delete(hass, connection, msg):
    coll = _zones(hass)
    if coll is None or msg["place_id"] not in {i["id"] for i in coll.async_items()}:
        connection.send_error(msg["id"], "not_found", "That place cannot be removed here")
        return
    await coll.async_delete_item(msg["place_id"])
    _audit(hass, connection.user, "place_delete", msg["place_id"], "ok")
    connection.send_result(msg["id"], {"ok": True})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/person_save", vol.Optional("person_id"): str, vol.Required("name"): str,
    vol.Optional("user_id"): vol.Any(str, None), vol.Optional("device_trackers"): [str],
})
@websocket_api.async_response
@_system
async def ws_person_save(hass, connection, msg):
    coll = _persons(hass)
    if coll is None:
        connection.send_error(msg["id"], "unavailable", "People are not available on this hub")
        return
    try:
        name = pu.clean_name(msg["name"])
        trackers = pu.clean_trackers(msg.get("device_trackers"), {s.entity_id for s in hass.states.async_all("device_tracker")})
    except pu.Invalid as err:
        connection.send_error(msg["id"], "invalid", str(err))
        return
    pid = msg.get("person_id")
    items = {i["id"]: i for i in coll.async_items()}
    if pid and pid not in items:
        connection.send_error(msg["id"], "not_found", "That person cannot be edited here")
        return
    if not pid and len(items) >= pu.MAX_PERSONS:
        connection.send_error(msg["id"], "limit", f"At most {pu.MAX_PERSONS} people")
        return
    if pu.duplicate(name, [i.get("name") for k, i in items.items() if k != pid]):
        connection.send_error(msg["id"], "duplicate", "A person with that name already exists")
        return
    data: dict[str, Any] = {"name": name, "device_trackers": trackers}
    if "user_id" in msg:
        uid = msg["user_id"]
        if uid is not None:
            u = await hass.auth.async_get_user(uid)
            if u is None or not _user_visible(hass, connection.user, u):
                connection.send_error(msg["id"], "invalid", "Unknown user")
                return
            if any(i.get("user_id") == uid for k, i in items.items() if k != pid):
                connection.send_error(msg["id"], "duplicate", "That user is already linked to another person")
                return
        data["user_id"] = uid
    elif pid:
        data["user_id"] = items[pid].get("user_id")
    try:
        item = await coll.async_update_item(pid, data) if pid else await coll.async_create_item(data)
    except Exception as err:  # noqa: BLE001
        _LOGGER.info("person rejected: %s", err)
        connection.send_error(msg["id"], "rejected", "The hub rejected that change")
        return
    _audit(hass, connection.user, "person_save", item["id"], "ok", {"new": not pid, "trackers": len(trackers)})
    connection.send_result(msg["id"], {"id": item["id"]})


COMMANDS = (ws_places, ws_place_save, ws_place_delete, ws_person_save)
