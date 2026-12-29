"""Hub Mgmt: Home (favourites + rooms) and the one-time import of old dashboards (TEZ-636 P2-C).

  hub_mgmt/home_get     any portal role (`profile` cap): the caller's Home layout (own, else the household default);
                        owners also get the household default, the favourites sets and the import banner flag
  hub_mgmt/home_set     scope "me": any portal role, own layout; scope "household": `system` cap (owner)
  hub_mgmt/home_import  `system` cap (owner): {dry_run, dashboards?, target}. Reads the dashboards in-process and returns
                        counts only (the browser never gets their JSON). Applying it writes hub_mgmt storage, never the dashboards.
Pure logic in home_util.py (unit-tested). Layouts live in .storage/hub_mgmt (key "home"), so they are in every backup.
"""
from __future__ import annotations

import logging
import time
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.helpers import area_registry as ar, entity_registry as er

from . import ent_util, home_util as hu
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_any_role = _cap("profile", "Not allowed")
_owner = _cap("system", "Only the owner can do this")
_BANNER_TTL = 600


def _store(hass) -> dict[str, Any]:
    from . import DOMAIN
    return hass.data[DOMAIN]


def _visible(hass, user=None):
    """user None: the owner's import, every entity."""
    from .entities import _sees
    ereg, sees = er.async_get(hass), _sees(hass, user) if user is not None else (lambda _eid: True)

    def ok(eid: str) -> bool:
        dom = eid.split(".", 1)[0]
        if dom in ent_util.HARD_DENY_DOMAINS:
            return False
        ent = ereg.async_get(eid)
        if ent is not None and (ent.platform, dom) in ent_util.HARD_DENY_PLATFORM_DOMAIN:
            return False
        return (hass.states.get(eid) is not None or ent is not None) and sees(eid)
    return ok


def _areas(hass) -> list[tuple[str, str]]:
    return sorted(((a.id, a.name) for a in ar.async_get(hass).areas.values()), key=lambda x: x[1].casefold())


async def _dashboards(hass) -> list[dict[str, Any]]:
    """Every dashboard with its saved config (None = auto-generated or unreadable). Read-only."""
    ll = hass.data.get("lovelace")
    dashes = getattr(ll, "dashboards", None) or (ll.get("dashboards") if isinstance(ll, dict) else None) or {}
    out = []
    for url_path, dash in dashes.items():
        if url_path is None and "lovelace" in dashes:
            continue        # 2026.12+: the old default moved to the "lovelace" dashboard; the None slot is the empty auto one
        try:
            cfg = await dash.async_load(False)
        except Exception:  # noqa: BLE001 - ConfigNotFound (auto-generated), YAML errors, recovery mode
            cfg = None
        item = getattr(dash, "config", None) or {}
        title = item.get("title") if url_path else ((cfg or {}).get("title") if isinstance(cfg, dict) else None)
        out.append({"id": url_path or "default", "url_path": url_path, "title": title or ("Home" if not url_path else url_path), "config": cfg})
    return out


async def _scan(hass) -> list[dict[str, Any]]:
    vis = _visible(hass)
    areas = {a for a, _ in _areas(hass)}
    rows = []
    for d in await _dashboards(hass):
        rows.append(hu.scan_dashboard(d["id"], d["title"], d["url_path"], d["config"], vis, areas.__contains__))
    rows.sort(key=lambda r: ({"import": 0, "empty": 1, "vendor": 2}[r["status"]], r["title"].casefold()))
    return rows


async def _banner(hass, st: dict[str, Any]) -> bool:
    """Owner banner: shown until an import is done or "Not now" is chosen, and only if there is something to import."""
    home = st["home"]
    if home["import_done"] or home["banner_dismissed"]:
        return False
    cache = st.get("home_banner_cache")
    if cache and time.time() - cache[0] < _BANNER_TTL:
        return cache[1]
    try:
        has = any(r["status"] == "import" for r in await _scan(hass))
    except Exception:  # noqa: BLE001
        _LOGGER.debug("dashboard scan failed", exc_info=True)
        has = False
    st["home_banner_cache"] = (time.time(), has)
    return has


def _tile(hass, eid: str, e, role: str) -> dict[str, Any]:
    """One Home tile: what the device-tile header needs (same command gate as the device page). No attributes beyond the
    control ones, no platform name. `device_id` opens the device sheet (None = no sheet)."""
    from .api_bridge import commands_for
    from .entities import NO_DEVICE, _ent_name
    st = hass.states.get(eid)
    dom = eid.split(".", 1)[0]
    ok, _ = ent_util.control_allowed(role, dom, e.platform if e else None)
    cmds = commands_for(dom) if ok and st is not None and not (e and e.disabled_by) else []
    if e is not None:
        name = _ent_name(hass, e)
        dev = e.device_id or (NO_DEVICE if dom not in ent_util.HARD_DENY_DOMAINS else None)
    else:
        name = (st.attributes.get("friendly_name") if st else None) or eid
        dev = None
    return {"entity_id": eid, "name": ent_util.brand(name), "domain": dom,
            "state": st.state if st else None, "ctl": ent_util.control_attrs(st.attributes) if st else {}, "attrs": {},
            "unit": (st.attributes.get("unit_of_measurement") if st else None), "commands": [c for c in cmds if c != "snapshot"],
            "device_id": dev, "disabled": bool(e and e.disabled_by), "changed": st.last_changed.isoformat() if st else None}


def _tiles(hass, user, page: dict[str, Any]) -> dict[str, Any]:
    """Live tile data for the favourites and for every shown room (adds `entities` + `temperature` to each room in place)."""
    from homeassistant.helpers import device_registry as dr
    from .entities import _role
    from .areas import _area_of_entity
    ereg, dreg = er.async_get(hass), dr.async_get(hass)
    role = _role(hass, user)
    vis = _visible(hass, user)
    shown = {r["area_id"] for r in page["rooms"] if r["shown"]}
    per_room: dict[str, list[dict[str, Any]]] = {}
    for e in ereg.entities.values():
        dom = e.entity_id.split(".", 1)[0]
        if dom not in hu.ROOM_TILE_DOMAINS and dom != "sensor":
            continue
        aid = _area_of_entity(e, dreg)
        if aid not in shown or not vis(e.entity_id):
            continue
        st = hass.states.get(e.entity_id)
        per_room.setdefault(aid, []).append({
            "entity_id": e.entity_id, "domain": dom, "name": (e.name or e.original_name or e.entity_id),
            "primary": e.disabled_by is None and e.hidden_by is None and e.entity_category is None,
            "device_class": (st.attributes.get("device_class") if st else None) or e.original_device_class})
    want: list[str] = list(page["favourites"])
    for r in page["rooms"]:
        ids, temp = hu.room_pick(per_room.get(r["area_id"], [])) if r["shown"] else ([], None)
        r["entities"] = ids
        r["temperature"] = None
        if temp:
            s = hass.states.get(temp)
            try:
                r["temperature"] = {"value": round(float(s.state), 1), "unit": s.attributes.get("unit_of_measurement") or "°"}
            except (AttributeError, TypeError, ValueError):
                pass
        want += ids
    tiles: dict[str, Any] = {}
    for eid in want:
        if eid not in tiles and len(tiles) < hu.MAX_TILES:
            tiles[eid] = _tile(hass, eid, ereg.async_get(eid), role)
    return tiles


def _candidates(hass, user) -> list[dict[str, Any]]:
    """What Edit Home offers as favourites: every visible, enabled, primary entity that can be a tile (name, domain, room).
    Read through home_get so that every portal role can choose its own favourites (D-C2) without the `entities` cap."""
    from homeassistant.helpers import device_registry as dr
    from .entities import _ent_name
    from .areas import _area_of_entity
    ereg, dreg, vis = er.async_get(hass), dr.async_get(hass), _visible(hass, user)
    out = []
    for e in ereg.entities.values():
        dom = e.entity_id.split(".", 1)[0]
        if dom not in hu.ROOM_TILE_DOMAINS or e.disabled_by or e.hidden_by or e.entity_category or not vis(e.entity_id):
            continue
        out.append({"entity_id": e.entity_id, "name": ent_util.brand(_ent_name(hass, e)), "domain": dom,
                    "area_id": _area_of_entity(e, dreg)})
    out.sort(key=lambda r: (r["name"] or "").casefold())
    return out[:hu.MAX_TILES]


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/home_get", vol.Optional("tiles", default=True): bool,
                                  vol.Optional("candidates", default=False): bool})
@websocket_api.async_response
@_any_role
async def ws_home_get(hass, connection, msg):
    from . import _has_cap
    st = _store(hass)
    home = st["home"]
    vis, areas = _visible(hass, connection.user), _areas(hass)
    scope, lay = hu.effective(home, connection.user.id)
    out: dict[str, Any] = {"scope": scope, **hu.view(lay, areas, vis), "can_household": _has_cap(hass, connection.user, "system")}
    if msg["tiles"]:
        out["tiles"] = _tiles(hass, connection.user, out)
    if msg["candidates"]:
        out["candidates"] = _candidates(hass, connection.user)
    out["sets"] = [{"id": s["id"], "title": s["title"], "favourites": [e for e in s["favourites"] if vis(e)], "rooms": s["rooms"]}
                   for s in home["sets"]]
    if out["can_household"]:
        out["household"] = hu.view(home["household"], areas, vis) if home["household"] is not None else None
        out["import"] = {"done": home["import_done"], "banner": await _banner(hass, st)}
    connection.send_result(msg["id"], out)


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/home_set",
    vol.Optional("scope", default="me"): vol.In(("me", "household")),
    vol.Optional("favourites"): list,
    vol.Optional("rooms"): list,
    vol.Optional("clear", default=False): bool,
    vol.Optional("banner_dismissed"): bool,
})
@websocket_api.async_response
@_any_role
async def ws_home_set(hass, connection, msg):
    from . import _has_cap, _save
    st = _store(hass)
    home = st["home"]
    owner = _has_cap(hass, connection.user, "system")
    if (msg["scope"] == "household" or "banner_dismissed" in msg) and not owner:
        connection.send_error(msg["id"], "unauthorized", "Only the owner can change the household Home")
        return
    # a call with only banner_dismissed ("Not now" on Home) must not save a layout: that would turn the owner's
    # household default into an own copy (scope "me") or rewrite the household default
    layout = msg["clear"] or "favourites" in msg or "rooms" in msg
    if layout:
        if msg["scope"] == "me":
            cur = home["users"].get(connection.user.id) or hu.effective(home, connection.user.id)[1]
        else:
            cur = home["household"] or {"favourites": [], "rooms": []}
        new = {"favourites": msg.get("favourites", cur["favourites"]), "rooms": msg.get("rooms", cur["rooms"])}
        try:
            lay = hu.clean_layout(new)
        except ValueError as err:
            connection.send_error(msg["id"], "invalid", str(err))
            return
        if msg["scope"] == "me":
            if msg["clear"]:
                home["users"].pop(connection.user.id, None)
            else:
                home["users"][connection.user.id] = lay
        else:
            home["household"] = None if msg["clear"] else lay
            _audit(hass, connection.user, "home_household", "home", "ok", {"favourites": len(lay["favourites"]), "clear": msg["clear"]})
    if "banner_dismissed" in msg:
        home["banner_dismissed"] = msg["banner_dismissed"]
    await _save(hass)
    connection.send_result(msg["id"], {"ok": True, "scope": hu.effective(home, connection.user.id)[0]})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/home_import",
    vol.Optional("dry_run", default=True): bool,
    vol.Optional("dashboards"): vol.All([vol.All(str, vol.Length(min=1, max=120))], vol.Length(max=50)),
    vol.Optional("target", default="household"): vol.In(("household", "sets")),
})
@websocket_api.async_response
@_owner
async def ws_home_import(hass, connection, msg):
    from . import _save
    st = _store(hass)
    rows = await _scan(hass)
    out: dict[str, Any] = {"dashboards": [hu.preview_row(r) for r in rows]}
    if msg["dry_run"]:
        connection.send_result(msg["id"], out)
        return
    pick = set(msg["dashboards"]) if "dashboards" in msg else None
    chosen = [r for r in rows if pick is None or r["id"] in pick]
    new, res = hu.apply_import(st["home"], chosen, msg["target"])
    st["home"] = new
    st.pop("home_banner_cache", None)
    await _save(hass)
    _audit(hass, connection.user, "home_import", msg["target"], "ok", res)
    out["result"] = res
    connection.send_result(msg["id"], out)


COMMANDS = (ws_home_get, ws_home_set, ws_home_import)
