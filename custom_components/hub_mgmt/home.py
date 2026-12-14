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


def _visible(hass):
    ereg = er.async_get(hass)

    def ok(eid: str) -> bool:
        dom = eid.split(".", 1)[0]
        if dom in ent_util.HARD_DENY_DOMAINS:
            return False
        ent = ereg.async_get(eid)
        if ent is not None and (ent.platform, dom) in ent_util.HARD_DENY_PLATFORM_DOMAIN:
            return False
        return hass.states.get(eid) is not None or ent is not None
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


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/home_get"})
@websocket_api.async_response
@_any_role
async def ws_home_get(hass, connection, msg):
    from . import _has_cap
    st = _store(hass)
    home = st["home"]
    vis, areas = _visible(hass), _areas(hass)
    scope, lay = hu.effective(home, connection.user.id)
    out: dict[str, Any] = {"scope": scope, **hu.view(lay, areas, vis), "can_household": _has_cap(hass, connection.user, "system")}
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
