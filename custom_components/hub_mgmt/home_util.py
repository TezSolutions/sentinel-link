"""Pure helpers for Home (favourites + rooms) and the one-time import of old dashboards (no hub-core imports, unit-tested).

Storage (inside .storage/hub_mgmt, key "home"):
  {"version": 1, "users": {user_id: LAYOUT}, "household": LAYOUT | None, "sets": [SET], "import_done": bool, "banner_dismissed": bool}
  LAYOUT = {"favourites": [entity_id], "rooms": [{"area_id": str, "shown": bool, "order": int}]}
  SET    = {"id": str, "title": str, "favourites": [entity_id], "rooms": [area_id]}

Import (TEZ-614 D3, accepted): each dashboard's cards become favourites (in card order, duplicates dropped) and its area cards
become rooms shown on Home. Card layout is not kept. Our own dashboards (Admin, Music) and web-page-only views are skipped.
The dashboards themselves are only read, never written, so the import gives the same result every time it runs.
"""
from __future__ import annotations

import re
from typing import Any, Callable

HOME_VERSION = 1
MAX_FAVOURITES = 200
MAX_ROOMS = 100
MAX_SETS = 20
ENTITY_RE = re.compile(r"^[a-z0-9_]{1,64}\.[a-z0-9_]{1,200}$")
AREA_RE = re.compile(r"^[A-Za-z0-9_\-]{1,100}$")

# Dashboards written by the product (tez-admin-dash / tez-music-dash in the image repo), skipped by url_path or marker
VENDOR_KEYS = frozenset({"admin", "dashboard-music", "intercom"})
VENDOR_MARKER = "tez_managed"

# card type -> how it is carried over
ENTITY_CARDS = frozenset({"entity", "entities", "tile", "button", "light", "thermostat", "glance", "media-control", "humidifier",
                          "gauge", "sensor", "alarm-panel", "weather-forecast", "plant-status", "statistic", "heading",
                          "picture-entity", "picture-glance", "entity-button"})
STACK_CARDS = frozenset({"vertical-stack", "horizontal-stack", "grid"})
SKIP_KIND = {
    "iframe": "web page", "markdown": "text", "map": "chart or map", "history-graph": "chart or map",
    "statistics-graph": "chart or map", "logbook": "chart or map", "calendar": "chart or map", "todo-list": "text",
    "shopping-list": "text", "picture": "text", "picture-elements": "custom card",
}
CAMERA_CUSTOM = ("custom:advanced-camera-card", "custom:frigate-card", "custom:webrtc-camera")
NO_FAVOURITE_DOMAINS = frozenset({"camera"})       # cameras stay in the Cameras section


# ------------------------------------------------------------------------------------------------- layout
def empty_store() -> dict[str, Any]:
    return {"version": HOME_VERSION, "users": {}, "household": None, "sets": [], "import_done": False, "banner_dismissed": False}


def load_store(raw: Any) -> dict[str, Any]:
    """Migrate / repair whatever is in storage into the current shape (never raises)."""
    out = empty_store()
    if not isinstance(raw, dict):
        return out
    users = raw.get("users") if isinstance(raw.get("users"), dict) else {}
    for uid, lay in users.items():
        if isinstance(uid, str):
            try:
                out["users"][uid] = clean_layout(lay)
            except ValueError:
                continue
    if raw.get("household") is not None:
        try:
            out["household"] = clean_layout(raw["household"])
        except ValueError:
            pass
    for s in raw.get("sets") or ():
        try:
            out["sets"].append(clean_set(s))
        except ValueError:
            continue
    out["sets"] = out["sets"][:MAX_SETS]
    out["import_done"] = bool(raw.get("import_done"))
    out["banner_dismissed"] = bool(raw.get("banner_dismissed"))
    return out


def _dedupe(xs):
    seen, out = set(), []
    for x in xs:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def clean_favourites(v: Any) -> list[str]:
    if not isinstance(v, list):
        raise ValueError("favourites must be a list")
    if any(not isinstance(x, str) or not ENTITY_RE.match(x) for x in v):
        raise ValueError("Bad entity id")
    out = _dedupe(v)
    if len(out) > MAX_FAVOURITES:
        raise ValueError("Too many favourites")
    return out


def clean_rooms(v: Any) -> list[dict[str, Any]]:
    if not isinstance(v, list):
        raise ValueError("rooms must be a list")
    if len(v) > MAX_ROOMS:
        raise ValueError("Too many rooms")
    out, seen = [], set()
    for i, r in enumerate(v):
        if not isinstance(r, dict) or not isinstance(r.get("area_id"), str) or not AREA_RE.match(r["area_id"]):
            raise ValueError("Bad room")
        if r["area_id"] in seen:
            continue
        seen.add(r["area_id"])
        order = r.get("order", i)
        out.append({"area_id": r["area_id"], "shown": bool(r.get("shown", True)),
                    "order": int(order) if isinstance(order, (int, float)) and not isinstance(order, bool) else i})
    out.sort(key=lambda r: r["order"])
    for i, r in enumerate(out):
        r["order"] = i
    return out


def clean_layout(v: Any) -> dict[str, Any]:
    if not isinstance(v, dict):
        raise ValueError("Bad layout")
    return {"favourites": clean_favourites(v.get("favourites", [])), "rooms": clean_rooms(v.get("rooms", []))}


def clean_set(v: Any) -> dict[str, Any]:
    if not isinstance(v, dict) or not isinstance(v.get("id"), str) or not isinstance(v.get("title"), str):
        raise ValueError("Bad set")
    rooms = [a for a in (v.get("rooms") or []) if isinstance(a, str) and AREA_RE.match(a)]
    return {"id": v["id"][:64], "title": v["title"][:80], "favourites": clean_favourites(v.get("favourites", [])),
            "rooms": _dedupe(rooms)[:MAX_ROOMS]}


def effective(store: dict[str, Any], user_id: str) -> tuple[str, dict[str, Any]]:
    """The layout a user sees: their own, else the household default, else empty (rooms only). Returns (scope, layout)."""
    if user_id in store["users"]:
        return "me", store["users"][user_id]
    if store.get("household") is not None:
        return "household", store["household"]
    return "default", {"favourites": [], "rooms": []}


def view(layout: dict[str, Any], areas: list[tuple[str, str]], visible: Callable[[str], bool]) -> dict[str, Any]:
    """Layout for the page: favourites that still exist and may be shown; every area, stored order first, new areas shown at the end."""
    favs = [e for e in layout.get("favourites", []) if visible(e)]
    names = dict(areas)
    rooms = []
    stored = {r["area_id"]: r for r in layout.get("rooms", [])}
    for r in layout.get("rooms", []):
        if r["area_id"] in names:
            rooms.append({"area_id": r["area_id"], "name": names[r["area_id"]], "shown": r["shown"]})
    for aid, nm in areas:
        if aid not in stored:
            rooms.append({"area_id": aid, "name": nm, "shown": True})
    for i, r in enumerate(rooms):
        r["order"] = i
    return {"favourites": favs, "rooms": rooms}


# ------------------------------------------------------------------------------------------------- Home tiles
# What a room panel on Home shows: the controllable entities of the room, in this domain order, then by name.
# Read-only entities (sensors) are reached through the device sheet; the room line shows the first temperature.
ROOM_TILE_DOMAINS = ("light", "switch", "fan", "cover", "climate", "media_player", "lock", "scene", "script", "button")
MAX_ROOM_TILES = 48
MAX_TILES = 400


def room_pick(rows: list[dict[str, Any]]) -> tuple[list[str], str | None]:
    """rows: one per entity in a room {entity_id, name, domain, primary, device_class}. Returns (tile entity ids, temperature entity id).

    `primary` = enabled, not hidden, no entity category. Only primary entities are picked."""
    order = {d: i for i, d in enumerate(ROOM_TILE_DOMAINS)}
    prim = [r for r in rows if r.get("primary")]
    tiles = sorted((r for r in prim if r["domain"] in order),
                   key=lambda r: (order[r["domain"]], str(r.get("name") or "").casefold(), r["entity_id"]))
    temp = sorted((r for r in prim if r["domain"] == "sensor" and r.get("device_class") == "temperature"),
                  key=lambda r: (str(r.get("name") or "").casefold(), r["entity_id"]))
    return [r["entity_id"] for r in tiles[:MAX_ROOM_TILES]], (temp[0]["entity_id"] if temp else None)


# ------------------------------------------------------------------------------------------------- dashboard import
def is_vendor(url_path: str | None, config: Any) -> bool:
    if url_path in VENDOR_KEYS:
        return True
    if isinstance(config, dict):
        if config.get(VENDOR_MARKER):
            return True
        views = config.get("views")
        if isinstance(views, list) and views and all(isinstance(v, dict) and v.get(VENDOR_MARKER) for v in views):
            return True
    return False


def _entity_of(x: Any) -> str | None:
    if isinstance(x, str):
        return x
    if isinstance(x, dict) and isinstance(x.get("entity"), str):
        return x["entity"]
    return None


class _Scan:
    def __init__(self) -> None:
        self.entities: list[str] = []
        self.areas: list[str] = []
        self.skipped: dict[str, int] = {}
        self.cards = 0

    def skip(self, kind: str) -> None:
        self.skipped[kind] = self.skipped.get(kind, 0) + 1

    def ent(self, e: Any) -> None:
        if isinstance(e, str) and ENTITY_RE.match(e) and e.split(".", 1)[0] not in NO_FAVOURITE_DOMAINS:
            self.entities.append(e)

    def card(self, c: Any, depth: int = 0) -> None:
        if not isinstance(c, dict) or depth > 8:
            return
        t = str(c.get("type") or "")
        self.cards += 1
        if t in STACK_CARDS:
            for x in c.get("cards") or ():
                self.card(x, depth + 1)
            return
        if t == "conditional":
            self.card(c.get("card"), depth + 1)
            return
        if t == "area":
            if isinstance(c.get("area"), str):
                self.areas.append(c["area"])
            return
        if t.startswith(CAMERA_CUSTOM) or (t in ("picture-entity", "picture-glance") and _is_camera_only(c)):
            self.skip("camera card")
            return
        if t.startswith("custom:"):
            self.skip("custom card")
            return
        if t in SKIP_KIND or t.startswith("energy-"):
            self.skip(SKIP_KIND.get(t, "chart or map"))
            return
        if t in ENTITY_CARDS or not t:
            before = len(self.entities)
            self.ent(c.get("entity"))
            for x in c.get("entities") or ():
                self.ent(_entity_of(x))
            for b in c.get("badges") or ():
                self.ent(_entity_of(b))
            if t == "heading" and len(self.entities) == before:
                self.cards -= 1        # a heading is just a title
            return
        self.skip("other card")

    def view(self, v: Any) -> None:
        if not isinstance(v, dict) or v.get(VENDOR_MARKER) or "strategy" in v:
            return
        cards = list(v.get("cards") or [])
        for s in v.get("sections") or ():
            if isinstance(s, dict):
                cards += list(s.get("cards") or [])
        if cards and all(isinstance(c, dict) and c.get("type") == "iframe" for c in cards) and not v.get("badges"):
            self.skip("web page")
            return
        for b in v.get("badges") or ():
            self.ent(_entity_of(b))
        for c in cards:
            self.card(c)


def _is_camera_only(c: dict[str, Any]) -> bool:
    ent = c.get("entity") if isinstance(c.get("entity"), str) else ""
    others = [_entity_of(x) for x in (c.get("entities") or [])]
    if c.get("type") == "picture-entity":
        return ent.startswith("camera.") or (not ent and bool(c.get("camera_image")))
    return not [e for e in others if e] and (bool(c.get("camera_image")) or ent.startswith("camera."))


def scan_dashboard(dash_id: str, title: str | None, url_path: str | None, config: Any,
                   exists: Callable[[str], bool], area_exists: Callable[[str], bool]) -> dict[str, Any]:
    """One dashboard in the import preview.
    status: "import" (has something to bring over), "vendor" (ours, skipped), "empty" (auto-generated or nothing usable)."""
    row = {"id": dash_id, "title": (title or "Home")[:80], "status": "empty", "views": 0, "found": [], "missing": [],
           "rooms": [], "skipped": {}}
    if is_vendor(url_path, config):
        row["status"] = "vendor"
        row["views"] = len(config.get("views") or []) if isinstance(config, dict) else 0
        return row
    if not isinstance(config, dict) or "strategy" in config:
        return row
    sc = _Scan()
    views = [v for v in (config.get("views") or []) if isinstance(v, dict)]
    row["views"] = len(views)
    for v in views:
        sc.view(v)
    ents = _dedupe(sc.entities)
    row["found"] = [e for e in ents if exists(e)]
    row["missing"] = [e for e in ents if not exists(e)]
    row["rooms"] = [a for a in _dedupe(sc.areas) if area_exists(a)]
    row["skipped"] = dict(sorted(sc.skipped.items()))
    if row["found"] or row["rooms"]:
        row["status"] = "import"
    return row


def preview_row(row: dict[str, Any]) -> dict[str, Any]:
    """What the browser gets: counts only, never the dashboard's JSON."""
    return {"id": row["id"], "title": row["title"], "status": row["status"], "views": row["views"],
            "devices_found": len(row["found"]), "devices_missing": len(row["missing"]), "rooms": len(row["rooms"]),
            "cards_skipped": row["skipped"], "missing": row["missing"][:50]}


def apply_import(store: dict[str, Any], rows: list[dict[str, Any]], target: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Apply the selected preview rows. target "household": merge into the household default (existing favourites first);
    "sets": one favourites set per dashboard (replacing an earlier import of the same dashboard). Returns (new store, result)."""
    st = load_store(store)
    rows = [r for r in rows if r["status"] == "import"]
    nfav = 0
    if target == "household":
        cur = st["household"] or {"favourites": [], "rooms": []}
        favs = _dedupe(cur["favourites"] + [e for r in rows for e in r["found"]])[:MAX_FAVOURITES]
        nfav = len(favs) - len(cur["favourites"])
        rooms = list(cur["rooms"])
        have = {x["area_id"] for x in rooms}
        for a in _dedupe(a for r in rows for a in r["rooms"]):
            if a in have:
                for x in rooms:
                    if x["area_id"] == a:
                        x["shown"] = True
            else:
                rooms.append({"area_id": a, "shown": True, "order": len(rooms)})
        st["household"] = clean_layout({"favourites": favs, "rooms": rooms})
    elif target == "sets":
        for r in rows:
            sid = "import-" + re.sub(r"[^a-z0-9_-]", "-", r["id"].lower())[:50]
            s = clean_set({"id": sid, "title": r["title"], "favourites": r["found"][:MAX_FAVOURITES], "rooms": r["rooms"]})
            st["sets"] = [x for x in st["sets"] if x["id"] != sid] + [s]
            nfav += len(s["favourites"])
        st["sets"] = st["sets"][-MAX_SETS:]
    else:
        raise ValueError("Unknown target")
    if rows:
        st["import_done"] = True
    return st, {"favourites": nfav, "dashboards": len(rows), "target": target}
