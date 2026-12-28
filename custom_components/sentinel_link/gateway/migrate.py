"""Moving a household off the old phone app (TEZ-671 P4, plan section 12.2 steps 3-5). Owner only.

  GET  /api/sentinel_link/v1/gateway/phones/migrate     what would move: old phones, people, automations/scripts
  POST /api/sentinel_link/v1/gateway/phones/migrate     {"assign": {<old device_id>: <person_id>}, "remove_old": bool,
                                                         "dry_run": bool (default true: nothing changes)}

Per person the hub gets one alert target, ``notify.sentinel_<person>``, that sends to that person's current Home
Sentinel phones (looked up at send time, so a new phone never touches an automation). The helper then:

  1. rewrites every automation and script in automations.yaml / scripts.yaml that sends to an old phone
     (``notify.mobile_app_<old>`` actions and the editor's "send a notification" device actions) to that target,
  2. moves presence: the person's old phone tracker is replaced by their Home Sentinel phone trackers,
  3. with ``remove_old``, deletes the old phone registrations, but only those nothing else still points at.

Anything it cannot move safely is listed for the owner and left as it is: other references to the old phone
(triggers, conditions, templates), files that use !secret / !include (writing them back would expand secrets),
automations kept outside automations.yaml, and people defined in YAML. A copy of each file is kept before writing.
"""
from __future__ import annotations

import copy
import re
from collections.abc import Callable, Iterable
from typing import Any

# Pure helpers import nothing from Home Assistant, so tests load this file on its own (like phones.py).
OLD_APP_PREFIXES = ("io.homeassistant.companion.", "io.robbie.homeassistant")
TARGET_PREFIX = "sentinel_"
RESERVED = frozenset({"sentinel_link"})                    # notify.sentinel_link is the cloud alert service
KEEP_KEYS = ("alias", "enabled", "continue_on_error")     # kept when a device action becomes a plain action
_UNSAFE_TAG = re.compile(r"!(secret|include\w*|env_var)\b")
_ACTION_KEYS = ("action", "service")


def is_old_app(app_id: Any) -> bool:
    """True for the old phone app's registrations (Android, iOS and their beta/minimal builds)."""
    return isinstance(app_id, str) and app_id.lower().startswith(OLD_APP_PREFIXES)


def target_service(person_id: str, slugify: Callable[[str], str]) -> str:
    """Service name (without the notify. domain) of a person's alert target. Person ids don't change on rename."""
    name = TARGET_PREFIX + slugify(person_id)
    return f"{name}_person" if name in RESERVED else name


def has_unsafe_tags(text: str) -> bool:
    """A file we must not load and write back: !secret / !include / !env_var would be expanded into it."""
    return bool(_UNSAFE_TAG.search(text))


def _device_notify(node: dict[str, Any], dev_map: dict[str, str]) -> str | None:
    if node.get("domain") == "mobile_app" and node.get("type") == "notify" and node.get("device_id") in dev_map:
        return dev_map[node["device_id"]]
    return None


def rewrite(cfg: Any, svc_map: dict[str, str], dev_map: dict[str, str]) -> tuple[Any, list[dict[str, str]]]:
    """A copy of one automation/script config with alerts to old phones sent to the new targets.

    svc_map: "notify.mobile_app_<old>" -> "notify.sentinel_<person>" (lower case keys)
    dev_map: old phone device_id -> "notify.sentinel_<person>"
    Returns (new config, moves) with one {"from", "to"} per rewritten action.
    """
    moves: list[dict[str, str]] = []

    def walk(node: Any) -> Any:
        if isinstance(node, list):
            return [walk(x) for x in node]
        if not isinstance(node, dict):
            return node
        to = _device_notify(node, dev_map)
        if to is not None:
            new: dict[str, Any] = {k: node[k] for k in KEEP_KEYS if k in node}
            data: dict[str, Any] = {"message": node.get("message", "")}
            if node.get("title"):
                data["title"] = node["title"]
            if node.get("data"):
                data["data"] = copy.deepcopy(node["data"])
            new["action"] = to
            new["data"] = data
            moves.append({"from": f"device:{node['device_id']}", "to": to})
            return new
        out = {}
        for k, v in node.items():
            if k in _ACTION_KEYS and isinstance(v, str) and v.strip().lower() in svc_map:
                to = svc_map[v.strip().lower()]
                moves.append({"from": v.strip().lower(), "to": to})
                out[k] = to
            else:
                out[k] = walk(v)
        return out

    return walk(cfg), moves


def other_refs(cfg: Any, needles: Iterable[str]) -> list[str]:
    """Old phone names still in a config (entity ids, device ids, service names, also inside templates)."""
    want = {n.lower() for n in needles if n}
    found: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(k)
                walk(v)
        elif isinstance(node, list):
            for x in node:
                walk(x)
        elif isinstance(node, str):
            low = node.lower()
            found.update(n for n in want if n in low)

    walk(cfg)
    return sorted(found)


def plan_items(items: Iterable[tuple[str, str, str | None, Any]], svc_map: dict[str, str], dev_map: dict[str, str],
               needles: Iterable[str]) -> list[dict[str, Any]]:
    """For each (kind, id, alias, config) that mentions an old phone: what moves and what still needs the owner."""
    needles = list(needles)
    out = []
    for kind, item_id, alias, cfg in items:
        if not other_refs(cfg, needles):
            continue
        new, moves = rewrite(cfg, svc_map, dev_map)
        out.append({"kind": kind, "id": item_id, "alias": alias, "moves": moves, "review": other_refs(new, needles),
                    "new": new})
    return out


def swap_trackers(current: Iterable[str], old: Iterable[str], new: Iterable[str]) -> list[str]:
    """A person's trackers with the old phone's removed and the new phones' added (order kept, no duplicates)."""
    old_set = set(old)
    out: list[str] = []
    for t in [*current, *new]:
        if t not in old_set and t not in out:
            out.append(t)
    return out


def assign_errors(assign: Any, old_devices: dict[str, Any], people: dict[str, Any],
                  phones: dict[str, list[Any]]) -> list[str]:
    """Why an assign map from the owner can't be used (empty when fine)."""
    if not isinstance(assign, dict) or not assign:
        return ["assign must map old phone device ids to person ids"]
    errs = []
    for dev, pid in assign.items():
        if dev not in old_devices:
            errs.append(f"{dev}: not an old app phone on this hub")
        elif not isinstance(pid, str) or pid not in people:
            errs.append(f"{dev}: no person {pid!r}")
        elif not phones.get(pid):
            errs.append(f"{dev}: {people[pid].get('name') or pid} has no Home Sentinel phone yet; pair one first")
    return errs


# ------------------------------------------------------------------ hub side
def _data_key() -> str:
    return "sentinel_link_gateway_targets"


def _person_data(hass: Any) -> Any:
    return hass.data.get("person")


def people(hass: Any) -> dict[str, dict[str, Any]]:
    """person_id -> {name, user_id, device_trackers, editable} from the hub's person collections."""
    d = _person_data(hass)
    if d is None:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for coll, editable in ((d.yaml_collection, False), (d.storage_collection, True)):
        for p in coll.async_items():
            out[p["id"]] = {"name": p.get("name"), "user_id": p.get("user_id"),
                            "device_trackers": list(p.get("device_trackers") or []), "editable": editable}
    return out


def _entry_entities(hass: Any, entry_id: str) -> list[str]:
    from homeassistant.helpers import entity_registry as er
    return [e.entity_id for e in er.async_entries_for_config_entry(er.async_get(hass), entry_id)]


def _entry_device(hass: Any, entry_id: str) -> str | None:
    from homeassistant.helpers import device_registry as dr
    devs = dr.async_entries_for_config_entry(dr.async_get(hass), entry_id)
    return devs[0].id if devs else None


def old_phones(hass: Any) -> dict[str, dict[str, Any]]:
    """device_id -> the old app's registration on this hub (entry, name, user, notify service, entity ids)."""
    from homeassistant.util import slugify
    out: dict[str, dict[str, Any]] = {}
    for e in hass.config_entries.async_entries("mobile_app"):
        if not is_old_app(e.data.get("app_id")):
            continue
        dev = _entry_device(hass, e.entry_id)
        if dev is None:
            continue
        ents = _entry_entities(hass, e.entry_id)
        name = e.data.get("device_name") or e.title
        out[dev] = {"entry_id": e.entry_id, "name": name, "app_id": e.data.get("app_id"), "user_id": e.data.get("user_id"),
                    "notify": f"notify.mobile_app_{slugify(name)}", "entities": ents,
                    "trackers": [x for x in ents if x.startswith("device_tracker.")]}
    return out


def hs_phones(hass: Any, gs: Any) -> dict[str, list[dict[str, Any]]]:
    """user_id -> that person's Home Sentinel phones (registered through the gateway and still on the hub)."""
    entries = {e.data.get("webhook_id"): e for e in hass.config_entries.async_entries("mobile_app")}
    out: dict[str, list[dict[str, Any]]] = {}
    for wid, d in gs.devices.items():
        e = entries.get(wid)
        if e is None:
            continue
        trackers = [x for x in _entry_entities(hass, e.entry_id) if x.startswith("device_tracker.")]
        out.setdefault(d["user_id"], []).append({"webhook_id": wid, "name": e.data.get("device_name") or e.title,
                                                 "notify": phone_service(e.data.get("device_name") or e.title),
                                                 "trackers": trackers})
    return out


def is_linked(ppl: dict[str, dict[str, Any]], user_id: str | None, trackers: list[str]) -> bool:
    """True when the person of this hub user has one of the phone's trackers: the phone may then report home/away."""
    if not user_id or not trackers:
        return False
    return any(p.get("user_id") == user_id and set(trackers) & set(p.get("device_trackers") or []) for p in ppl.values())


def phone_linked(hass: Any, webhook_id: str, user_id: str | None) -> bool:
    """is_linked() for one Home Sentinel phone, from the hub's own person list."""
    entry = next((e for e in hass.config_entries.async_entries("mobile_app") if e.data.get("webhook_id") == webhook_id), None)
    if entry is None:
        return False
    trackers = [x for x in _entry_entities(hass, entry.entry_id) if x.startswith("device_tracker.")]
    return is_linked(people(hass), user_id, trackers)


def phone_service(device_name: str) -> str:
    """The hub's own alert service for one phone (no domain). HA's legacy notify has no ``notify.mobile_app`` base
    service (the base is ``notify.notify``, which another platform may own), only one service per phone, named
    ``mobile_app_<device name>``."""
    from homeassistant.util import slugify
    return slugify(f"mobile_app_{device_name}")


async def send_to_phones(hass: Any, services: list[str], data: dict[str, Any]) -> list[str]:
    """Send one alert to each phone service. Tries every phone, so one dead phone doesn't stop the others.
    Returns the services that failed; raises only when none of them took it."""
    from homeassistant.exceptions import HomeAssistantError
    failed: list[str] = []
    for svc in services:
        try:
            if not hass.services.has_service("notify", svc):
                raise HomeAssistantError(f"notify.{svc} is missing")
            await hass.services.async_call("notify", svc, dict(data), blocking=True)
        except Exception:                       # noqa: BLE001 - per-phone failure, logged by HA
            failed.append(svc)
    if services and len(failed) == len(services):
        raise HomeAssistantError(f"The alert reached none of the phones ({', '.join(failed)})")
    return failed


def phones_by_person(hass: Any, gs: Any, ppl: dict[str, dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    by_user = hs_phones(hass, gs)
    return {pid: by_user.get(p.get("user_id"), []) if p.get("user_id") else [] for pid, p in ppl.items()}


def sync_targets(hass: Any, gs: Any) -> list[str]:
    """Make sure every person has notify.sentinel_<person>, and no target is left for a person who is gone."""
    import voluptuous as vol
    from homeassistant.exceptions import HomeAssistantError
    from homeassistant.helpers import config_validation as cv
    from homeassistant.util import slugify

    have: dict[str, str] = hass.data.setdefault(_data_key(), {})      # service name -> person_id
    want = {target_service(pid, slugify): pid for pid in people(hass)}
    for svc in [s for s in have if s not in want]:
        hass.services.async_remove("notify", svc)
        have.pop(svc)
    schema = vol.Schema({vol.Required("message"): cv.string, vol.Optional("title"): cv.string,
                         vol.Optional("data"): dict})

    def handler_for(pid: str):
        async def _send(call) -> None:
            ppl = people(hass)
            p = ppl.get(pid)
            svcs = [x["notify"] for x in phones_by_person(hass, gs, ppl).get(pid, [])] if p else []
            if not svcs:
                raise HomeAssistantError(f"No phone is linked to {(p or {}).get('name') or pid}")
            data = {"message": call.data["message"]}
            for k in ("title", "data"):
                if k in call.data:
                    data[k] = call.data[k]
            await send_to_phones(hass, list(dict.fromkeys(svcs)), data)
        return _send

    for svc, pid in want.items():
        if svc in have and hass.services.has_service("notify", svc):
            continue
        hass.services.async_register("notify", svc, handler_for(pid), schema=schema)
        have[svc] = pid
    return sorted(have)


def drop_targets(hass: Any) -> None:
    """Remove every person target (gateway unload)."""
    for svc in hass.data.pop(_data_key(), {}):
        hass.services.async_remove("notify", svc)


def start_targets(hass: Any, gs: Any) -> Callable[[], None]:
    """Keep the person targets in step with the person list from now on. Returns the stop callback."""
    from homeassistant.const import EVENT_HOMEASSISTANT_STARTED
    from homeassistant.core import CoreState, callback
    stops: list[Callable[[], None]] = []

    # Both must run in the event loop: a plain function given to async_listen_once runs in a worker thread, and
    # async_register from there raises. That only showed after a hub restart (step 10 lab), not on first setup.
    @callback
    def _sync(*_a: Any) -> None:
        if "person" in hass.config.components:
            sync_targets(hass, gs)

    async def _changed(*_a: Any) -> None:
        _sync()

    @callback
    def _hook(*_a: Any) -> None:
        _sync()
        d = _person_data(hass)
        if d is not None:
            stops.append(d.storage_collection.async_add_listener(_changed))
            stops.append(d.yaml_collection.async_add_listener(_changed))

    if hass.state is CoreState.running:
        _hook()
    else:
        stops.append(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, _hook))

    def _stop() -> None:
        for s in stops:
            try:
                s()
            except ValueError:        # the once-listener already fired
                pass
        drop_targets(hass)
    return _stop


def _read_files(hass: Any) -> dict[str, dict[str, Any]]:
    """automations.yaml and scripts.yaml as {kind: {path, items, unsafe, raw}}. Runs in the executor."""
    import os

    from homeassistant.util.yaml import load_yaml
    out = {}
    for kind, name in (("automation", "automations.yaml"), ("script", "scripts.yaml")):
        path = hass.config.path(name)
        if not os.path.isfile(path):
            out[kind] = {"path": path, "data": None, "unsafe": False}
            continue
        with open(path, encoding="utf-8") as f:
            text = f.read()
        unsafe = has_unsafe_tags(text)
        data = None if unsafe else (load_yaml(path) or ([] if kind == "automation" else {}))
        out[kind] = {"path": path, "data": data, "unsafe": unsafe}
    return out


def _items(kind: str, data: Any) -> list[tuple[str, str, str | None, Any]]:
    if kind == "automation" and isinstance(data, list):
        return [(kind, str(a.get("id") or f"#{i}"), a.get("alias"), a) for i, a in enumerate(data) if isinstance(a, dict)]
    if kind == "script" and isinstance(data, dict):
        return [(kind, str(k), (v or {}).get("alias"), v) for k, v in data.items() if isinstance(v, dict)]
    return []


def _write_files(files: dict[str, dict[str, Any]], changed: dict[str, dict[str, Any]], stamp: str) -> None:
    """Write back the changed items, a copy of each old file first. Runs in the executor."""
    import shutil

    from homeassistant.util.file import write_utf8_file_atomic
    from homeassistant.util.yaml import dump
    for kind, new_by_id in changed.items():
        if not new_by_id:
            continue
        f = files[kind]
        data = f["data"]
        if kind == "automation":
            data = [new_by_id.get(str(a.get("id") or f"#{i}"), a) if isinstance(a, dict) else a for i, a in enumerate(data)]
        else:
            data = {k: new_by_id.get(str(k), v) for k, v in data.items()}
        contents = dump(data)        # dump first: a failing dump must not leave a half-written file
        shutil.copy2(f["path"], f"{f['path']}.sentinel-migrate-{stamp}.bak")
        write_utf8_file_atomic(f["path"], contents)


async def build_plan(hass: Any, gs: Any, assign: dict[str, str] | None = None) -> dict[str, Any]:
    """Everything GET shows and POST acts on. Without ``assign`` each old phone goes to its user's person."""
    from homeassistant.util import slugify
    olds = old_phones(hass)
    ppl = people(hass)
    phones = phones_by_person(hass, gs, ppl)
    by_user = {p["user_id"]: pid for pid, p in ppl.items() if p.get("user_id")}
    proposal = {}
    for dev, o in olds.items():
        pid = by_user.get(o["user_id"]) or next((pid for pid, p in ppl.items()
                                                  if set(o["trackers"]) & set(p["device_trackers"])), None)
        if pid:
            proposal[dev] = pid
    use = assign if assign is not None else proposal
    dev_map = {dev: "notify." + target_service(pid, slugify) for dev, pid in use.items() if dev in olds}
    svc_map = {olds[dev]["notify"].lower(): to for dev, to in dev_map.items()}
    needles = [n for dev in dev_map for n in (dev, olds[dev]["notify"], *olds[dev]["entities"])]
    files = await hass.async_add_executor_job(_read_files, hass)
    uses, unreadable = [], []
    for kind, f in files.items():
        if f["unsafe"]:
            unreadable.append({"kind": kind, "file": f["path"].rsplit("/", 1)[-1],
                               "why": "uses !secret or !include: change these by hand"})
            continue
        uses += plan_items(_items(kind, f["data"]), svc_map, dev_map, needles)
    return {"olds": olds, "people": ppl, "phones": phones, "proposal": proposal, "assign": use, "dev_map": dev_map,
            "uses": uses, "files": files, "unreadable": unreadable}


def plan_view(p: dict[str, Any]) -> dict[str, Any]:
    """The JSON the owner sees (no file contents, no webhook ids)."""
    from homeassistant.util import slugify
    return {
        "old_phones": [{"device_id": dev, "name": o["name"], "app": o["app_id"], "notify": o["notify"],
                        "trackers": o["trackers"], "person_id": p["proposal"].get(dev)} for dev, o in p["olds"].items()],
        "people": [{"person_id": pid, "name": x["name"], "target": "notify." + target_service(pid, slugify),
                    "phones": [{"name": ph["name"], "trackers": ph["trackers"]} for ph in p["phones"].get(pid, [])],
                    "trackers": x["device_trackers"], "editable": x["editable"]} for pid, x in p["people"].items()],
        "uses": [{k: u[k] for k in ("kind", "id", "alias", "moves", "review")} for u in p["uses"]],
        "unreadable": p["unreadable"],
    }


async def apply(hass: Any, gs: Any, p: dict[str, Any], *, remove_old: bool, dry_run: bool) -> dict[str, Any]:
    """Act on a plan built with the owner's assign map. Order: targets, automations/scripts, presence, removal."""
    import time
    changed: dict[str, dict[str, Any]] = {"automation": {}, "script": {}}
    for u in p["uses"]:
        if u["moves"]:
            changed[u["kind"]][u["id"]] = u["new"]
    presence = []
    for pid in sorted(set(p["assign"].values())):
        person = p["people"][pid]
        old_tr = [t for dev, q in p["assign"].items() if q == pid for t in p["olds"][dev]["trackers"]]
        new_tr = [t for ph in p["phones"].get(pid, []) for t in ph["trackers"]]
        if not set(old_tr) & set(person["device_trackers"]) and not new_tr:
            continue
        after = swap_trackers(person["device_trackers"], old_tr, new_tr)
        if after != person["device_trackers"]:
            presence.append({"person_id": pid, "before": person["device_trackers"], "after": after,
                             "applied": False if person["editable"] else "yaml person: change by hand"})
    still = {dev for dev in p["assign"] for u in p["uses"] if set(u["review"]) & {dev, p["olds"][dev]["notify"],
                                                                               *p["olds"][dev]["entities"]}}
    if p["unreadable"]:
        still |= set(p["assign"])        # a file we could not read may still use the old phones
    remove = [dev for dev in p["assign"] if dev not in still] if remove_old else []
    kept = [{"device_id": dev, "why": "still referenced: see review"} for dev in p["assign"] if remove_old and dev in still]
    out = {"dry_run": dry_run, "automations": sorted(changed["automation"]), "scripts": sorted(changed["script"]),
           "presence": presence, "removed": [], "kept": kept,
           "review": [{k: u[k] for k in ("kind", "id", "alias", "review")} for u in p["uses"] if u["review"]],
           "unreadable": p["unreadable"]}
    if dry_run:
        out["removed"] = remove
        return out
    sync_targets(hass, gs)
    if changed["automation"] or changed["script"]:
        stamp = time.strftime("%Y%m%dT%H%M%S")
        await hass.async_add_executor_job(_write_files, p["files"], changed, stamp)
        for kind in ("automation", "script"):
            if changed[kind] and hass.services.has_service(kind, "reload"):
                await hass.services.async_call(kind, "reload", blocking=True)
    coll = _person_data(hass).storage_collection if presence else None
    for row in presence:
        if row["applied"] is False:
            await coll.async_update_item(row["person_id"], {"device_trackers": row["after"]})
            row["applied"] = True
    for dev in remove:
        await hass.config_entries.async_remove(p["olds"][dev]["entry_id"])
        out["removed"].append(dev)
    return out


def _views() -> list[type]:
    import json

    from aiohttp import web

    from .views import _GwBase, _err, _H, _read

    OWNER = "owner"

    class PhoneMigrateView(_GwBase):
        url = "/api/sentinel_link/v1/gateway/phones/migrate"
        name = "api:sentinel_link:gateway:phones:migrate"

        async def get(self, request):
            c = await self._ctx(request, frozenset({OWNER}))
            if isinstance(c, web.Response):
                return c
            hass, gs, _user, _member, _ = c
            if "mobile_app" not in hass.config.components:
                return _err(503, "mobile_app_not_loaded", "Phones are not set up on this hub")
            return web.json_response(plan_view(await build_plan(hass, gs)), headers=_H)

        async def post(self, request):
            c = await self._ctx(request, frozenset({OWNER}))
            if isinstance(c, web.Response):
                return c
            hass, gs, user, member, _ = c
            if "mobile_app" not in hass.config.components:
                return _err(503, "mobile_app_not_loaded", "Phones are not set up on this hub")
            raw = await _read(request, 16384)
            try:
                b = json.loads(raw or b"")
            except ValueError:
                b = None
            if not isinstance(b, dict):
                return _err(400, "invalid_body", 'Body must be {"assign": {...}, "remove_old": bool, "dry_run": bool}')
            ppl = people(hass)
            errs = assign_errors(b.get("assign"), old_phones(hass), ppl, phones_by_person(hass, gs, ppl))
            if errs:
                return _err(400, "invalid_assign", "; ".join(errs))
            dry = b.get("dry_run") is not False
            p = await build_plan(hass, gs, dict(b["assign"]))
            out = await apply(hass, gs, p, remove_old=b.get("remove_old") is True, dry_run=dry)
            gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="admin", command="gateway/phones/migrate",
                   result="dry_run" if dry else "ok",
                   detail={"phones": len(p["assign"]), "automations": len(out["automations"]),
                           "scripts": len(out["scripts"]), "presence": len(out["presence"]), "removed": len(out["removed"])})
            return web.json_response(out, headers=_H)

    return [PhoneMigrateView]
