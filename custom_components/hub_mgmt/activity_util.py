"""Pure helpers for `hub_mgmt/activity` (no hub-core imports, unit-tested).

The hub's logbook rows (dicts produced by the recorder's logbook EventProcessor with timestamp=True and
include_entity_name=False) are turned into Sentinel activity items that carry KEYS and ARGS only, never the hub's own
English sentences.  The portal owns every word shown to people.

Item:   {ts, kind, key, args, subject{type,id,name,area}, actor{type,id,name}}
Kinds:  light, switch, door_window, motion, lock, scene, rule, sign_in, hub, other
Keys:   turned_on, turned_off, opened, closed, locked, unlocked, motion_detected, motion_clear, changed_to (args.value),
        unavailable, scene_activated, rule_ran, script_ran, rule_enabled, rule_disabled, hub_started, hub_stopped,
        signed_in, sign_in_failed, support_file_downloaded,
        phone_added, phone_removed, phone_refused, phone_expired, setup_code_outside (args.phone)
"""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

# Integration plumbing that never shows up in the activity feed (domain of the entity, the platform that owns it, or the
# domain of a described event).
PLUMBING_DOMAINS = frozenset({"hub_mgmt", "sentinel_link", "update", "persistent_notification", "sun", "zone"})
# The same deny rule the device/entity pages use (ent_util.HARD_DENY_DOMAINS; kept in step by a unit test).
HIDDEN_ENTITY_DOMAINS = frozenset({
    "device_tracker", "person", "zone", "update", "persistent_notification",
    "conversation", "tts", "stt", "assist_satellite", "backup", "remote",
})
KINDS = ("light", "switch", "door_window", "motion", "lock", "scene", "rule", "sign_in", "hub", "other")
MAX_LIMIT, DEFAULT_LIMIT = 200, 100

DOOR_CLASSES = frozenset({"door", "window", "garage_door", "opening"})
MOTION_CLASSES = frozenset({"motion", "occupancy", "presence"})
SWITCH_DOMAINS = frozenset({"switch", "input_boolean", "fan", "siren", "humidifier"})
# events described by the logbook that we turn into items; everything else (free-text logbook entries, other integrations'
# own event descriptions) is dropped because their only content is English text written by the hub or an integration
HUB_EVENT_KEYS = {"homeassistant_start": "hub_started", "homeassistant_stop": "hub_stopped",
                  "started": "hub_started", "stopped": "hub_stopped"}


def entity_hidden(entity_id: str | None, platform: str | None = None) -> bool:
    """True when an entity must never appear in the feed (plumbing or hard-denied domain, or owned by our own integrations)."""
    if not entity_id or "." not in entity_id:
        return True
    dom = entity_id.split(".", 1)[0]
    return dom in PLUMBING_DOMAINS or dom in HIDDEN_ENTITY_DOMAINS or (platform or "") in PLUMBING_DOMAINS


def _state_key(domain: str, device_class: str | None, state: str) -> tuple[str, str, dict[str, Any]] | None:
    """(kind, key, args) for one state change, or None to drop it."""
    if state in (None, "", "unknown"):
        return None
    if state == "unavailable":
        kind = _kind_for(domain, device_class)
        return kind, "unavailable", {}
    if domain == "light":
        return ("light",) + _onoff(state)
    if domain in SWITCH_DOMAINS:
        return ("switch",) + _onoff(state)
    if domain == "binary_sensor":
        if device_class in DOOR_CLASSES:
            return "door_window", {"on": "opened", "off": "closed"}.get(state, "changed_to"), ({} if state in ("on", "off") else {"value": state})
        if device_class in MOTION_CLASSES:
            return "motion", {"on": "motion_detected", "off": "motion_clear"}.get(state, "changed_to"), ({} if state in ("on", "off") else {"value": state})
        return ("other",) + _onoff(state)
    if domain == "cover":
        k = {"open": "opened", "closed": "closed"}.get(state)
        return "door_window", k or "changed_to", ({} if k else {"value": state})
    if domain == "lock":
        k = {"locked": "locked", "unlocked": "unlocked", "open": "opened"}.get(state)
        return "lock", k or "changed_to", ({} if k else {"value": state})
    if domain == "scene":
        return "scene", "scene_activated", {}
    if domain == "automation":
        return "rule", {"on": "rule_enabled", "off": "rule_disabled"}.get(state, "changed_to"), ({} if state in ("on", "off") else {"value": state})
    if domain == "script":
        return None     # a script's on/off state is its running flag; the script_started event already says it ran
    return "other", "changed_to", {"value": str(state)[:60]}


def _onoff(state: str) -> tuple[str, dict[str, Any]]:
    if state == "on":
        return "turned_on", {}
    if state == "off":
        return "turned_off", {}
    return "changed_to", {"value": str(state)[:60]}


def _kind_for(domain: str, device_class: str | None) -> str:
    if domain == "light":
        return "light"
    if domain in SWITCH_DOMAINS:
        return "switch"
    if domain == "lock":
        return "lock"
    if domain == "cover" or (domain == "binary_sensor" and device_class in DOOR_CLASSES):
        return "door_window"
    if domain == "binary_sensor" and device_class in MOTION_CLASSES:
        return "motion"
    if domain == "scene":
        return "scene"
    if domain in ("automation", "script"):
        return "rule"
    return "other"


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds")


def _actor(row: dict[str, Any], subject_device: dict[str, Any] | None, info: Callable[[str], dict[str, Any] | None],
           user: Callable[[str], dict[str, Any] | None]) -> dict[str, Any] | None:
    """Who caused it: the signed-in person, a rule, a scene, another device, or the hub itself (logbook's context fields)."""
    uid = row.get("context_user_id")
    if uid:
        u = user(uid)
        if u is not None:
            return u
        return {"type": "hub", "id": None, "name": None}
    cev, cdom, ceid = row.get("context_event_type"), row.get("context_domain"), row.get("context_entity_id")
    if ceid and (info(ceid) or {}).get("hidden"):        # caused by something this person may not see
        return {"type": "hub", "id": None, "name": None}
    if cev == "automation_triggered" or cdom == "automation" or (ceid or "").startswith("automation."):
        i = info(ceid) if ceid else None
        return {"type": "rule", "id": ceid, "name": (i or {}).get("name") or row.get("context_name")}
    if cev == "script_started" or cdom == "script" or (ceid or "").startswith("script."):
        i = info(ceid) if ceid else None
        return {"type": "rule", "id": ceid, "name": (i or {}).get("name") or row.get("context_name")}
    if ceid and ceid.startswith("scene."):
        i = info(ceid)
        return {"type": "scene", "id": ceid, "name": (i or {}).get("name")}
    if ceid:
        i = info(ceid)
        if i is None or i.get("hidden"):
            return {"type": "hub", "id": None, "name": None}
        return {"type": "device", "id": i.get("device_id") or ceid, "name": i.get("device_name") or i.get("name")}
    if cev or cdom:     # an action call without a person (an integration, the hub's own housekeeping)
        return {"type": "hub", "id": None, "name": None}
    if subject_device is not None:   # no context at all: the device reported it by itself (button pressed, sensor tripped)
        return subject_device
    return {"type": "hub", "id": None, "name": None}     # timers, start-up, anything the hub did on its own


def map_row(row: dict[str, Any], info: Callable[[str], dict[str, Any] | None],
            user: Callable[[str], dict[str, Any] | None]) -> dict[str, Any] | None:
    """One logbook row -> one activity item, or None when it must not be shown.

    info(entity_id) -> {name, area, device_id, device_name, device_class, platform, hidden} or None (unknown entity)
    user(user_id)   -> {type:"person", id, name} or None (system user / unknown)
    """
    when = row.get("when")
    try:
        ts = float(when)
    except (TypeError, ValueError):
        return None
    eid = row.get("entity_id")
    domain = row.get("domain")
    if "state" in row and eid and domain is None:            # state change
        i = info(eid) or {}
        if i.get("hidden") or entity_hidden(eid, i.get("platform")):
            return None
        edom = eid.split(".", 1)[0]
        mapped = _state_key(edom, i.get("device_class"), row.get("state"))
        if mapped is None:
            return None
        kind, key, args = mapped
        subject = _subject(eid, i)
    elif domain == "homeassistant":
        key = HUB_EVENT_KEYS.get(str(row.get("message") or "").strip())
        if key is None:
            return None
        kind, args = "hub", {}
        subject = {"type": "hub", "id": "hub", "name": None, "area": None}
        return _item(ts, kind, key, args, subject, {"type": "hub", "id": None, "name": None}, row, None, info, user)
    elif domain in ("automation", "script") and eid:
        i = info(eid) or {}
        if i.get("hidden") or entity_hidden(eid, i.get("platform")):
            return None
        kind, key, args = "rule", ("rule_ran" if domain == "automation" else "script_ran"), {}
        subject = _subject(eid, i, typ=domain)
    else:
        return None   # free-text logbook entries, other integrations' events, plumbing domains
    dev = ({"type": "device", "id": subject.get("device_id"), "name": subject.get("device_name") or subject.get("name")}
           if subject.get("type") == "entity" and kind not in ("scene", "rule") else None)
    return _item(ts, kind, key, args, subject, None, row, dev, info, user)


def _subject(eid: str, i: dict[str, Any], typ: str = "entity") -> dict[str, Any]:
    return {"type": typ, "id": eid, "name": i.get("name") or eid.split(".", 1)[1].replace("_", " "), "area": i.get("area"),
            "device_id": i.get("device_id"), "device_name": i.get("device_name")}


def _item(ts, kind, key, args, subject, actor, row, dev, info, user) -> dict[str, Any]:
    if actor is None:
        actor = _actor(row, dev, info, user)
    subj = {k: subject.get(k) for k in ("type", "id", "name", "area")}
    if subject.get("device_id"):
        subj["device_id"] = subject["device_id"]
    return {"ts": iso(ts), "kind": kind, "key": key, "args": args, "subject": subj, "actor": actor, "_t": ts}


PHONE_KEYS = ("phone_added", "phone_removed", "phone_refused", "phone_expired", "setup_code_outside")


def sign_in_item(e: dict[str, Any]) -> dict[str, Any] | None:
    """A sign-in history entry (login_log, already passed through LoginLog.present for the viewer) as an activity item."""
    try:
        ts = float(e["ts"])
    except (KeyError, TypeError, ValueError):
        return None
    phone = e.get("kind") == "access" and e.get("outcome") in PHONE_KEYS
    if e.get("kind") in ("identity", "access") and not phone:       # not a sign-in: these are on the Sign-in history page only
        return None
    if e.get("kind") == "support_bundle":
        key = "support_file_downloaded"
    elif phone:
        key = e["outcome"]
    elif e.get("outcome") == "success":
        key = "signed_in"
    else:
        key = "sign_in_failed"
    args: dict[str, Any] = {"door": e.get("door")}
    if e.get("ip"):
        args["address"] = e["ip"]
    if phone:
        args["phone"] = (e.get("item") or "Phone") + (f", by {e['by']}" if e.get("by") else "")
    if e.get("outcome") and key == "sign_in_failed":
        args["reason"] = e["outcome"]
    person = {"type": "person", "id": e.get("user_id"), "name": e.get("name")}
    return {"ts": iso(ts), "kind": "sign_in", "key": key, "args": args,
            "subject": {"type": "user", "id": e.get("user_id"), "name": e.get("name"), "area": None},
            "actor": person, "_t": ts}


# ---------------------------------------------------------------- cursor
def item_id(it: dict[str, Any]) -> str:
    raw = json.dumps([it["ts"], it["kind"], it["key"], it["subject"].get("id"), it["args"]], sort_keys=True, default=str)
    return hashlib.sha1(raw.encode()).hexdigest()[:10]


def encode_cursor(c: dict[str, Any]) -> str:
    return "a1." + base64.urlsafe_b64encode(json.dumps(c, separators=(",", ":")).encode()).decode().rstrip("=")


def decode_cursor(s: str | None) -> dict[str, Any] | None:
    """The cursor as a dict, or None for no cursor.  Raises ValueError on a malformed one."""
    if not s:
        return None
    if not isinstance(s, str) or not s.startswith("a1.") or len(s) > 2000:
        raise ValueError("bad cursor")
    body = s[3:]
    try:
        d = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except Exception as err:  # noqa: BLE001
        raise ValueError("bad cursor") from err
    if not isinstance(d, dict):
        raise ValueError("bad cursor")
    out: dict[str, Any] = {}
    for k in ("n", "o"):          # newest / oldest bound: [ts, [ids at that exact ts]]
        v = d.get(k)
        if v is None:
            out[k] = None
            continue
        if (not isinstance(v, list) or len(v) != 2 or not isinstance(v[0], (int, float)) or not isinstance(v[1], list)
                or len(v[1]) > 50 or not all(isinstance(x, str) for x in v[1])):
            raise ValueError("bad cursor")
        out[k] = [float(v[0]), list(v[1])]
    return out


def _bound(items: list[dict[str, Any]], newest: bool) -> list[Any] | None:
    if not items:
        return None
    t = items[0]["_t"] if newest else items[-1]["_t"]
    return [t, [item_id(i) for i in items if i["_t"] == t][:50]]


def page(items: Iterable[dict[str, Any]], cursor: dict[str, Any] | None, direction: str, limit: int) -> tuple[list[dict[str, Any]], dict[str, Any], bool]:
    """Select one page.  `items` may come in any order.  Returns (items newest first, new cursor dict, more).

    direction "older": items strictly older than the cursor's oldest bound (first page when there is no cursor: the newest).
    direction "newer": items strictly newer than the cursor's newest bound; when more than `limit` are new, the OLDEST of them
                       are returned (so polling never leaves a gap) and `more` is true.
    The returned cursor keeps the bound of the other direction from the incoming cursor, so one cursor serves both
    "Load earlier" and "what is new since the last poll".
    """
    rows = sorted(items, key=lambda i: (i["_t"], item_id(i)), reverse=True)
    cur = cursor or {"n": None, "o": None}
    if direction == "newer" and cur.get("n"):
        t, ids = cur["n"]
        rows = [i for i in rows if i["_t"] > t or (i["_t"] == t and item_id(i) not in ids)]
        more = len(rows) > limit
        sel = rows[-limit:] if more else rows
        new = {"n": _bound(sel, True) or cur["n"], "o": cur.get("o") or _bound(sel, False)}
        return sel, new, more
    if cur.get("o"):
        t, ids = cur["o"]
        rows = [i for i in rows if i["_t"] < t or (i["_t"] == t and item_id(i) not in ids)]
    more = len(rows) > limit
    sel = rows[:limit]
    new = {"n": cur.get("n") or _bound(sel, True), "o": _bound(sel, False) or cur.get("o")}
    return sel, new, more


def finish(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{k: v for k, v in i.items() if k != "_t"} for i in items]


def keep(it: dict[str, Any], kinds: set[str] | None, user_id: str | None) -> bool:
    if kinds and it["kind"] not in kinds:
        return False
    if user_id and not (it.get("actor") and it["actor"].get("type") == "person" and it["actor"].get("id") == user_id):
        return False
    return True
