"""Sentinel automation model <-> HA automation/script config (TEZ-670 plan rev 1, sections 4.1 and 5). Pure Python.

The portal edits a *model*, never HA YAML. `build()` turns a model into HA config (the catalog builder); `model_from()`
turns HA config back into a model, or explains why it cannot (the rule is then Advanced, class D). A rule fits the
model only when the round trip is exact on HA's normal form (`ha_normal`), so nothing is lost on the first save.

Model (v1):
    {"v": 1, "name": str, "description": str, "mode": "single|restart|queued|parallel", "max"?: int,
     "when": [block], "only_if": [block], "then": [block], "fields"?: {...} (routines only)}
    block = {"id": "<section>.<i>[.<branch>.<j>]", "key": <catalog key>, "args": {...},
             "label"?: str (HA alias), "tid"?: str (trigger id), + "children" | "if"/"then"/"else" | "do" for groups}

Block keys are stable API (the portal maps them to G5 names). HA words never leave hub_mgmt through this module's
summaries; `summary()` returns {key, args} for the portal to render.
"""
from __future__ import annotations

import copy
import re
from typing import Any, Callable

MODEL_V = 1
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
MODES = ("single", "restart", "queued", "parallel")
MAX_BLOCKS = 60
MAX_REPEAT = 20
NAME_MAX = 60
TEXT_MAX = 200

_EID = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")
_HHMMSS = re.compile(r"^([01]\d|2[0-3]):([0-5]\d):([0-5]\d)$")
_STATE = re.compile(r"^[A-Za-z0-9_ .:-]{1,40}$")
_DEVID = re.compile(r"^[0-9a-f]{32}$")
_JINJA = re.compile(r"\{\{|\{%|\{#")

PRESENCE_DOMAINS = ("person", "device_tracker")
HELPER_DOMAINS = ("input_boolean", "input_number", "input_select", "input_text", "input_datetime", "input_button",
                  "counter")
NOT_DEVICE = PRESENCE_DOMAINS + HELPER_DOMAINS + ("timer", "schedule", "zone", "automation", "script", "scene",
                                                  "calendar", "persistent_notification", "sun")
# Today's Rules tab (scene_util): the blocks a member (cap `scenes`) may use. Everything else needs cap `automate`.
SIMPLE_ACTION_DOMAINS = ("light", "switch", "fan", "cover", "input_boolean", "media_player")
SIMPLE_COMMANDS = ("turn_on", "turn_off", "open_cover", "close_cover")

HELPER_SET: dict[str, dict[str, str | None]] = {   # domain -> command -> data field (None: no value)
    "input_boolean": {"turn_on": None, "turn_off": None, "toggle": None},
    "input_number": {"set_value": "value"},
    "input_select": {"select_option": "option"},
    "input_text": {"set_value": "value"},
    "input_datetime": {"set_datetime": "time"},
    "input_button": {"press": None},
    "counter": {"increment": None, "decrement": None, "reset": None},
}


class NoFit(Exception):
    """HA config that the model cannot represent exactly. `reason` is a stable key for the inventory report."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Invalid(Exception):
    """A client model that fails validation. `key` is an error key the portal maps to G5 text."""

    def __init__(self, key: str, **args: Any) -> None:
        super().__init__(key)
        self.key, self.args = key, args


# ================================================================== HA normal form

def secs(v: Any) -> int | None:
    """HA duration (number, 'HH:MM[:SS]', '-HH:MM:SS', or dict) -> whole seconds; None when not a plain duration."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return int(v) if float(v).is_integer() else None
    if isinstance(v, str):
        if _JINJA.search(v):
            return None
        m = re.fullmatch(r"(-)?(\d{1,3}):([0-5]\d)(?::([0-5]\d))?", v.strip())
        if not m:
            return None
        s = int(m[2]) * 3600 + int(m[3]) * 60 + int(m[4] or 0)
        return -s if m[1] else s
    if isinstance(v, dict) and v and set(v) <= {"days", "hours", "minutes", "seconds", "milliseconds"}:
        if any(isinstance(x, bool) or not isinstance(x, (int, float)) for x in v.values()):
            return None
        if v.get("milliseconds"):
            return None
        t = v.get("days", 0) * 86400 + v.get("hours", 0) * 3600 + v.get("minutes", 0) * 60 + v.get("seconds", 0)
        return int(t) if float(t).is_integer() else None
    return None


def hms(s: int) -> str:
    sign, s = ("-" if s < 0 else ""), abs(s)
    return f"{sign}{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def _clock(v: Any) -> str | None:
    """'7:30' / '07:30' / '07:30:00' -> '07:30:00'."""
    if not isinstance(v, str):
        return None
    m = re.fullmatch(r"(\d{1,2}):([0-5]\d)(?::([0-5]\d))?", v.strip())
    if not m or int(m[1]) > 23:
        return None
    return f"{int(m[1]):02d}:{m[2]}:{m[3] or '00'}"


def _one(v: Any) -> Any:
    return v[0] if isinstance(v, list) and len(v) == 1 else v


def _lst(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


_DUR_KEYS = {"for", "delay", "timeout", "offset", "after_offset", "before_offset"}


def _norm_dur(d: dict[str, Any]) -> None:
    for k in _DUR_KEYS & set(d):
        s = secs(d[k])
        if s is not None:
            d[k] = s


def _norm_trigger(t: Any) -> Any:
    if not isinstance(t, dict):
        return t
    t = dict(t)
    if "platform" in t and "trigger" not in t:
        t["trigger"] = t.pop("platform")
    if "entity_id" in t:
        t["entity_id"] = _one(t["entity_id"])
    if t.get("enabled") is True:
        del t["enabled"]
    if t.get("trigger") == "time" and "at" in t:
        t["at"] = _clock(t["at"]) or t["at"]
        if "weekday" in t:
            wd = _lst(t["weekday"])
            t["weekday"] = [d for d in DAYS if d in wd] if set(wd) <= set(DAYS) else wd
            if t["weekday"] == list(DAYS):
                del t["weekday"]
    _norm_dur(t)
    return t


def _norm_condition(c: Any) -> Any:
    if not isinstance(c, dict):
        return c
    c = dict(c)
    if c.get("enabled") is True:
        del c["enabled"]
    if "entity_id" in c:
        c["entity_id"] = _one(c["entity_id"])
    if c.get("condition") == "time":
        for k in ("after", "before"):
            if k in c:
                c[k] = _clock(c[k]) or c[k]
        if "weekday" in c:
            wd = _lst(c["weekday"])
            c["weekday"] = [d for d in DAYS if d in wd] if set(wd) <= set(DAYS) else wd
    if c.get("condition") in ("and", "or", "not") and "conditions" in c:
        c["conditions"] = [_norm_condition(x) for x in _lst(c["conditions"])]
    _norm_dur(c)
    return c


def _norm_action(a: Any) -> Any:
    if not isinstance(a, dict):
        return a
    a = dict(a)
    if "service" in a and "action" not in a:
        a["action"] = a.pop("service")
    if "data_template" in a and "data" not in a:
        a["data"] = a.pop("data_template")
    if a.get("enabled") is True:
        del a["enabled"]
    if "action" in a:
        data = dict(a.get("data") or {})
        target = dict(a.get("target") or {})
        if "entity_id" in a:
            target.setdefault("entity_id", a.pop("entity_id"))
        if "entity_id" in data and "entity_id" not in target:
            target["entity_id"] = data.pop("entity_id")
        if "entity_id" in target:
            target["entity_id"] = _one(target["entity_id"])
        a.pop("data", None)
        a.pop("target", None)
        if data:
            a["data"] = data
        if target:
            a["target"] = target
    if "if" in a:
        a["if"] = [_norm_condition(x) for x in _lst(a["if"])]
        for k in ("then", "else"):
            if k in a:
                a[k] = [_norm_action(x) for x in _lst(a[k])]
    if isinstance(a.get("repeat"), dict) and "sequence" in a["repeat"]:
        a["repeat"] = dict(a["repeat"], sequence=[_norm_action(x) for x in _lst(a["repeat"]["sequence"])])
    if "wait_for_trigger" in a:
        a["wait_for_trigger"] = [_norm_trigger(x) for x in _lst(a["wait_for_trigger"])]
    if "condition" in a:
        a = _norm_condition(a)
    _norm_dur(a)
    return a


def ha_normal(cfg: dict[str, Any], kind: str = "automation") -> dict[str, Any]:
    """HA config -> normal form: plural keys, `trigger`/`action` keys, targets, single ids, durations in seconds."""
    c = copy.deepcopy(cfg)
    out: dict[str, Any] = {}
    for k, v in c.items():
        if v is None or (k == "description" and v == ""):
            continue
        out[k] = v
    if kind == "automation":
        for old, new in (("trigger", "triggers"), ("condition", "conditions"), ("action", "actions")):
            if old in out and new not in out:
                out[new] = out.pop(old)
        out["triggers"] = [_norm_trigger(x) for x in _lst(out.get("triggers"))]
        out["conditions"] = [_norm_condition(x) for x in _lst(out.get("conditions"))]
        out["actions"] = [_norm_action(x) for x in _lst(out.get("actions"))]
    else:
        out["sequence"] = [_norm_action(x) for x in _lst(out.get("sequence"))]
    out.setdefault("mode", "single")
    if out["mode"] in ("queued", "parallel") and out.get("max") == 10:
        del out["max"]
    return out


# ================================================================== catalog: one parse/build pair per block

def _need(d: dict[str, Any], allowed: set[str], reason: str = "unknown_option") -> None:
    extra = set(d) - allowed
    if extra:
        raise NoFit(reason + ":" + ",".join(sorted(extra)))


def _eid(v: Any, domains: tuple[str, ...] | None = None, exclude: tuple[str, ...] = ()) -> str:
    if not isinstance(v, str) or not _EID.match(v):
        raise NoFit("entity_not_single")
    dom = v.split(".")[0]
    if (domains is not None and dom not in domains) or dom in exclude:
        raise NoFit("entity_domain")
    return v


def _plain(v: Any, n: int = TEXT_MAX) -> str:
    if not isinstance(v, str) or len(v) > n or _JINJA.search(v):
        raise NoFit("template")
    return v


def _state_val(v: Any) -> str:
    if not isinstance(v, str) or not _STATE.match(v):
        raise NoFit("state_value")
    return v


def _num(v: Any) -> float | int:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise NoFit("number_value")
    return v


def _common(d: dict[str, Any], blk: dict[str, Any], trigger: bool = False) -> set[str]:
    if "alias" in d:
        blk["label"] = _plain(d["alias"], NAME_MAX * 2)
    if trigger and "id" in d:
        blk["tid"] = _plain(str(d["id"]), 40)
    return {"alias", "id"} if trigger else {"alias"}


def _emit_common(blk: dict[str, Any], out: dict[str, Any], trigger: bool = False) -> dict[str, Any]:
    if blk.get("label"):
        out["alias"] = blk["label"]
    if trigger and blk.get("tid"):
        out["id"] = blk["tid"]
    return out


# ---------------------------------------------------------------- triggers ("when")

def parse_trigger(t: Any) -> dict[str, Any]:
    if not isinstance(t, dict):
        raise NoFit("trigger_shape")
    blk: dict[str, Any] = {}
    base = _common(t, blk, trigger=True)
    p = t.get("trigger")
    if p == "time":
        _need(t, base | {"trigger", "at", "weekday"})
        at = t.get("at")
        if not isinstance(at, str) or not _HHMMSS.match(at) or not at.endswith(":00"):
            raise NoFit("time_at")
        days = t.get("weekday", list(DAYS))
        if not isinstance(days, list) or not days or set(days) - set(DAYS):
            raise NoFit("time_days")
        blk.update(key="time", args={"at": at[:5], "days": [d for d in DAYS if d in days]})
    elif p == "sun":
        _need(t, base | {"trigger", "event", "offset"})
        if t.get("event") not in ("sunrise", "sunset"):
            raise NoFit("sun_event")
        off = t.get("offset", 0)
        if not isinstance(off, int) or off % 60 or abs(off) > 180 * 60 or ("offset" in t and off == 0):
            raise NoFit("sun_offset")
        blk.update(key="sun", args={"event": t["event"], "offset_min": off // 60})
    elif p == "state":
        _need(t, base | {"trigger", "entity_id", "to", "from", "for"})
        eid = _eid(t.get("entity_id"))
        dom = eid.split(".")[0]
        if dom in PRESENCE_DOMAINS:
            if set(t) - base - {"trigger", "entity_id", "to"} or t.get("to") not in ("home", "not_home"):
                raise NoFit("presence_shape")
            blk.update(key="presence", args={"entity_id": eid, "place": "home",
                                             "event": "arrive" if t["to"] == "home" else "leave"})
        elif dom == "schedule":
            if set(t) - base - {"trigger", "entity_id", "to"} or t.get("to") not in ("on", "off"):
                raise NoFit("schedule_shape")
            blk.update(key="schedule", args={"entity_id": eid, "event": "start" if t["to"] == "on" else "end"})
        else:
            if dom in NOT_DEVICE and dom not in HELPER_DOMAINS:
                raise NoFit("entity_domain")
            if "to" not in t and "from" not in t:
                raise NoFit("state_any_change")
            args: dict[str, Any] = {"entity_id": eid}
            for k in ("to", "from"):
                if k in t:
                    args[k] = _state_val(t[k])
            if "for" in t:
                f = t["for"]
                if not isinstance(f, int) or f <= 0 or f > 86400:
                    raise NoFit("duration")
                args["for_s"] = f
            blk.update(key="helper_changes" if dom in HELPER_DOMAINS else "state", args=args)
    elif p == "numeric_state":
        _need(t, base | {"trigger", "entity_id", "above", "below", "for"})
        eid = _eid(t.get("entity_id"))
        if "above" not in t and "below" not in t:
            raise NoFit("numeric_shape")
        args = {"entity_id": eid}
        for k in ("above", "below"):
            if k in t:
                args[k] = _num(t[k])
        if "for" in t:
            if not isinstance(t["for"], int) or not 0 < t["for"] <= 86400:
                raise NoFit("duration")
            args["for_s"] = t["for"]
        blk.update(key="numeric", args=args)
    elif p == "zone":
        _need(t, base | {"trigger", "entity_id", "zone", "event"})
        eid = _eid(t.get("entity_id"), PRESENCE_DOMAINS)
        zone = _eid(t.get("zone"), ("zone",))
        if t.get("event") not in ("enter", "leave"):
            raise NoFit("zone_event")
        blk.update(key="presence", args={"entity_id": eid, "place": zone,
                                         "event": "arrive" if t["event"] == "enter" else "leave"})
    elif p == "device":
        rest = {k: v for k, v in t.items() if k not in base | {"trigger", "device_id"}}
        if not isinstance(t.get("device_id"), str) or not _DEVID.match(t["device_id"]):
            raise NoFit("device_id")
        if not {"domain", "type"} <= set(rest):
            raise NoFit("device_trigger_shape")
        for k, v in rest.items():
            if k == "metadata":
                if not isinstance(v, dict) or any(not isinstance(x, (bool, int, str)) for x in v.values()):
                    raise NoFit("device_trigger_shape")
            elif not isinstance(v, str) or len(v) > 80 or _JINJA.search(v):
                raise NoFit("device_trigger_shape")
        blk.update(key="device_event", args={"device_id": t["device_id"], "trigger": rest})
    elif p == "event":
        _need(t, base | {"trigger", "event_type", "event_data"})
        ed = t.get("event_data") or {}
        if t.get("event_type") != "timer.finished" or set(ed) != {"entity_id"}:
            raise NoFit("event_trigger")
        blk.update(key="timer_finished", args={"entity_id": _eid(ed["entity_id"], ("timer",))})
    elif p == "time_pattern":
        _need(t, base | {"trigger", "minutes"})
        m = re.fullmatch(r"/(\d{1,2})", str(t.get("minutes", "")))
        if not m or not 1 <= int(m[1]) <= 59:
            raise NoFit("time_pattern")
        blk.update(key="every", args={"minutes": int(m[1])})
    elif p == "homeassistant":
        _need(t, base | {"trigger", "event"})
        if t.get("event") != "start":
            raise NoFit("hub_event")
        blk.update(key="hub_start", args={})
    elif p == "calendar":
        _need(t, base | {"trigger", "event", "entity_id", "offset"})
        if t.get("event") != "start":
            raise NoFit("calendar_event")
        off = t.get("offset", 0)
        if not isinstance(off, int) or off % 60 or abs(off) > 1440 * 60 or ("offset" in t and off == 0):
            raise NoFit("calendar_offset")
        blk.update(key="calendar", args={"entity_id": _eid(t.get("entity_id"), ("calendar",)), "offset_min": off // 60})
    else:
        raise NoFit(f"trigger:{p}")
    return blk


def build_trigger(b: dict[str, Any]) -> dict[str, Any]:
    k, a = b["key"], b["args"]
    if k == "time":
        t: dict[str, Any] = {"trigger": "time", "at": a["at"] + ":00"}
        if len(a["days"]) < 7:
            t["weekday"] = list(a["days"])
    elif k == "sun":
        t = {"trigger": "sun", "event": a["event"]}
        if a["offset_min"]:
            t["offset"] = hms(a["offset_min"] * 60)
    elif k in ("state", "helper_changes"):
        t = {"trigger": "state", "entity_id": a["entity_id"]}
        for x in ("from", "to"):
            if x in a:
                t[x] = a[x]
        if a.get("for_s"):
            t["for"] = hms(a["for_s"])
    elif k == "numeric":
        t = {"trigger": "numeric_state", "entity_id": a["entity_id"]}
        for x in ("above", "below"):
            if x in a:
                t[x] = a[x]
        if a.get("for_s"):
            t["for"] = hms(a["for_s"])
    elif k == "presence":
        if a["place"] == "home":
            t = {"trigger": "state", "entity_id": a["entity_id"], "to": "home" if a["event"] == "arrive" else "not_home"}
        else:
            t = {"trigger": "zone", "entity_id": a["entity_id"], "zone": a["place"],
                 "event": "enter" if a["event"] == "arrive" else "leave"}
    elif k == "schedule":
        t = {"trigger": "state", "entity_id": a["entity_id"], "to": "on" if a["event"] == "start" else "off"}
    elif k == "device_event":
        t = {"trigger": "device", "device_id": a["device_id"], **a["trigger"]}
    elif k == "timer_finished":
        t = {"trigger": "event", "event_type": "timer.finished", "event_data": {"entity_id": a["entity_id"]}}
    elif k == "every":
        t = {"trigger": "time_pattern", "minutes": f"/{a['minutes']}"}
    elif k == "hub_start":
        t = {"trigger": "homeassistant", "event": "start"}
    elif k == "calendar":
        t = {"trigger": "calendar", "event": "start", "entity_id": a["entity_id"]}
        if a["offset_min"]:
            t["offset"] = hms(a["offset_min"] * 60)
    else:
        raise Invalid("unknown_block", block=k)
    return _emit_common(b, t, trigger=True)


# ---------------------------------------------------------------- conditions ("only if")

def parse_condition(c: Any, depth: int = 0) -> dict[str, Any]:
    if not isinstance(c, dict):
        raise NoFit("condition_shorthand")
    blk: dict[str, Any] = {}
    base = _common(c, blk)
    p = c.get("condition")
    if p == "time":
        _need(c, base | {"condition", "after", "before", "weekday"})
        wd = c.get("weekday")
        if wd is not None and (not isinstance(wd, list) or not wd or set(wd) - set(DAYS)):
            raise NoFit("time_days")
        if "after" not in c and "before" not in c:
            if wd is None:
                raise NoFit("time_shape")
            blk.update(key="days", args={"days": list(wd)})
        else:
            args: dict[str, Any] = {}
            for k, mk in (("after", "from"), ("before", "to")):
                if k in c:
                    v = c[k]
                    if not isinstance(v, str) or not _HHMMSS.match(v) or not v.endswith(":00"):
                        raise NoFit("time_window_entity")
                    args[mk] = v[:5]
            if wd is not None:
                args["days"] = list(wd)
            blk.update(key="time_window", args=args)
    elif p == "sun":
        _need(c, base | {"condition", "after", "before", "after_offset", "before_offset"})
        args = {}
        for k in ("after", "before"):
            if k in c:
                if c[k] not in ("sunrise", "sunset"):
                    raise NoFit("sun_event")
                args[k] = c[k]
                off = c.get(k + "_offset", 0)
                if not isinstance(off, int) or off % 60 or abs(off) > 180 * 60 or (k + "_offset" in c and off == 0):
                    raise NoFit("sun_offset")
                if off:
                    args[k + "_offset_min"] = off // 60
            elif k + "_offset" in c:
                raise NoFit("sun_offset")
        if not args:
            raise NoFit("sun_shape")
        blk.update(key="sun_window", args=args)
    elif p == "state":
        _need(c, base | {"condition", "entity_id", "state"})
        eid = _eid(c.get("entity_id"))
        st = _state_val(c.get("state"))
        dom = eid.split(".")[0]
        if dom in PRESENCE_DOMAINS:
            if st not in ("home", "not_home"):
                raise NoFit("presence_state")
            blk.update(key="presence_is", args={"entity_id": eid, "state": st})
        elif dom in HELPER_DOMAINS or dom in ("schedule", "timer"):   # all nine virtual-device types (D-P3-5)
            blk.update(key="helper_is", args={"entity_id": eid, "state": st})
        elif dom in NOT_DEVICE:
            raise NoFit("entity_domain")
        else:
            blk.update(key="state_is", args={"entity_id": eid, "state": st})
    elif p == "numeric_state":
        _need(c, base | {"condition", "entity_id", "above", "below"})
        args = {"entity_id": _eid(c.get("entity_id"))}
        if "above" not in c and "below" not in c:
            raise NoFit("numeric_shape")
        for k in ("above", "below"):
            if k in c:
                args[k] = _num(c[k])
        blk.update(key="numeric_is", args=args)
    elif p in ("and", "or", "not"):
        _need(c, base | {"condition", "conditions"})
        if depth >= 1:
            raise NoFit("nesting")
        kids = c.get("conditions")
        if not isinstance(kids, list) or not kids:
            raise NoFit("group_shape")
        blk.update(key={"and": "all_of", "or": "any_of", "not": "not"}[p], args={},
                   children=[parse_condition(x, depth + 1) for x in kids])
    else:
        raise NoFit(f"condition:{p}")
    return blk


def build_condition(b: dict[str, Any]) -> dict[str, Any]:
    k, a = b["key"], b["args"]
    if k == "time_window":
        c: dict[str, Any] = {"condition": "time"}
        if "from" in a:
            c["after"] = a["from"] + ":00"
        if "to" in a:
            c["before"] = a["to"] + ":00"
        if "days" in a:
            c["weekday"] = list(a["days"])
    elif k == "days":
        c = {"condition": "time", "weekday": list(a["days"])}
    elif k == "sun_window":
        c = {"condition": "sun"}
        for x in ("after", "before"):
            if x in a:
                c[x] = a[x]
                if a.get(x + "_offset_min"):
                    c[x + "_offset"] = hms(a[x + "_offset_min"] * 60)
    elif k in ("state_is", "presence_is", "helper_is"):
        c = {"condition": "state", "entity_id": a["entity_id"], "state": a["state"]}
    elif k == "numeric_is":
        c = {"condition": "numeric_state", "entity_id": a["entity_id"]}
        for x in ("above", "below"):
            if x in a:
                c[x] = a[x]
    elif k in ("all_of", "any_of", "not"):
        c = {"condition": {"all_of": "and", "any_of": "or", "not": "not"}[k],
             "conditions": [build_condition(x) for x in b["children"]]}
    else:
        raise Invalid("unknown_block", block=k)
    return _emit_common(b, c)


# ---------------------------------------------------------------- actions ("then")

def _target_one(a: dict[str, Any]) -> str:
    t = a.get("target") or {}
    if set(t) != {"entity_id"}:
        raise NoFit("target_not_entity")
    return _eid(t["entity_id"])


def parse_action(a: Any, device_cmds: dict[str, dict[str, tuple]], depth: int = 0) -> dict[str, Any]:
    if not isinstance(a, dict):
        raise NoFit("action_shape")
    blk: dict[str, Any] = {}
    base = _common(a, blk)
    if "action" in a:
        _need(a, base | {"action", "target", "data"})
        svc = a["action"]
        if not isinstance(svc, str) or "." not in svc or _JINJA.search(svc):
            raise NoFit("action_template")
        dom, name = svc.split(".", 1)
        data = a.get("data") or {}
        if dom == "scene" and name == "turn_on":
            if data:
                raise NoFit("scene_data")
            blk.update(key="scene", args={"entity_id": _eid(_target_one(a), ("scene",))})
        elif dom == "script":
            if name == "turn_on":
                eid = _eid(_target_one(a), ("script",))
                if set(data) - {"variables"}:
                    raise NoFit("script_data")
                inputs, wait = data.get("variables", {}), False
            else:
                if "target" in a:
                    raise NoFit("script_target")
                eid, inputs, wait = f"script.{name}", data, True
                _eid(eid)
            if not isinstance(inputs, dict):
                raise NoFit("script_inputs")
            for v in inputs.values():
                if isinstance(v, str):
                    _plain(v)
                elif not isinstance(v, (int, float, bool)):
                    raise NoFit("script_inputs")
            args = {"entity_id": eid, "wait": wait}
            if inputs:
                args["inputs"] = dict(inputs)
            blk.update(key="routine", args=args)
        elif dom == "automation" and name in ("turn_on", "turn_off"):
            if data:
                raise NoFit("automation_data")
            blk.update(key="rule_onoff", args={"entity_id": _eid(_target_one(a), ("automation",)), "on": name == "turn_on"})
        elif dom == "persistent_notification" and name == "create":
            _need(data, {"message", "title"}, "notify_option")
            args = {"message": _plain(data.get("message"))}
            if "title" in data:
                args["title"] = _plain(data["title"], NAME_MAX)
            if "target" in a:
                raise NoFit("notify_target")
            blk.update(key="notify", args=args)
        elif dom in HELPER_SET:
            eid = _eid(_target_one(a), (dom,))
            if name not in HELPER_SET[dom]:
                raise NoFit(f"service:{svc}")
            field = HELPER_SET[dom][name]
            args = {"entity_id": eid, "command": name}
            if field is None:
                if data:
                    raise NoFit("helper_data")
            else:
                if set(data) != {field}:
                    raise NoFit("helper_data")
                v = data[field]
                args["value"] = _plain(v, 100) if isinstance(v, str) else _num(v)
            blk.update(key="helper_set", args=args)
        elif dom == "timer" and name in ("start", "cancel"):
            eid = _eid(_target_one(a), ("timer",))
            args = {"entity_id": eid, "command": name}
            if name == "start" and data:
                _need(data, {"duration"}, "timer_data")
                d = secs(data["duration"])
                if d is None or not 0 < d <= 86400:
                    raise NoFit("duration")
                args["duration_s"] = d
            elif data:
                raise NoFit("timer_data")
            blk.update(key="timer", args=args)
        elif dom in device_cmds and dom not in NOT_DEVICE:
            eid = _target_one(a)
            if eid.split(".")[0] != dom:
                raise NoFit("entity_domain")
            cmd = next((c for c, (s, _f) in device_cmds[dom].items() if s == name), None)
            if cmd is None:
                raise NoFit(f"service:{svc}")
            fields = device_cmds[dom][cmd][1]
            extra = set(data) - set(fields)
            if extra:
                raise NoFit("device_field:" + ",".join(sorted(extra)))
            for v in data.values():
                if isinstance(v, str):
                    _plain(v, 64)
                elif isinstance(v, list):
                    if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in v):
                        raise NoFit("device_field_value")
                elif not isinstance(v, (int, float, bool)):
                    raise NoFit("device_field_value")
            args = {"entity_id": eid, "command": cmd}
            if data:
                args["fields"] = dict(data)
            blk.update(key="device", args=args)
        else:
            raise NoFit(f"service:{svc}")
    elif "delay" in a:
        _need(a, base | {"delay"})
        d = a["delay"]
        if not isinstance(d, int) or not 0 < d <= 86400:
            raise NoFit("duration")
        blk.update(key="wait", args={"seconds": d})
    elif "wait_for_trigger" in a:
        _need(a, base | {"wait_for_trigger", "timeout", "continue_on_timeout"})
        wt = a["wait_for_trigger"]
        if not isinstance(wt, list) or len(wt) != 1:
            raise NoFit("wait_shape")
        inner = parse_trigger(wt[0])
        if inner["key"] not in ("state", "helper_changes") or set(inner["args"]) != {"entity_id", "to"} \
                or "label" in inner or "tid" in inner:
            raise NoFit("wait_shape")
        args = dict(inner["args"])
        if "timeout" in a:
            if not isinstance(a["timeout"], int) or not 0 < a["timeout"] <= 86400:
                raise NoFit("duration")
            args["timeout_s"] = a["timeout"]
        if "continue_on_timeout" in a:
            if not isinstance(a["continue_on_timeout"], bool) or "timeout" not in a:
                raise NoFit("wait_shape")
            args["continue"] = a["continue_on_timeout"]
        blk.update(key="wait_until", args=args)
    elif "if" in a:
        _need(a, base | {"if", "then", "else"})
        if depth >= 1:
            raise NoFit("nesting")
        conds, then, els = a.get("if"), a.get("then"), a.get("else")
        if not isinstance(conds, list) or not conds or not isinstance(then, list) or not then:
            raise NoFit("if_shape")
        if els is not None and (not isinstance(els, list) or not els):
            raise NoFit("if_shape")
        blk.update(key="if", args={},
                   **{"if": [parse_condition(x, 1) for x in conds]},
                   then=[parse_action(x, device_cmds, depth + 1) for x in then],
                   **({"else": [parse_action(x, device_cmds, depth + 1) for x in els]} if els is not None else {}))
    elif "repeat" in a:
        _need(a, base | {"repeat"})
        r = a["repeat"]
        if depth >= 1:
            raise NoFit("nesting")
        if not isinstance(r, dict) or set(r) != {"count", "sequence"}:
            raise NoFit("repeat_shape")
        n = r["count"]
        if isinstance(n, bool) or not isinstance(n, int) or not 1 < n <= MAX_REPEAT:
            raise NoFit("repeat_count")
        seq = r["sequence"]
        if not isinstance(seq, list) or not seq:
            raise NoFit("repeat_shape")
        blk.update(key="repeat", args={"count": n}, do=[parse_action(x, device_cmds, depth + 1) for x in seq])
    elif "stop" in a:
        _need(a, base | {"stop"})
        blk.update(key="stop", args={"reason": _plain(a["stop"], NAME_MAX)} if a["stop"] else {})
    elif "condition" in a:
        raise NoFit("inline_condition")
    else:
        raise NoFit("action:" + ",".join(sorted(set(a) - {"alias"}))[:60])
    return blk


def build_action(b: dict[str, Any], device_cmds: dict[str, dict[str, tuple]]) -> dict[str, Any]:
    k, a = b["key"], b["args"]
    if k == "scene":
        x: dict[str, Any] = {"action": "scene.turn_on", "target": {"entity_id": a["entity_id"]}}
    elif k == "routine":
        if a.get("wait"):
            x = {"action": a["entity_id"]}
            if a.get("inputs"):
                x["data"] = dict(a["inputs"])
        else:
            x = {"action": "script.turn_on", "target": {"entity_id": a["entity_id"]}}
            if a.get("inputs"):
                x["data"] = {"variables": dict(a["inputs"])}
    elif k == "rule_onoff":
        x = {"action": "automation.turn_on" if a["on"] else "automation.turn_off", "target": {"entity_id": a["entity_id"]}}
    elif k == "notify":
        data = {"message": a["message"]}
        if "title" in a:
            data["title"] = a["title"]
        x = {"action": "persistent_notification.create", "data": data}
    elif k == "helper_set":
        dom = a["entity_id"].split(".")[0]
        x = {"action": f"{dom}.{a['command']}", "target": {"entity_id": a["entity_id"]}}
        field = HELPER_SET[dom][a["command"]]
        if field:
            x["data"] = {field: a["value"]}
    elif k == "timer":
        x = {"action": f"timer.{a['command']}", "target": {"entity_id": a["entity_id"]}}
        if a.get("duration_s"):
            x["data"] = {"duration": hms(a["duration_s"])}
    elif k == "device":
        dom = a["entity_id"].split(".")[0]
        if dom not in device_cmds or a["command"] not in device_cmds[dom]:
            raise Invalid("unknown_command", entity_id=a["entity_id"])
        x = {"action": f"{dom}.{device_cmds[dom][a['command']][0]}", "target": {"entity_id": a["entity_id"]}}
        if a.get("fields"):
            x["data"] = dict(a["fields"])
    elif k == "wait":
        x = {"delay": hms(a["seconds"])}
    elif k == "wait_until":
        x = {"wait_for_trigger": [{"trigger": "state", "entity_id": a["entity_id"], "to": a["to"]}]}
        if a.get("timeout_s"):
            x["timeout"] = hms(a["timeout_s"])
        if "continue" in a:
            x["continue_on_timeout"] = a["continue"]
    elif k == "if":
        x = {"if": [build_condition(c) for c in b["if"]], "then": [build_action(y, device_cmds) for y in b["then"]]}
        if b.get("else"):
            x["else"] = [build_action(y, device_cmds) for y in b["else"]]
    elif k == "repeat":
        x = {"repeat": {"count": a["count"], "sequence": [build_action(y, device_cmds) for y in b["do"]]}}
    elif k == "stop":
        x = {"stop": a.get("reason", "")}
    else:
        raise Invalid("unknown_block", block=k)
    return _emit_common(b, x)


# ================================================================== model <-> HA

def _ids(blocks: list[dict[str, Any]], prefix: str) -> None:
    for i, b in enumerate(blocks):
        b["id"] = f"{prefix}.{i}"
        for br in ("children", "if", "then", "else", "do"):
            if isinstance(b.get(br), list):
                _ids(b[br], f"{prefix}.{i}.{br}")


def _order(b: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "key", "args", "label", "tid", "children", "if", "then", "else", "do")
    return {k: (_order_list(b[k]) if k in ("children", "if", "then", "else", "do") else b[k]) for k in keys if k in b}


def _order_list(bl: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [_order(b) for b in bl]


def count_blocks(m: dict[str, Any]) -> int:
    def n(bl: list[dict[str, Any]]) -> int:
        return sum(1 + sum(n(b[br]) for br in ("children", "if", "then", "else", "do") if isinstance(b.get(br), list))
                   for b in bl)
    return n(m.get("when", [])) + n(m.get("only_if", [])) + n(m.get("then", []))


def build(m: dict[str, Any], item_id: str, device_cmds: dict[str, dict[str, tuple]], kind: str = "automation"
          ) -> dict[str, Any]:
    """Model -> HA config in the builder's normal form (what is written on save)."""
    then = m.get("then", [])
    cfg: dict[str, Any] = {"id": item_id, "alias": m["name"]} if kind == "automation" else {"alias": m["name"]}
    if m.get("description"):
        cfg["description"] = m["description"]
    cfg["mode"] = m.get("mode", "single")
    if m.get("max") is not None:
        cfg["max"] = m["max"]
    if kind == "automation":
        cfg["triggers"] = [build_trigger(b) for b in m.get("when", [])]
        cfg["conditions"] = [build_condition(b) for b in m.get("only_if", [])]
        cfg["actions"] = [build_action(b, device_cmds) for b in then]
    else:
        if m.get("fields"):
            cfg["fields"] = copy.deepcopy(m["fields"])
        cfg["sequence"] = [build_action(b, device_cmds) for b in then]
    return cfg


_SCRIPT_FIELD_SELECTORS = {"boolean", "number", "text", "select", "entity"}


def _parse_fields(f: Any) -> dict[str, Any]:
    if not isinstance(f, dict) or len(f) > 10:
        raise NoFit("fields_shape")
    for k, v in f.items():
        if not re.fullmatch(r"[a-z0-9_]{1,40}", str(k)) or not isinstance(v, dict):
            raise NoFit("fields_shape")
        _need(v, {"name", "description", "required", "default", "selector", "example"}, "field_option")
        sel = v.get("selector") or {}
        if not isinstance(sel, dict) or len(sel) != 1 or next(iter(sel)) not in _SCRIPT_FIELD_SELECTORS:
            raise NoFit("field_selector")
        for t in ("name", "description"):
            if t in v:
                _plain(v[t])
    return copy.deepcopy(f)


def model_from(cfg: dict[str, Any], device_cmds: dict[str, dict[str, tuple]], kind: str = "automation"
               ) -> dict[str, Any]:
    """HA config -> model. Raises NoFit(reason) unless the model rebuilds to the same HA normal form."""
    if not isinstance(cfg, dict):
        raise NoFit("shape")
    if "use_blueprint" in cfg:
        raise NoFit("template_rule")
    n = ha_normal(cfg, kind)
    top = {"id", "alias", "description", "mode", "max"} | (
        {"triggers", "conditions", "actions"} if kind == "automation" else {"id", "sequence", "fields", "icon"})
    _need(n, top, "top_option")
    if kind == "automation" and n.get("id") is None:
        raise NoFit("no_id")
    name = n.get("alias", n.get("id", ""))
    if not isinstance(name, str) or not name.strip() or len(name) > NAME_MAX * 2:
        raise NoFit("name")
    if n["mode"] not in MODES:
        raise NoFit("mode")
    m: dict[str, Any] = {"v": MODEL_V, "name": name, "description": _plain(n.get("description", ""), 1000),
                         "mode": n["mode"]}
    if "max" in n:
        if n["mode"] not in ("queued", "parallel") or isinstance(n["max"], bool) or not isinstance(n["max"], int):
            raise NoFit("mode")
        m["max"] = n["max"]
    if kind == "automation":
        m["when"] = [parse_trigger(t) for t in n["triggers"]]
        m["only_if"] = [parse_condition(c) for c in n["conditions"]]
        m["then"] = [parse_action(a, device_cmds) for a in n["actions"]]
        if not m["when"]:
            raise NoFit("no_trigger")
    else:
        if "icon" in n:
            raise NoFit("top_option:icon")
        m["when"], m["only_if"] = [], []
        m["then"] = [parse_action(a, device_cmds) for a in n["sequence"]]
        if "fields" in n:
            m["fields"] = _parse_fields(n["fields"])
    if not m["then"]:
        raise NoFit("no_action")
    if count_blocks(m) > MAX_BLOCKS:
        raise NoFit("too_many_blocks")
    for sec in ("when", "only_if", "then"):
        m[sec] = _order_list(m[sec])
        _ids(m[sec], sec)
    rebuilt = build(m, n.get("id", ""), device_cmds, kind)
    want = dict(n)
    if kind != "automation":
        want.pop("id", None)
    if ha_normal(rebuilt, kind) != want:
        raise NoFit("round_trip")
    return m


# ================================================================== member vs owner blocks (plan 3.3)

def needs_automate(m: dict[str, Any]) -> bool:
    """True when the model uses anything beyond today's simple Rules tab (members may not save it)."""
    if m.get("mode", "single") != "single" or m.get("max") is not None or m.get("fields"):
        return True
    for b in m.get("when", []):
        if b["key"] not in ("time", "sun", "state", "helper_changes") \
                and not (b["key"] == "presence" and b["args"]["place"] == "home"):
            return True
        if b.get("tid"):
            return True
    for b in m.get("only_if", []):
        if b["key"] != "time_window" or "days" in b["args"] or set(b["args"]) != {"from", "to"}:
            return True
    for b in m.get("then", []):
        if b["key"] == "scene":
            continue
        if b["key"] in ("device", "helper_set") and b["args"]["entity_id"].split(".")[0] in SIMPLE_ACTION_DOMAINS \
                and b["args"]["command"] in SIMPLE_COMMANDS and not b["args"].get("fields"):
            continue
        return True
    return False


# ================================================================== class A: today's portal spec -> model

def model_from_portal_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """scene_util.clean_rule output -> model (lossless for every spec today's Rules tab can store)."""
    t = spec["trigger"]
    if t["type"] == "time":
        when = {"key": "time", "args": {"at": t["at"], "days": list(t["days"])}}
    elif t["type"] == "sun":
        when = {"key": "sun", "args": {"event": t["event"], "offset_min": t["offset_min"]}}
    elif t["type"] == "state":
        args: dict[str, Any] = {"entity_id": t["entity_id"], "to": t["to"]}
        if t.get("for_min"):
            args["for_s"] = t["for_min"] * 60
        dom = t["entity_id"].split(".")[0]
        when = {"key": "helper_changes" if dom in HELPER_DOMAINS else "state", "args": args}
    else:
        when = {"key": "presence", "args": {"entity_id": t["entity_id"], "place": "home",
                                            "event": "arrive" if t["to"] == "home" else "leave"}}
    only_if = []
    if spec.get("only_between"):
        only_if.append({"key": "time_window", "args": {"from": spec["only_between"]["from"],
                                                       "to": spec["only_between"]["to"]}})
    then = []
    for a in spec["actions"]:
        if a["type"] == "scene":
            then.append({"key": "scene", "args": {"entity_id": a["scene_id"]}})
        elif a["entity_id"].startswith("input_boolean."):
            then.append({"key": "helper_set", "args": {"entity_id": a["entity_id"], "command": a["command"]}})
        elif a["entity_id"].startswith("cover."):
            # Today's builder writes cover.turn_on/off, which HA covers do not have (the action fails at run time).
            # The model uses the real cover commands, so the first save fixes the rule.
            cmd = "open_cover" if a["command"] == "turn_on" else "close_cover"
            then.append({"key": "device", "args": {"entity_id": a["entity_id"], "command": cmd}})
        else:
            then.append({"key": "device", "args": {"entity_id": a["entity_id"], "command": a["command"]}})
    m = {"v": MODEL_V, "name": spec["name"], "description": "", "mode": "single",
         "when": [when], "only_if": only_if, "then": then}
    for sec in ("when", "only_if", "then"):
        m[sec] = _order_list(m[sec])
        _ids(m[sec], sec)
    return m


# ================================================================== inventory classes (plan 5)

HA_DEFAULT_BLUEPRINTS = ("homeassistant/motion_light.yaml", "homeassistant/notify_leaving_zone.yaml",
                         "homeassistant/confirmable_notification.yaml")


def classify(cfg: Any, *, kind: str, builtin_ids: frozenset[str] | set[str],
             device_cmds: dict[str, dict[str, tuple]],
             portal_spec_from: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None
             ) -> tuple[str, str]:
    """-> (class, reason). Classes A (portal), B (model), C (template), D (Advanced), E (Built-in)."""
    if not isinstance(cfg, dict):
        return "D", "shape"
    iid = str(cfg.get("id", ""))
    if iid and iid in builtin_ids:
        return "E", "builtin"
    if "use_blueprint" in cfg:
        ub = cfg["use_blueprint"] if isinstance(cfg["use_blueprint"], dict) else {}
        path = str(ub.get("path", ""))
        if path.startswith("sentinel/"):
            return "C", "tez_template"
        if path in HA_DEFAULT_BLUEPRINTS:
            return "C", "ha_default_template"
        return "D", "other_template"
    if kind == "automation" and iid.startswith("portal_") and portal_spec_from is not None:
        if portal_spec_from(cfg) is not None:
            return "A", "portal"
    try:
        model_from(cfg, device_cmds, kind)
    except NoFit as e:
        return "D", e.reason.split(":")[0] if not e.reason.startswith(("trigger:", "condition:", "service:")) \
            else e.reason
    return "B", "model"
