"""Virtual devices (HA storage helpers) for the portal (TEZ-670 plan rev 1, 3.2; D-P3-5). Pure Python, unit-tested.

Nine storage-based types only. The portal sends Sentinel fields; `clean_fields` keeps a strict subset of what HA
accepts (no icons, no regex patterns, no password mode, no schedule `data`, no templates anywhere) and returns the
dict handed to HA's own storage collection, which validates it again. Config-entry helpers are out of P3.
"""
from __future__ import annotations

import re
from typing import Any

TYPES = ("input_boolean", "input_number", "input_select", "input_text", "input_datetime", "input_button", "counter",
         "timer", "schedule")
MAX_PER_TYPE = 100
MAX_OPTIONS = 20
MAX_SLOTS = 10
DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_BAD = re.compile(r"[<>{}\\`]|\{\{|\{%")
_HHMM = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_ID = re.compile(r"^[a-z0-9_]{1,64}$")


class Invalid(ValueError):
    def __init__(self, key: str, **args: Any) -> None:
        super().__init__(key)
        self.key, self.info = key, args


def _text(v: Any, n: int, key: str, empty: bool = False) -> str:
    if not isinstance(v, str):
        raise Invalid(key)
    s = " ".join(v.split())
    if (not s and not empty) or len(s) > n or _BAD.search(s):
        raise Invalid(key)
    return s


def _num(v: Any, lo: float, hi: float, key: str) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
        raise Invalid(key, min=lo, max=hi)
    return v


def _int(v: Any, lo: int, hi: int, key: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise Invalid(key, min=lo, max=hi)
    return v


def _bool(v: Any, key: str) -> bool:
    if not isinstance(v, bool):
        raise Invalid(key)
    return v


def _hms(s: int) -> str:
    return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def valid_id(v: Any) -> bool:
    return isinstance(v, str) and bool(_ID.match(v))


def clean_fields(typ: str, raw: Any) -> dict[str, Any]:
    """Portal fields -> HA storage data for `typ`. Raises Invalid(key)."""
    if typ not in TYPES:
        raise Invalid("unknown_type")
    if not isinstance(raw, dict):
        raise Invalid("bad_fields")
    known = {"name", "initial", "min", "max", "step", "mode", "unit", "options", "has_date", "has_time",
             "restore", "duration_s", "week"}
    if set(raw) - known:
        raise Invalid("bad_fields", extra=sorted(set(raw) - known))
    out: dict[str, Any] = {"name": _text(raw.get("name"), 60, "name")}
    g = raw.get
    if typ == "input_boolean":
        if "initial" in raw:
            out["initial"] = _bool(g("initial"), "initial")
    elif typ == "input_number":
        lo, hi = _num(g("min", 0), -1e6, 1e6, "min"), _num(g("max", 100), -1e6, 1e6, "max")
        if lo >= hi:
            raise Invalid("min_max")
        out.update(min=lo, max=hi, step=_num(g("step", 1), 1e-3, hi - lo, "step"),
                   mode=g("mode", "slider") if g("mode", "slider") in ("slider", "box") else _bad("mode"))
        if "initial" in raw:
            out["initial"] = _num(g("initial"), lo, hi, "initial")
        if g("unit"):
            out["unit_of_measurement"] = _text(g("unit"), 10, "unit")
    elif typ == "input_select":
        opts = g("options")
        if not isinstance(opts, list) or not 1 <= len(opts) <= MAX_OPTIONS:
            raise Invalid("options", max=MAX_OPTIONS)
        clean = [_text(o, 40, "options") for o in opts]
        if len({o.casefold() for o in clean}) != len(clean):
            raise Invalid("options_unique")
        out["options"] = clean
        if "initial" in raw:
            if g("initial") not in clean:
                raise Invalid("initial")
            out["initial"] = g("initial")
    elif typ == "input_text":
        lo, hi = _int(g("min", 0), 0, 255, "min"), _int(g("max", 100), 1, 255, "max")
        if lo > hi:
            raise Invalid("min_max")
        out.update(min=lo, max=hi, mode="text")
        if "initial" in raw:
            init = _text(g("initial"), hi, "initial", empty=True)
            if len(init) < lo:
                raise Invalid("initial")
            out["initial"] = init
    elif typ == "input_datetime":
        hd, ht = _bool(g("has_date", False), "has_date"), _bool(g("has_time", True), "has_time")
        if not (hd or ht):
            raise Invalid("has_date_or_time")
        out.update(has_date=hd, has_time=ht)
    elif typ == "input_button":
        pass
    elif typ == "counter":
        lo = None if g("min") is None else _int(g("min"), -10**6, 10**6, "min")
        hi = None if g("max") is None else _int(g("max"), -10**6, 10**6, "max")
        if lo is not None and hi is not None and lo >= hi:
            raise Invalid("min_max")
        init = _int(g("initial", 0), -10**6, 10**6, "initial")
        if (lo is not None and init < lo) or (hi is not None and init > hi):
            raise Invalid("initial")
        out.update(initial=init, minimum=lo, maximum=hi, step=_int(g("step", 1), 1, 10**4, "step"),
                   restore=_bool(g("restore", True), "restore"))
    elif typ == "timer":
        out.update(duration=_hms(_int(g("duration_s", 300), 1, 86400, "duration")),
                   restore=_bool(g("restore", False), "restore"))
    elif typ == "schedule":
        week = g("week") or {}
        if not isinstance(week, dict) or set(week) - set(DAYS):
            raise Invalid("week")
        for d in DAYS:
            slots = week.get(d) or []
            if not isinstance(slots, list) or len(slots) > MAX_SLOTS:
                raise Invalid("week", max=MAX_SLOTS)
            rows = []
            for s in slots:
                if not (isinstance(s, dict) and set(s) == {"from", "to"} and isinstance(s["from"], str)
                        and isinstance(s["to"], str) and _HHMM.match(s["from"])
                        and (_HHMM.match(s["to"]) or s["to"] == "24:00")):
                    raise Invalid("slot")
                if s["to"] != "24:00" and s["to"] <= s["from"]:
                    raise Invalid("slot_order")
                rows.append((s["from"], s["to"]))
            rows.sort()
            if any(rows[i][1] > rows[i + 1][0] for i in range(len(rows) - 1)):
                raise Invalid("slot_overlap")
            out[d] = [{"from": f + ":00", "to": t + ":00"} for f, t in rows]
    for k in ("options", "has_date", "has_time", "duration_s", "week", "restore", "min", "max", "step", "mode",
              "unit", "initial"):
        if k in raw and not _allowed(typ, k):
            raise Invalid("bad_fields", extra=[k])
    return out


_ALLOWED = {
    "input_boolean": {"initial"}, "input_number": {"min", "max", "step", "mode", "unit", "initial"},
    "input_select": {"options", "initial"}, "input_text": {"min", "max", "initial"},
    "input_datetime": {"has_date", "has_time"}, "input_button": set(),
    "counter": {"initial", "min", "max", "step", "restore"}, "timer": {"duration_s", "restore"}, "schedule": {"week"},
}


def _allowed(typ: str, k: str) -> bool:
    return k in _ALLOWED[typ]


def _bad(key: str):
    raise Invalid(key)


def _secs(v: Any) -> int | None:
    if isinstance(v, str):
        p = v.split(":")
        if len(p) == 3 and all(x.isdigit() for x in p):
            return int(p[0]) * 3600 + int(p[1]) * 60 + int(p[2])
    if isinstance(v, dict):
        return int(v.get("hours", 0)) * 3600 + int(v.get("minutes", 0)) * 60 + int(v.get("seconds", 0))
    return None


def view(typ: str, item: dict[str, Any]) -> dict[str, Any]:
    """HA storage item -> Sentinel fields (the inverse of clean_fields; unknown HA options are dropped)."""
    out: dict[str, Any] = {"name": str(item.get("name", ""))}
    g = item.get
    if typ == "input_boolean" and "initial" in item:
        out["initial"] = bool(g("initial"))
    elif typ == "input_number":
        out.update({k: g(k) for k in ("min", "max", "step", "mode", "initial") if k in item})
        if g("unit_of_measurement"):
            out["unit"] = g("unit_of_measurement")
    elif typ == "input_select":
        out["options"] = list(g("options") or [])
        if "initial" in item and g("initial") is not None:
            out["initial"] = g("initial")
    elif typ == "input_text":
        out.update({k: g(k) for k in ("min", "max", "initial") if k in item})
    elif typ == "input_datetime":
        out.update(has_date=bool(g("has_date")), has_time=bool(g("has_time")))
    elif typ == "counter":
        out.update(initial=g("initial", 0), min=g("minimum"), max=g("maximum"), step=g("step", 1),
                   restore=g("restore", True))
    elif typ == "timer":
        out.update(duration_s=_secs(g("duration", "00:05:00")), restore=bool(g("restore", False)))
    elif typ == "schedule":
        out["week"] = {d: [{"from": str(s.get("from", ""))[:5], "to": str(s.get("to", ""))[:5]} for s in (g(d) or [])
                           if isinstance(s, dict)] for d in DAYS}
    return out


def fits(typ: str, item: dict[str, Any]) -> bool:
    """True when the portal can edit this item without losing anything (the view rebuilds to the same data)."""
    try:
        rebuilt = clean_fields(typ, view(typ, item))
    except Invalid:
        return False
    have = {k: v for k, v in item.items() if k != "id"}
    if typ == "input_text":
        have.setdefault("mode", "text")
    if typ == "timer" and _secs(have.get("duration")) == _secs(rebuilt.get("duration")):
        have["duration"] = rebuilt["duration"]   # HA stores "0:01:30", the portal writes "00:01:30"
    return all(have.get(k) == v for k, v in rebuilt.items()) and set(have) <= set(rebuilt) | {"icon"} \
        and not have.get("icon")


def used_by(entity_id: str, automations: list[Any], scripts: dict[str, Any]) -> int:
    """How many rules/routines name this entity anywhere in their config (delete guard)."""
    return len(users_of(entity_id, automations, scripts))


def users_of(entity_id: str, automations: list[Any], scripts: dict[str, Any]) -> list[str]:
    """Names of the rules/routines that name this entity anywhere in their config."""
    import json
    rx = re.compile(r'(?<![a-z0-9_.])' + re.escape(entity_id) + r'(?![a-z0-9_])')
    return [str((c or {}).get("alias") or "?") for c in [*automations, *(scripts or {}).values()]
            if rx.search(json.dumps(c, default=str))]
