"""Pure helpers for the portal Calendar and To-do pages (TEZ-640 P2-D; no hub-core imports, unit-tested)."""
from __future__ import annotations

import re
from datetime import date, datetime, timedelta
from typing import Any

SUMMARY_MAX = 100
TEXT_MAX = 2000
RANGE_MAX_DAYS = 62
EVENTS_MAX = 500
ITEMS_MAX = 1000
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
# feature bits (calendar.CalendarEntityFeature / todo.TodoListEntityFeature)
CAL_CREATE, CAL_DELETE, CAL_UPDATE = 1, 2, 4
TODO_CREATE, TODO_DELETE, TODO_UPDATE, TODO_MOVE = 1, 2, 4, 8


class Invalid(ValueError):
    """Rejected input (message is shown to the user)."""


def clean_text(v: Any, what: str, required: bool, limit: int) -> str | None:
    if v is None or v == "":
        if required:
            raise Invalid(f"Enter a {what}")
        return None
    if not isinstance(v, str):
        raise Invalid(f"Invalid {what}")
    s = _CTRL.sub("", v).strip()
    if required and not s:
        raise Invalid(f"Enter a {what}")
    if len(s) > limit:
        raise Invalid(f"The {what} is too long (at most {limit} characters)")
    return s or None


def _parse(v: Any, all_day: bool) -> date | datetime:
    if not isinstance(v, str):
        raise Invalid("Enter a date")
    try:
        if all_day:
            return date.fromisoformat(v[:10])
        d = datetime.fromisoformat(v)
    except ValueError:
        raise Invalid("Enter a valid date and time") from None
    return d


def clean_event(ev: Any) -> dict[str, Any]:
    """Event editor input -> calendar event fields (dtstart/dtend as ISO strings for the hub's own schema).

    ev = {summary, start, end?, all_day?, description?, location?}. All-day: dates, end is exclusive (a one-day event
    ends the next day; an end on or before the start becomes start + 1 day). Timed: end must be after start (default +1 h).
    """
    if not isinstance(ev, dict):
        raise Invalid("Invalid event")
    all_day = ev.get("all_day", False)
    if not isinstance(all_day, bool):
        raise Invalid("Invalid event")
    out: dict[str, Any] = {"summary": clean_text(ev.get("summary"), "title", True, SUMMARY_MAX)}
    start = _parse(ev.get("start"), all_day)
    if all_day:
        end = _parse(ev["end"], True) if ev.get("end") else start + timedelta(days=1)
        if end <= start:
            end = start + timedelta(days=1)
        if (end - start).days > 366:
            raise Invalid("An event can last at most a year")
    else:
        end = _parse(ev["end"], False) if ev.get("end") else start + timedelta(hours=1)
        if (start.tzinfo is None) != (end.tzinfo is None):
            raise Invalid("Enter a valid date and time")
        if end <= start:
            raise Invalid("The end must be after the start")
        if end - start > timedelta(days=366):
            raise Invalid("An event can last at most a year")
    out["dtstart"], out["dtend"] = start.isoformat(), end.isoformat()
    for k, what, lim in (("description", "description", TEXT_MAX), ("location", "location", SUMMARY_MAX)):
        t = clean_text(ev.get(k), what, False, lim)
        if t:
            out[k] = t
    return out


def clean_range(start: Any, end: Any) -> tuple[datetime, datetime]:
    try:
        s, e = datetime.fromisoformat(str(start)), datetime.fromisoformat(str(end))
    except ValueError:
        raise Invalid("Invalid period") from None
    if (s.tzinfo is None) != (e.tzinfo is None) or e <= s:
        raise Invalid("Invalid period")
    if e - s > timedelta(days=RANGE_MAX_DAYS):
        raise Invalid(f"At most {RANGE_MAX_DAYS} days at a time")
    return s, e


def _iso(v: Any) -> str | None:
    return v.isoformat() if isinstance(v, (date, datetime)) else (str(v) if v is not None else None)


def event_view(calendar: str, e: Any) -> dict[str, Any]:
    """A hub CalendarEvent (object or dict) -> portal row."""
    g = (lambda k: e.get(k)) if isinstance(e, dict) else (lambda k: getattr(e, k, None))
    start = g("start")
    all_day = g("all_day") if isinstance(e, dict) and "all_day" in e else not isinstance(start, datetime)
    return {"calendar": calendar, "uid": g("uid"), "recurrence_id": g("recurrence_id"), "recurring": bool(g("rrule") or g("recurrence_id")),
            "summary": str(g("summary") or "")[:SUMMARY_MAX * 2], "description": g("description"), "location": g("location"),
            "start": _iso(start), "end": _iso(g("end")), "all_day": bool(all_day)}


def sort_events(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Agenda order: by start (all-day first on a day), then title. Trimmed to EVENTS_MAX."""
    def key(r):
        s = r["start"] or ""
        return (s[:10], 0 if r["all_day"] else 1, s, r["summary"].casefold())
    return sorted(rows, key=key)[:EVENTS_MAX]


def features(bits: int, kind: str) -> dict[str, bool]:
    bits = int(bits or 0)
    if kind == "calendar":
        return {"can_create": bool(bits & CAL_CREATE), "can_update": bool(bits & CAL_UPDATE), "can_delete": bool(bits & CAL_DELETE)}
    return {"can_create": bool(bits & TODO_CREATE), "can_update": bool(bits & TODO_UPDATE),
            "can_delete": bool(bits & TODO_DELETE), "can_move": bool(bits & TODO_MOVE)}


def item_view(i: Any) -> dict[str, Any]:
    g = (lambda k: i.get(k)) if isinstance(i, dict) else (lambda k: getattr(i, k, None))
    status = str(getattr(g("status"), "value", g("status")) or "needs_action")
    return {"uid": g("uid"), "summary": str(g("summary") or "")[:SUMMARY_MAX * 2], "done": status == "completed",
            "due": _iso(g("due")), "description": g("description")}


def clean_item(d: Any, new: bool) -> dict[str, Any]:
    """To-do item input -> {summary?, done?}. A new item needs a summary."""
    if not isinstance(d, dict):
        raise Invalid("Invalid item")
    out: dict[str, Any] = {}
    if new or "summary" in d:
        out["summary"] = clean_text(d.get("summary"), "item", True, SUMMARY_MAX)
    if "done" in d:
        if not isinstance(d["done"], bool):
            raise Invalid("Invalid item")
        out["done"] = d["done"]
    if not out:
        raise Invalid("Nothing to change")
    return out
