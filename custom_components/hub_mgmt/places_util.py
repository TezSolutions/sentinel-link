"""Pure helpers for the portal People & places page (TEZ-640 P2-D; no hub-core imports, unit-tested).

D-D3 (a): members see Home / Away / place name only. Coordinates (places and people) are added only for the owner.
The hub's home place is always called "Home" (the portal never shows the hub core's default zone name or ids).
"""
from __future__ import annotations

import re
from typing import Any

NAME_MAX = 40
RADIUS_MIN = 10.0
RADIUS_MAX = 50000.0
MAX_PLACES = 50
MAX_PERSONS = 50
MAX_TRACKERS = 10
_BAD = re.compile(r"[<>{}\x00-\x1f]")


class Invalid(ValueError):
    """Rejected input (message is shown to the owner)."""


def clean_name(v: Any, what: str = "name") -> str:
    if not isinstance(v, str):
        raise Invalid(f"Enter a {what}")
    s = " ".join(v.split())
    if not s:
        raise Invalid(f"Enter a {what}")
    if len(s) > NAME_MAX:
        raise Invalid(f"The {what} is too long (at most {NAME_MAX} characters)")
    if _BAD.search(s):
        raise Invalid(f"The {what} has characters that are not allowed")
    return s


def clean_place(d: Any) -> dict[str, Any]:
    """Place editor input -> zone fields (name, latitude, longitude, radius, passive)."""
    if not isinstance(d, dict):
        raise Invalid("Invalid place")
    name = clean_name(d.get("name"))
    if name.casefold() == "home":
        raise Invalid("Home is set in System › Settings")
    if any(isinstance(d.get(k), bool) for k in ("latitude", "longitude", "radius")):
        raise Invalid("Choose where the place is")
    try:
        lat, lon = float(d.get("latitude")), float(d.get("longitude"))
    except (TypeError, ValueError):
        raise Invalid("Choose where the place is") from None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):   # also false for NaN
        raise Invalid("Choose where the place is")
    try:
        radius = float(d.get("radius", 100))
    except (TypeError, ValueError):
        raise Invalid("Enter a radius in metres") from None
    if not RADIUS_MIN <= radius <= RADIUS_MAX:
        raise Invalid(f"The radius must be between {int(RADIUS_MIN)} and {int(RADIUS_MAX)} m")
    passive = d.get("passive", False)
    if not isinstance(passive, bool):
        raise Invalid("Invalid passive setting")
    return {"name": name, "latitude": round(lat, 6), "longitude": round(lon, 6), "radius": round(radius, 1), "passive": passive}


def clean_trackers(v: Any, existing: set[str]) -> list[str]:
    if v is None:
        return []
    if not isinstance(v, list) or len(v) > MAX_TRACKERS:
        raise Invalid(f"At most {MAX_TRACKERS} devices can track a person")
    out = []
    for t in v:
        if not isinstance(t, str) or not t.startswith("device_tracker.") or t not in existing:
            raise Invalid("That device is not on this hub")
        if t not in out:
            out.append(t)
    return out


def presence(state: str | None, place_names: set[str]) -> tuple[str, str | None]:
    """Person state -> (where, place): ("home", None) | ("away", None) | ("place", name) | ("unknown", None)."""
    if state == "home":
        return "home", None
    if state == "not_home":
        return "away", None
    if state in (None, "", "unknown", "unavailable"):
        return "unknown", None
    if state in place_names:
        return "place", state
    # a place that is not (or no longer) on the hub: never echo a raw state value
    return "away", None


def person_view(p: dict[str, Any], owner: bool) -> dict[str, Any]:
    """p: {id, name, state, place_names, since, user_id, user_name, trackers, editable, latitude, longitude}."""
    where, place = presence(p.get("state"), p.get("place_names") or set())
    out: dict[str, Any] = {"name": p.get("name") or "", "where": where, "place": place, "since": p.get("since")}
    if owner:
        out.update({"id": p.get("id"), "user_id": p.get("user_id"), "user_name": p.get("user_name"),
                    "trackers": p.get("trackers") or [], "editable": bool(p.get("editable")),
                    "latitude": p.get("latitude"), "longitude": p.get("longitude")})
    return out


def place_view(z: dict[str, Any], owner: bool) -> dict[str, Any]:
    """z: {id, home, name, radius, passive, people, latitude, longitude, editable}. Home always shows as name None."""
    home = bool(z.get("home"))
    out: dict[str, Any] = {"home": home, "name": None if home else z.get("name"), "radius": z.get("radius"),
                           "people": int(z.get("people") or 0), "passive": bool(z.get("passive"))}
    if owner:
        out.update({"id": z.get("id"), "latitude": z.get("latitude"), "longitude": z.get("longitude"),
                    "editable": bool(z.get("editable")) and not home})
    return out


def count_at(people: list[dict[str, Any]], home: bool, name: str | None) -> int:
    """People at a place now, from the presence the page shows (person views)."""
    if home:
        return sum(1 for p in people if p.get("where") == "home")
    return sum(1 for p in people if p.get("where") == "place" and p.get("place") == name)


def duplicate(name: str, others: list[str]) -> bool:
    return any(name.casefold() == (o or "").casefold() for o in others)
