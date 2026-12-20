"""Pure helpers for the portal Energy page (TEZ-640 P2-D; no hub-core imports, unit-tested).

The hub keeps long-term statistics per meter. The portal never sees statistic ids for reading: the hub maps each
configured meter to a role (grid_in, grid_out, solar, battery_in, battery_out, cost, compensation) and sums the hourly
"change" values HA itself uses for its energy dashboard. "used" follows HA's formula:
    used = grid_in + solar + battery_out - grid_out - battery_in
"""
from __future__ import annotations

import copy
import re
from datetime import date, timedelta
from typing import Any

PERIODS = ("day", "week", "month", "year")
# portal period -> recorder statistics period (bucket size)
BUCKET = {"day": "hour", "week": "day", "month": "day", "year": "month"}
ROLES = ("grid_in", "grid_out", "solar", "battery_in", "battery_out")
MONEY_ROLES = ("cost", "compensation")
MAX_SOLAR = 5
MAX_BATTERY = 5
MAX_DEVICES = 50
TOP_DEVICES = 10
STAT_RE = re.compile(r"^[a-z0-9_]+[.:][a-z0-9_]+$")
PRICE_MAX = 1000.0


class Invalid(ValueError):
    """Rejected set-up input (message is shown to the owner)."""


def period_bounds(period: str, day: date) -> tuple[date, date]:
    """[start, end) of the calendar period that contains `day` (week starts on Monday)."""
    if period == "day":
        return day, day + timedelta(days=1)
    if period == "week":
        start = day - timedelta(days=day.weekday())
        return start, start + timedelta(days=7)
    if period == "month":
        start = day.replace(day=1)
        nxt = (start.replace(year=start.year + 1, month=1) if start.month == 12 else start.replace(month=start.month + 1))
        return start, nxt
    if period == "year":
        return day.replace(month=1, day=1), day.replace(year=day.year + 1, month=1, day=1)
    raise Invalid("Unknown period")


def shift(period: str, day: date, steps: int) -> date:
    """The day `steps` periods before (-) or after (+) `day`, used for previous / next."""
    start, _ = period_bounds(period, day)
    if period == "day":
        return start + timedelta(days=steps)
    if period == "week":
        return start + timedelta(days=7 * steps)
    if period == "month":
        m = start.year * 12 + (start.month - 1) + steps
        return date(m // 12, m % 12 + 1, 1)
    return date(start.year + steps, 1, 1)


def source_roles(prefs: dict[str, Any] | None, cost_sensors: dict[str, str] | None = None) -> list[tuple[str, str]]:
    """(role, statistic_id) for every meter the Energy page reads. Gas, water and 'home' sources are not shown in P2-D."""
    out: list[tuple[str, str]] = []
    cost_sensors = cost_sensors or {}
    for src in (prefs or {}).get("energy_sources") or []:
        t = src.get("type")
        if t == "grid":
            if src.get("stat_energy_from"):
                out.append(("grid_in", src["stat_energy_from"]))
                cost = src.get("stat_cost") or cost_sensors.get(src["stat_energy_from"])
                if cost:
                    out.append(("cost", cost))
            if src.get("stat_energy_to"):
                out.append(("grid_out", src["stat_energy_to"]))
                comp = src.get("stat_compensation") or cost_sensors.get(src["stat_energy_to"])
                if comp:
                    out.append(("compensation", comp))
        elif t == "solar" and src.get("stat_energy_from"):
            out.append(("solar", src["stat_energy_from"]))
        elif t == "battery":
            if src.get("stat_energy_from"):
                out.append(("battery_out", src["stat_energy_from"]))
            if src.get("stat_energy_to"):
                out.append(("battery_in", src["stat_energy_to"]))
            for key, role in (("stat_energy_to_home", "battery_out"), ("stat_energy_to_grid", "battery_out"),
                              ("stat_energy_from_grid", "battery_in"), ("stat_energy_from_solar", "battery_in")):
                if src.get(key):
                    out.append((role, src[key]))
    return out


def devices(prefs: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Electricity devices in the order the owner set them up (water and gas devices are not shown)."""
    return [d for d in (prefs or {}).get("device_consumption") or [] if d.get("stat_consumption")]


def is_set_up(prefs: dict[str, Any] | None) -> bool:
    roles = {r for r, _ in source_roles(prefs)}
    return bool(roles & {"grid_in", "solar", "battery_out"}) or bool(devices(prefs))


def _num(v: Any) -> float:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return 0.0
    return f if f == f else 0.0  # NaN -> 0


def used(b: dict[str, float]) -> float:
    return b.get("grid_in", 0.0) + b.get("solar", 0.0) + b.get("battery_out", 0.0) - b.get("grid_out", 0.0) - b.get("battery_in", 0.0)


def aggregate(roles: list[tuple[str, str]], rows: dict[str, list[dict[str, Any]]], keys: list[str]) -> dict[str, Any]:
    """Sum recorder 'change' rows per role and bucket.

    roles: (role, statistic_id); rows: statistic_id -> [{"start": bucket key, "change": float}]; keys: every bucket key of
    the period in order (buckets without data are 0, so the chart always has the full axis).
    """
    buckets: dict[str, dict[str, float]] = {k: {} for k in keys}
    for role, stat in roles:
        for r in rows.get(stat) or []:
            k = r.get("start")
            if k not in buckets:
                continue
            buckets[k][role] = buckets[k].get(role, 0.0) + _num(r.get("change"))
    out_b = []
    totals: dict[str, float] = {}
    present = {r for r, _ in roles}
    for k in keys:
        b = buckets[k]
        row: dict[str, Any] = {"start": k}
        for role in (*ROLES, *MONEY_ROLES):
            if role in present:
                row[role] = round(b.get(role, 0.0), 3)
                totals[role] = totals.get(role, 0.0) + b.get(role, 0.0)
        row["used"] = round(max(0.0, used(b)), 3)
        totals["used"] = totals.get("used", 0.0) + max(0.0, used(b))
        out_b.append(row)
    return {"buckets": out_b, "totals": {k: round(v, 3) for k, v in totals.items()}, "sources": sorted(present)}


def top_devices(devs: list[dict[str, Any]], rows: dict[str, list[dict[str, Any]]], names: dict[str, str], used_total: float,
                keys: list[str], limit: int = TOP_DEVICES) -> list[dict[str, Any]]:
    """Devices by usage in the period, biggest first. A device is addressed by its position in the set-up (no ids).
    Only rows inside the period count (the recorder also returns the bucket that starts at the period's end)."""
    inside = set(keys)
    out = []
    for idx, d in enumerate(devs):
        kwh = sum(_num(r.get("change")) for r in rows.get(d["stat_consumption"]) or [] if r.get("start") in inside)
        out.append({"index": idx, "name": d.get("name") or names.get(d["stat_consumption"]) or f"Device {idx + 1}",
                    "kwh": round(kwh, 3), "share": round(kwh / used_total, 4) if used_total > 0 else None,
                    "inside": d.get("included_in_stat") is not None})
    out.sort(key=lambda x: -x["kwh"])
    return out[:limit]


# ---------- problems (energy/validate) ----------
def problem_key(issue_type: str) -> str:
    """HA validation issue type -> one of the four plain-words problems the portal shows (G5 #4)."""
    if issue_type.endswith("_unit") or "unit" in issue_type.split("_"):
        return "wrong_unit"
    if issue_type == "entity_negative_state":
        return "went_backwards"
    if issue_type in ("entity_unexpected_state_class", "entity_unexpected_device_class",
                      "entity_state_class_measurement_no_last_reset"):
        return "wrong_kind"
    return "not_reporting"


def problems(validation: dict[str, Any], names: dict[str, str]) -> list[dict[str, Any]]:
    """Flatten EnergyPreferencesValidation.as_dict() into [{key, name, entity_id}] without duplicates."""
    seen: set[tuple[str, str]] = set()
    out = []
    for group in ("energy_sources", "device_consumption"):
        for issues in validation.get(group) or []:
            for issue in issues or []:
                key = problem_key(str(issue.get("type", "")))
                for ent in issue.get("affected_entities") or []:
                    eid = ent[0] if isinstance(ent, (list, tuple)) else ent
                    if (key, eid) in seen:
                        continue
                    seen.add((key, eid))
                    out.append({"key": key, "entity_id": eid, "name": names.get(eid) or eid})
    out.sort(key=lambda p: (p["key"], p["name"].casefold()))
    return out


# ---------- set-up (owner) ----------
def _stat(v: Any, allowed: set[str], what: str) -> str:
    if not isinstance(v, str) or not STAT_RE.match(v):
        raise Invalid(f"Choose a {what}")
    if v not in allowed:
        raise Invalid(f"That {what} is not an energy meter on this hub")
    return v


def _price(v: Any) -> float | None:
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= PRICE_MAX:
        raise Invalid("The tariff must be a number between 0 and 1000")
    return float(v)


def build_prefs(setup: dict[str, Any], current: dict[str, Any] | None, allowed: set[str]) -> dict[str, Any]:
    """Portal set-up -> HA energy preferences update (energy_sources + device_consumption).

    setup = {grid: {import, export?, price?, price_export?} | None, solar: [stat], battery: [{out, in}], devices: [stat]}
    `allowed` is the set of energy meters on the hub. Sources the portal does not manage (gas, water, home, extra grids)
    are kept as they are; a source the portal re-saves keeps its other fields (power sensors, custom names).
    A missing `price` key keeps the current pricing; price None removes it; a number sets a fixed tariff.
    """
    if not isinstance(setup, dict):
        raise Invalid("Invalid set-up")
    cur = copy.deepcopy(current or {})
    cur_sources = cur.get("energy_sources") or []
    grids = [s for s in cur_sources if s.get("type") == "grid"]
    kept = [s for s in cur_sources if s.get("type") not in ("grid", "solar", "battery")]
    new_sources: list[dict[str, Any]] = []
    used_stats: set[str] = set()

    def claim(stat: str) -> str:
        if stat in used_stats:
            raise Invalid("The same meter is chosen twice")
        used_stats.add(stat)
        return stat

    grid = setup.get("grid")
    if grid is not None:
        if not isinstance(grid, dict):
            raise Invalid("Invalid grid meter")
        imp = claim(_stat(grid.get("import"), allowed, "grid meter"))
        exp = grid.get("export")
        exp = claim(_stat(exp, allowed, "meter for energy sent to the grid")) if exp else None
        base = next((g for g in grids if g.get("stat_energy_from") == imp), None) or (grids[0] if grids else {})
        src = {k: v for k, v in base.items() if k in ("stat_rate", "power_config", "name", "stat_cost", "entity_energy_price",
                                                      "number_energy_price", "stat_compensation", "entity_energy_price_export",
                                                      "number_energy_price_export")}
        if base.get("stat_energy_from") != imp:
            src.pop("stat_cost", None)          # a cost statistic belongs to the meter it was made for
        if base.get("stat_energy_to") != exp:
            src.pop("stat_compensation", None)
        src.update({"type": "grid", "stat_energy_from": imp, "stat_energy_to": exp})
        if "price" in grid:
            p = _price(grid.get("price"))
            src.update({"stat_cost": None, "entity_energy_price": None, "number_energy_price": p})
        if "price_export" in grid or exp is None:
            p = _price(grid.get("price_export")) if exp else None
            src.update({"stat_compensation": None, "entity_energy_price_export": None, "number_energy_price_export": p})
        for k in ("stat_cost", "entity_energy_price", "number_energy_price", "stat_compensation", "entity_energy_price_export",
                  "number_energy_price_export"):
            src.setdefault(k, None)
        new_sources.append(src)
        # other grid connections the portal does not edit stay as they are
        new_sources.extend(g for g in grids if g is not base)
    solar = setup.get("solar") or []
    if not isinstance(solar, list) or len(solar) > MAX_SOLAR:
        raise Invalid(f"At most {MAX_SOLAR} solar meters")
    for st in solar:
        st = claim(_stat(st, allowed, "solar meter"))
        old = next((s for s in cur_sources if s.get("type") == "solar" and s.get("stat_energy_from") == st), {})
        src = {k: v for k, v in old.items() if k in ("stat_rate", "name", "config_entry_solar_forecast")}
        src.update({"type": "solar", "stat_energy_from": st})
        src.setdefault("config_entry_solar_forecast", None)
        new_sources.append(src)
    bats = setup.get("battery") or []
    if not isinstance(bats, list) or len(bats) > MAX_BATTERY:
        raise Invalid(f"At most {MAX_BATTERY} batteries")
    for b in bats:
        if not isinstance(b, dict):
            raise Invalid("Invalid battery")
        out_s = claim(_stat(b.get("out"), allowed, "battery discharge meter"))
        in_s = claim(_stat(b.get("in"), allowed, "battery charge meter"))
        old = next((s for s in cur_sources if s.get("type") == "battery" and s.get("stat_energy_from") == out_s), {})
        src = {k: v for k, v in old.items() if k in ("stat_rate", "power_config", "stat_soc", "capacity", "entity_capacity", "name")}
        src.update({"type": "battery", "stat_energy_from": out_s, "stat_energy_to": in_s})
        new_sources.append(src)
    if grid is None:
        # no grid chosen: grids configured elsewhere stay (the portal never deletes a grid meter it did not set)
        new_sources[:0] = grids
    devs = setup.get("devices") or []
    if not isinstance(devs, list) or len(devs) > MAX_DEVICES:
        raise Invalid(f"At most {MAX_DEVICES} devices")
    cur_devs = {d.get("stat_consumption"): d for d in cur.get("device_consumption") or []}
    new_devs = []
    seen_dev: set[str] = set()
    for st in devs:
        st = _stat(st, allowed, "device meter")
        if st in seen_dev:
            raise Invalid("The same device is chosen twice")
        seen_dev.add(st)
        old = cur_devs.get(st, {})
        d = {k: v for k, v in old.items() if k in ("stat_rate", "name", "included_in_stat")}
        if d.get("included_in_stat") and d["included_in_stat"] not in devs:
            d.pop("included_in_stat")
        d["stat_consumption"] = st
        new_devs.append(d)
    return {"energy_sources": new_sources + kept, "device_consumption": new_devs}


def setup_view(prefs: dict[str, Any] | None) -> dict[str, Any]:
    """The owner's set-up sheet, prefilled from the current preferences (statistic ids, owner only)."""
    out: dict[str, Any] = {"grid": None, "solar": [], "battery": [], "devices": [], "other_sources": 0}
    for src in (prefs or {}).get("energy_sources") or []:
        t = src.get("type")
        if t == "grid" and out["grid"] is None and src.get("stat_energy_from"):
            out["grid"] = {"import": src["stat_energy_from"], "export": src.get("stat_energy_to"),
                           "price": src.get("number_energy_price"), "price_export": src.get("number_energy_price_export"),
                           "price_from_sensor": bool(src.get("entity_energy_price") or src.get("stat_cost"))}
        elif t == "solar" and src.get("stat_energy_from"):
            out["solar"].append(src["stat_energy_from"])
        elif t == "battery" and src.get("stat_energy_from") and src.get("stat_energy_to"):
            out["battery"].append({"out": src["stat_energy_from"], "in": src["stat_energy_to"]})
        else:
            out["other_sources"] += 1
    out["devices"] = [d["stat_consumption"] for d in devices(prefs)]
    return out
