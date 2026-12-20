"""Hub Mgmt P2-D: Energy page for the node portal (TEZ-640, plan TEZ-636 p2d-plan rev 1 §3).

Reads (cap `entities`): energy_prefs (display names only; the owner also gets the set-up sheet), energy_usage (buckets per
role computed in-process from the recorder's long-term statistics). Owner (cap `system`): energy_problems
(energy/validate in plain keys) and energy_prefs_save (D-D5). No CO2 / fossil-share call: it needs an internet service.
"""
from __future__ import annotations

import logging
from datetime import date, datetime, timedelta
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.util import dt as dt_util

from . import energy_util as eu
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_entities = _cap("entities", "Not allowed to see energy")
_system = _cap("system", "Only the owner can set up energy")


def _is_owner(hass, user) -> bool:
    from . import _has_cap
    return _has_cap(hass, user, "system")


async def _manager(hass):
    if "energy" not in hass.config.components:
        return None
    from homeassistant.components.energy.data import async_get_manager
    return await async_get_manager(hass)


def _cost_sensors(hass) -> dict[str, str]:
    try:
        return dict((hass.data.get("energy") or {}).get("cost_sensors") or {})
    except Exception:  # noqa: BLE001
        return {}


def _names(hass, ids) -> dict[str, str]:
    out = {}
    for i in ids:
        st = hass.states.get(i)
        if st is not None:
            out[i] = str(st.attributes.get("friendly_name") or st.name or i)[:80]
    return out


def meters(hass) -> dict[str, dict[str, Any]]:
    """Energy meters a set-up may use: sensors with device class energy that add up (total / total_increasing)."""
    out = {}
    for st in hass.states.async_all("sensor"):
        a = st.attributes
        if a.get("device_class") == "energy" and a.get("state_class") in ("total", "total_increasing"):
            out[st.entity_id] = {"stat": st.entity_id, "name": str(a.get("friendly_name") or st.entity_id)[:80],
                                 "unit": a.get("unit_of_measurement")}
    return out


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/energy_prefs"})
@websocket_api.async_response
@_entities
async def ws_energy_prefs(hass, connection, msg):
    mgr = await _manager(hass)
    if mgr is None:
        connection.send_error(msg["id"], "unavailable", "Energy is not available on this hub")
        return
    prefs = mgr.data
    roles = eu.source_roles(prefs, _cost_sensors(hass))
    devs = eu.devices(prefs)
    names = _names(hass, [s for _, s in roles] + [d["stat_consumption"] for d in devs])
    sources = []
    for role, stat in roles:
        if role in eu.MONEY_ROLES:
            continue
        sources.append({"role": role, "name": names.get(stat) or role})
    out: dict[str, Any] = {
        "set_up": eu.is_set_up(prefs),
        "sources": sources,
        "devices": [{"index": i, "name": d.get("name") or names.get(d["stat_consumption"]) or f"Device {i + 1}"}
                    for i, d in enumerate(devs)],
        "cost": any(r == "cost" for r, _ in roles),
        "currency": hass.config.currency,
    }
    if _is_owner(hass, connection.user):
        out["setup"] = eu.setup_view(prefs)
        out["meters"] = sorted(meters(hass).values(), key=lambda m: m["name"].casefold())
    connection.send_result(msg["id"], out)


def _bucket_keys(start: datetime, end: datetime, bucket: str) -> list[datetime]:
    keys = []
    cur = start
    while cur < end:
        keys.append(cur)
        if bucket == "hour":
            cur = dt_util.as_local(dt_util.as_utc(cur) + timedelta(hours=1))
        elif bucket == "day":
            cur = dt_util.start_of_local_day(cur.date() + timedelta(days=1))
        else:
            d = cur.date()
            nxt = date(d.year + 1, 1, 1) if d.month == 12 else date(d.year, d.month + 1, 1)
            cur = dt_util.start_of_local_day(nxt)
    return keys


def _key(ts: Any) -> str:
    if isinstance(ts, datetime):
        d = ts
    else:
        d = dt_util.utc_from_timestamp(float(ts))
    return dt_util.as_local(d).isoformat()


def _fetch(hass, start, end, ids, bucket, units):
    from homeassistant.components.recorder.statistics import statistics_during_period
    if not ids:
        return {}
    return statistics_during_period(hass, start, end, set(ids), bucket, units, {"change"})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/energy_usage",
    vol.Required("period"): vol.In(eu.PERIODS),
    vol.Optional("start"): str,          # YYYY-MM-DD, any day inside the period (default today)
})
@websocket_api.async_response
@_entities
async def ws_energy_usage(hass, connection, msg):
    mgr = await _manager(hass)
    if mgr is None or "recorder" not in hass.config.components:
        connection.send_error(msg["id"], "unavailable", "Energy is not available on this hub")
        return
    try:
        day = date.fromisoformat(msg["start"]) if msg.get("start") else dt_util.now().date()
    except ValueError:
        connection.send_error(msg["id"], "invalid", "Invalid date")
        return
    period = msg["period"]
    d0, d1 = eu.period_bounds(period, day)
    start, end = dt_util.start_of_local_day(d0), dt_util.start_of_local_day(d1)
    bucket = eu.BUCKET[period]
    prefs = mgr.data
    roles = eu.source_roles(prefs, _cost_sensors(hass))
    devs = eu.devices(prefs)
    energy_ids = [s for r, s in roles if r not in eu.MONEY_ROLES] + [d["stat_consumption"] for d in devs]
    money_ids = [s for r, s in roles if r in eu.MONEY_ROLES]
    from homeassistant.components.recorder import get_instance
    inst = get_instance(hass)
    try:
        raw = await inst.async_add_executor_job(_fetch, hass, start, end, energy_ids, bucket, {"energy": "kWh"})
        raw_money = await inst.async_add_executor_job(_fetch, hass, start, end, money_ids, bucket, None)
    except Exception:  # noqa: BLE001
        _LOGGER.warning("energy statistics read failed", exc_info=True)
        connection.send_error(msg["id"], "failed", "Could not read the energy history")
        return
    rows: dict[str, list[dict[str, Any]]] = {}
    for src in (raw, raw_money):
        for stat, lst in (src or {}).items():
            rows[stat] = [{"start": _key(r["start"]), "change": r.get("change")} for r in lst]
    keys = [k.isoformat() for k in _bucket_keys(start, end, bucket)]
    agg = eu.aggregate(roles, rows, keys)
    names = _names(hass, [d["stat_consumption"] for d in devs])
    agg["devices"] = eu.top_devices(devs, rows, names, agg["totals"].get("used", 0.0), keys)
    agg.update({"period": period, "bucket": bucket, "start": d0.isoformat(), "end": d1.isoformat(),
                "previous": eu.shift(period, day, -1).isoformat(), "next": eu.shift(period, day, 1).isoformat(),
                "unit": "kWh", "currency": hass.config.currency, "set_up": eu.is_set_up(prefs)})
    connection.send_result(msg["id"], agg)


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/energy_problems"})
@websocket_api.async_response
@_system
async def ws_energy_problems(hass, connection, msg):
    mgr = await _manager(hass)
    if mgr is None:
        connection.send_error(msg["id"], "unavailable", "Energy is not available on this hub")
        return
    from homeassistant.components.energy.validate import async_validate
    try:
        res = (await async_validate(hass)).as_dict()
    except Exception:  # noqa: BLE001
        _LOGGER.warning("energy validation failed", exc_info=True)
        connection.send_error(msg["id"], "failed", "Could not check the energy meters")
        return
    ids = {e[0] if isinstance(e, (list, tuple)) else e for g in ("energy_sources", "device_consumption")
           for issues in res.get(g) or [] for i in issues or [] for e in i.get("affected_entities") or []}
    connection.send_result(msg["id"], {"problems": eu.problems(res, _names(hass, ids))})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/energy_prefs_save", vol.Required("setup"): dict})
@websocket_api.async_response
@_system
async def ws_energy_prefs_save(hass, connection, msg):
    mgr = await _manager(hass)
    if mgr is None:
        connection.send_error(msg["id"], "unavailable", "Energy is not available on this hub")
        return
    current = mgr.data
    allowed = set(meters(hass)) | {s for _, s in eu.source_roles(current)} | {d["stat_consumption"] for d in eu.devices(current)}
    try:
        update = eu.build_prefs(msg["setup"], current, allowed)
    except eu.Invalid as err:
        connection.send_error(msg["id"], "invalid", str(err))
        return
    from homeassistant.components.energy.data import DEVICE_CONSUMPTION_SCHEMA, ENERGY_SOURCE_SCHEMA
    try:
        update = {"energy_sources": ENERGY_SOURCE_SCHEMA(update["energy_sources"]),
                  "device_consumption": [DEVICE_CONSUMPTION_SCHEMA(d) for d in update["device_consumption"]]}
    except Exception as err:  # noqa: BLE001 - HA's own schema has the last word
        _LOGGER.info("energy set-up rejected: %s", err)
        connection.send_error(msg["id"], "invalid", "The hub rejected that set-up")
        return
    await mgr.async_update(update)
    _audit(hass, connection.user, "energy_prefs_save", "energy", "ok",
           {"sources": len(update["energy_sources"]), "devices": len(update["device_consumption"])})
    connection.send_result(msg["id"], {"ok": True, "set_up": eu.is_set_up(mgr.data)})


COMMANDS = (ws_energy_prefs, ws_energy_usage, ws_energy_problems, ws_energy_prefs_save)
