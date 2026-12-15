"""Hub Mgmt P3 (TEZ-670 plan rev 1): rules, routines, Runs, templates and virtual devices for the node portal.

This module grows command by command in hub_mgmt 0.15.0. Every command re-checks its cap server-side (plan 3.3):
`scenes` for today's simple rules, `automate` for the full editor, `infra` for the support code view.
HA commands run in-process only; the browser never sees HA config (plan 3.1).
"""
from __future__ import annotations

import copy
import logging
import uuid
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.helpers import area_registry as ar, entity_registry as er

from . import automation_model as am
from . import inventory_util as iu
from . import rule_store as rs
from . import scene_util as su
from . import scenes as sc
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_automate = _cap("automate", "Not allowed to manage automations")
_scenes = _cap("scenes", "Not allowed to manage scenes and rules")


def _device_cmds() -> dict[str, dict[str, tuple]]:
    from .api_bridge import _load
    m = _load()
    return m.COMMANDS if m else {}


def _caps(hass, user) -> frozenset[str]:
    from . import CAPS, _role
    return frozenset(CAPS.get(_role(hass, user), ()))


def _err(connection, msg, key: str, **args: Any) -> None:
    """Errors carry a stable key only; the portal owns the words (G5). HA text never leaves hub_mgmt."""
    connection.send_error(msg["id"], key, key if not args else f"{key} {args}")


_BUILTIN: frozenset[str] | None = None


def _builtin() -> frozenset[str]:
    global _BUILTIN
    if _BUILTIN is None:
        _BUILTIN = iu.load_builtin()
    return _BUILTIN


def _model_of(cfg: dict[str, Any], cmds) -> tuple[str, str, dict[str, Any] | None]:
    """-> (class, reason, model or None). Model only for classes A and B (the editable ones)."""
    cls, reason = am.classify(cfg, kind="automation", builtin_ids=_builtin(), device_cmds=cmds,
                              portal_spec_from=su.rule_spec_from)
    if cls == "A":
        spec = su.rule_spec_from(cfg)
        return cls, reason, am.model_from_portal_spec(spec) if spec else None
    if cls == "B":
        return cls, reason, am.model_from(cfg, cmds, "automation")
    return cls, reason, None


def _area_labels(hass, eid: str | None) -> tuple[str | None, list[str]]:
    if not eid:
        return None, []
    ent = er.async_get(hass).async_get(eid)
    if not ent:
        return None, []
    a = ar.async_get(hass).async_get_area(ent.area_id) if ent.area_id else None
    names: list[str] = []
    if ent.labels:
        from homeassistant.helpers import label_registry as lr
        lreg = lr.async_get(hass)
        names = sorted(l.name for lid in ent.labels if (l := lreg.async_get_label(lid)))
    return (a.name if a else None), names


def _on_node(hass, eid: str) -> bool:
    if eid.startswith("zone.") or hass.states.get(eid) is not None:
        return True
    return er.async_get(hass).async_get(eid) is not None


async def _check_refs(hass, model: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """Every entity must be on this node; a button trigger must be one the device offers (in-process
    device_automation/trigger/list, P3-0 decision a). -> error (key, args) or None."""
    for eid in rs.entity_refs(model):
        if not _on_node(hass, eid):
            return "unknown_entity", {"entity_id": eid}
    devs = rs.device_refs(model)
    if not devs:
        return None
    from homeassistant.components.device_automation import DeviceAutomationType, async_get_device_automations
    from homeassistant.helpers import device_registry as dr
    dreg = dr.async_get(hass)
    for did, trig in devs:
        if dreg.async_get(did) is None:
            return "unknown_device", {}
        offered = (await async_get_device_automations(hass, DeviceAutomationType.TRIGGER, [did])).get(did, [])
        want = {k: v for k, v in trig.items() if k != "metadata"}
        skip = {"device_id", "platform", "trigger", "metadata"}
        if not any({k: v for k, v in o.items() if k not in skip} == want for o in offered):
            return "unknown_device_trigger", {}
    return None


async def _ha_validate(hass, kind: str, key: str, cfg: dict[str, Any]) -> bool:
    """HA's own config validator, in-process (what the HA editor's save uses). False on any rejection."""
    try:
        if kind == "automation":
            from homeassistant.components.automation.config import async_validate_config_item
        else:
            from homeassistant.components.script.config import async_validate_config_item
        await async_validate_config_item(hass, key, copy.deepcopy(cfg))
    except Exception:  # noqa: BLE001 - HA error text stays here
        _LOGGER.info("%s %s rejected by the validator", kind, key, exc_info=True)
        return False
    return True


async def _pre_p3(hass) -> None:
    done = await hass.async_add_executor_job(rs.pre_p3_copy, hass.config.path())
    if done:
        _LOGGER.info("pre-P3 copy made of %s", ", ".join(done))


async def _find(hass, connection, msg, cmds, need: str):
    """Load automations.yaml and the item `msg["rule_id"]`; check what the caller may do with it.
    need: see | change | operate. -> (items, cfg, cls, model, eid) or None (error already sent)."""
    _, ap = sc._paths(hass)
    items = await hass.async_add_executor_job(sc._read, ap)
    cfg = next((c for c in items if str(c.get("id", "")) == msg["rule_id"]), None)
    caps = _caps(hass, connection.user)
    if cfg is None:
        _err(connection, msg, "not_found")
        return None
    cls, _reason, model = _model_of(cfg, cmds)
    if not rs.may_see(cls, caps):
        _err(connection, msg, "not_found")
        return None
    ok = {"see": True, "change": rs.may_change(cls, model, caps), "operate": rs.may_operate(cls, caps)}[need]
    if not ok:
        _err(connection, msg, "not_allowed")
        return None
    return items, cfg, cls, model, sc._auto_eid(hass, msg["rule_id"])


# ---------------------------------------------------------------- rules (plan 3.2: automation_*)

@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_list"})
@websocket_api.async_response
@_scenes
async def ws_automation_list(hass, connection, msg):
    """Every rule the caller may see, with its class (`kind`), a {key,args} summary and whether the caller may edit it."""
    cmds = _device_cmds()
    caps = _caps(hass, connection.user)
    _, ap = sc._paths(hass)
    items = await hass.async_add_executor_job(sc._read, ap)
    out, counts = [], {"total": 0, "editable": 0, "support_only": 0}
    for c in items:
        rid = str(c.get("id", ""))
        if not rid:
            continue
        cls, _reason, model = _model_of(c, cmds)
        if not rs.may_see(cls, caps):
            continue
        eid = sc._auto_eid(hass, rid)
        st = hass.states.get(eid) if eid else None
        area, labels = _area_labels(hass, eid)
        name = model["name"] if model else str(c.get("alias") or rid)[:am.NAME_MAX * 2]
        out.append({"id": rid, "entity_id": eid, "name": name, "area": area, "labels": labels,
                    "enabled": (st.state != "off") if st else None,
                    "last_run": st.attributes.get("last_triggered") if st else None,
                    "kind": rs.KIND[cls], "summary": rs.summary(model) if model else None,
                    "editable": model is not None and rs.may_change(cls, model, caps),
                    "full_editor": bool(model and am.needs_automate(model))})
        if cls != "E":
            counts["total"] += 1
            counts["editable" if cls in ("A", "B", "C") else "support_only"] += 1
    out.sort(key=lambda x: (x["kind"] == "builtin", x["name"].casefold()))
    connection.send_result(msg["id"], {"items": out, "counts": counts,
                                       "limits": {"rules": rs.MAX_RULES, "blocks": am.MAX_BLOCKS}})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_get", vol.Required("rule_id"): str})
@websocket_api.async_response
@_scenes
async def ws_automation_get(hass, connection, msg):
    """-> {id, kind, rev, model (portal/model rules only), editable}. Never HA config."""
    cmds = _device_cmds()
    found = await _find(hass, connection, msg, cmds, "see")
    if not found:
        return
    _items, cfg, cls, model, eid = found
    caps = _caps(hass, connection.user)
    connection.send_result(msg["id"], {"id": msg["rule_id"], "entity_id": eid, "kind": rs.KIND[cls], "rev": rs.rev(cfg),
                                       "model": model, "editable": model is not None and rs.may_change(cls, model, caps),
                                       "name": model["name"] if model else str(cfg.get("alias") or msg["rule_id"])})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/automation_save", vol.Optional("rule_id"): str, vol.Optional("rev"): str,
    vol.Required("model"): dict, vol.Optional("enabled"): bool,
})
@websocket_api.async_response
@_scenes
async def ws_automation_save(hass, connection, msg):
    """Model -> catalog builder -> HA's validator in-process -> automations.yaml under the shared lock -> reload;
    rolled back when the hub does not load it. Members may save simple rules only (re-checked here, plan 3.3)."""
    cmds = _device_cmds()
    caps = _caps(hass, connection.user)
    try:
        model = rs.clean_model(msg["model"], cmds, "automation")
    except am.Invalid as e:
        _err(connection, msg, e.key, **e.args)
        return
    if am.needs_automate(model) and "automate" not in caps:
        _err(connection, msg, "not_allowed")
        return
    bad = await _check_refs(hass, model)
    if bad:
        _err(connection, msg, bad[0], **bad[1])
        return
    rid = msg.get("rule_id")
    _, ap = sc._paths(hass)
    async with sc._LOCK:
        await _pre_p3(hass)
        items = await hass.async_add_executor_job(sc._read, ap)
        if rid:
            cur = next((c for c in items if str(c.get("id", "")) == rid), None)
            if cur is None:
                _err(connection, msg, "not_found")
                return
            cls, _reason, old = _model_of(cur, cmds)
            if not rs.may_see(cls, caps):
                _err(connection, msg, "not_found")
                return
            if old is None:
                _err(connection, msg, "not_editable", kind=rs.KIND[cls])
                return
            if not rs.may_change(cls, old, caps):
                _err(connection, msg, "not_allowed")
                return
            if msg.get("rev") != rs.rev(cur):
                _err(connection, msg, "rev_conflict")
                return
        else:
            if sum(1 for c in items if str(c.get("id", "")) not in _builtin()) >= rs.MAX_RULES:
                _err(connection, msg, "limit", max=rs.MAX_RULES)
                return
            rid = "rule_" + uuid.uuid4().hex[:12]
        if sc._dup(items, model["name"], rid, "alias"):
            _err(connection, msg, "duplicate_name")
            return
        cfg = am.build(model, rid, cmds, "automation")
        if not await _ha_validate(hass, "automation", rid, cfg):
            _audit(hass, connection.user, "automation_save", rid, "rejected")
            _err(connection, msg, "rejected")
            return
        new = [cfg if str(c.get("id", "")) == rid else c for c in items]
        if not msg.get("rule_id"):
            new.append(cfg)
        await hass.async_add_executor_job(sc._write, ap, new)
        await sc._reload(hass, "automation")
        eid = sc._auto_eid(hass, rid)
        if not eid or hass.states.get(eid) is None:
            await hass.async_add_executor_job(sc._write, ap, items)
            await sc._reload(hass, "automation")
            _audit(hass, connection.user, "automation_save", rid, "rejected")
            _err(connection, msg, "rejected")
            return
        if "enabled" in msg:
            await hass.services.async_call("automation", "turn_on" if msg["enabled"] else "turn_off",
                                           {"entity_id": eid}, blocking=True, context=connection.context(msg))
    _audit(hass, connection.user, "automation_save", rid, "ok",
           {"name": model["name"], "blocks": am.count_blocks(model), "new": not msg.get("rule_id")})
    connection.send_result(msg["id"], {"id": rid, "entity_id": eid, "rev": rs.rev(cfg)})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_delete", vol.Required("rule_id"): str,
                                  vol.Optional("rev"): str})
@websocket_api.async_response
@_scenes
async def ws_automation_delete(hass, connection, msg):
    cmds = _device_cmds()
    _, ap = sc._paths(hass)
    async with sc._LOCK:
        found = await _find(hass, connection, msg, cmds, "change")
        if not found:
            return
        items, cfg, _cls, _model, eid = found
        if "rev" in msg and msg["rev"] != rs.rev(cfg):
            _err(connection, msg, "rev_conflict")
            return
        await _pre_p3(hass)
        await hass.async_add_executor_job(sc._write, ap, [c for c in items if c is not cfg])
        await sc._reload(hass, "automation")
        if eid and er.async_get(hass).async_get(eid):
            er.async_get(hass).async_remove(eid)
    _audit(hass, connection.user, "automation_delete", msg["rule_id"], "ok")
    connection.send_result(msg["id"], {"ok": True})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_set_enabled", vol.Required("rule_id"): str,
                                  vol.Required("enabled"): bool})
@websocket_api.async_response
@_scenes
async def ws_automation_set_enabled(hass, connection, msg):
    found = await _find(hass, connection, msg, _device_cmds(), "operate")
    if not found:
        return
    eid = found[4]
    if not eid or hass.states.get(eid) is None:
        _err(connection, msg, "not_loaded")
        return
    await hass.services.async_call("automation", "turn_on" if msg["enabled"] else "turn_off", {"entity_id": eid},
                                   blocking=True, context=connection.context(msg))
    _audit(hass, connection.user, "automation_enable" if msg["enabled"] else "automation_disable", msg["rule_id"], "ok")
    connection.send_result(msg["id"], {"ok": True})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_run", vol.Required("rule_id"): str,
                                  vol.Optional("skip_conditions", default=True): bool})
@websocket_api.async_response
@_scenes
async def ws_automation_run(hass, connection, msg):
    found = await _find(hass, connection, msg, _device_cmds(), "operate")
    if not found:
        return
    eid = found[4]
    if not eid or hass.states.get(eid) is None:
        _err(connection, msg, "not_loaded")
        return
    try:
        await hass.services.async_call("automation", "trigger", {"entity_id": eid, "skip_condition": msg["skip_conditions"]},
                                       blocking=True, context=connection.context(msg))
    except Exception:  # noqa: BLE001
        _LOGGER.info("automation_run %s failed", msg["rule_id"], exc_info=True)
        _audit(hass, connection.user, "automation_run", msg["rule_id"], "error")
        _err(connection, msg, "run_failed")
        return
    _audit(hass, connection.user, "automation_run", msg["rule_id"], "ok")
    connection.send_result(msg["id"], {"ok": True})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_duplicate", vol.Required("rule_id"): str})
@websocket_api.async_response
@_scenes
async def ws_automation_duplicate(hass, connection, msg):
    """-> {model}: an unsaved copy for the editor (the portal names it and saves it with automation_save)."""
    found = await _find(hass, connection, msg, _device_cmds(), "change")
    if not found:
        return
    model = found[3]
    if model is None:
        _err(connection, msg, "not_editable", kind=rs.KIND[found[2]])
        return
    connection.send_result(msg["id"], {"model": model})


# ---------------------------------------------------------------- migration report (plan 5, step 1; read-only)

@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_inventory"})
@websocket_api.async_response
@_automate
async def ws_automation_inventory(hass, connection, msg):
    """Class counts A-E for automations, routines and scenes, plus helper counts. Owner and Tez support only.
    Reads automations.yaml, scripts.yaml, scenes.yaml, configuration.yaml and the helper storage; writes nothing.
    !include / !secret are never followed. Item ids (never names) only for Tez support."""
    from . import _role
    role = _role(hass, connection.user)
    if role not in ("admin", "superadmin"):
        connection.send_error(msg["id"], "unauthorized", "Not allowed to see the migration report")
        return
    cmds = _device_cmds()

    def run() -> dict[str, Any]:
        rep = iu.inventory_dir(hass.config.path(), ids=role == "superadmin", device_cmds=cmds)
        return rep

    try:
        rep = await hass.async_add_executor_job(run)
    except Exception:  # noqa: BLE001 - a broken YAML file must not leak HA text to the portal
        _LOGGER.exception("automation_inventory failed")
        connection.send_error(msg["id"], "inventory_failed", "The report could not be made")
        return
    connection.send_result(msg["id"], rep)


COMMANDS = (ws_automation_list, ws_automation_get, ws_automation_save, ws_automation_delete, ws_automation_set_enabled,
            ws_automation_run, ws_automation_duplicate, ws_automation_inventory)
