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
from . import run_util as ru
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


async def _check_refs(hass, model: dict[str, Any], user) -> tuple[str, dict[str, Any]] | None:
    """Every entity must be on this node; a button trigger must be one the device offers (in-process
    device_automation/trigger/list, P3-0 decision a). -> error (key, args) or None."""
    from .vision import usable
    ok = usable(hass, user)
    for eid in rs.entity_refs(model):
        if not _on_node(hass, eid) or not ok(eid):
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
    from .template_util import template_of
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
                    "enabled": rs.enabled_of(st.state) if st else None,
                    "last_run": st.attributes.get("last_triggered") if st else None,
                    "kind": rs.KIND[cls], "summary": rs.summary(model) if model else None,
                    "template": (tpl := template_of(c)) and tpl["id"],
                    "editable": (model is not None or bool(tpl)) and rs.may_change(cls, model, caps),
                    "full_editor": bool(model and am.needs_automate(model)) or bool(tpl)})
        if cls != "E":
            counts["total"] += 1
            counts["editable" if cls in ("A", "B") or (cls == "C" and tpl) else "support_only"] += 1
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
    from .template_util import template_of
    tpl = template_of(cfg) if cls == "C" else None
    if tpl is not None:
        model = {"v": am.MODEL_V, "name": str(cfg.get("alias") or msg["rule_id"]), "template": tpl}
    connection.send_result(msg["id"], {"id": msg["rule_id"], "entity_id": eid, "kind": rs.KIND[cls], "rev": rs.rev(cfg),
                                       "model": model, "editable": model is not None and rs.may_change(cls, model, caps),
                                       "name": model["name"] if model else str(cfg.get("alias") or msg["rule_id"]),
                                       "ha_default_template": cls == "C" and tpl is None})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/automation_save", vol.Optional("rule_id"): str, vol.Optional("rev"): str,
    vol.Required("model"): dict, vol.Optional("enabled"): bool,
})
@websocket_api.async_response
@_scenes
async def ws_automation_save(hass, connection, msg):
    """Model -> catalog builder -> HA's validator in-process -> automations.yaml under the shared lock -> reload;
    rolled back when the hub does not load it. Members may save simple rules only (re-checked here, plan 3.3)."""
    if "template" in msg["model"]:
        from .templates import save_rule
        await save_rule(hass, connection, msg)
        return
    cmds = _device_cmds()
    caps = _caps(hass, connection.user)
    try:
        model = rs.clean_model(msg["model"], cmds, "automation")
    except am.Invalid as e:
        _err(connection, msg, e.key, **e.info)
        return
    if am.needs_automate(model) and "automate" not in caps:
        _err(connection, msg, "not_allowed")
        return
    bad = await _check_refs(hass, model, connection.user)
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


# ---------------------------------------------------------------- routines (plan 3.2: script_*)

def _read_scripts(hass) -> dict[str, Any]:
    from homeassistant.util.yaml import load_yaml
    import os
    p = hass.config.path("scripts.yaml")
    if not os.path.exists(p):
        return {}
    data = load_yaml(p)
    return {str(k): v for k, v in data.items()} if isinstance(data, dict) else {}


def _write_scripts(hass, items: dict[str, Any]) -> None:
    sc._write(hass.config.path("scripts.yaml"), items)


def _script_model_of(sid: str, cfg: Any, cmds) -> tuple[str, str, dict[str, Any] | None]:
    if sid in _builtin():
        return "E", "builtin", None
    if not isinstance(cfg, dict):
        return "D", "shape", None
    cls, reason = am.classify(cfg, kind="script", builtin_ids=frozenset(), device_cmds=cmds)
    return cls, reason, (am.model_from(cfg, cmds, "script") if cls == "B" else None)


def _script_eid(hass, sid: str) -> str | None:
    return er.async_get(hass).async_get_entity_id("script", "script", sid) or (
        f"script.{sid}" if hass.states.get(f"script.{sid}") else None)


def _clean_inputs(model: dict[str, Any] | None, raw: Any) -> dict[str, Any]:
    """Routine inputs: only the routine's own fields, plain values, no templates."""
    if not raw:
        return {}
    fields = (model or {}).get("fields") or {}
    if not isinstance(raw, dict) or len(raw) > 10:
        raise am.Invalid("bad_inputs")
    out = {}
    for k, v in raw.items():
        if k not in fields:
            raise am.Invalid("bad_inputs")
        if isinstance(v, str):
            if len(v) > am.TEXT_MAX or am._JINJA.search(v):
                raise am.Invalid("bad_inputs")
        elif not isinstance(v, (bool, int, float)) and v is not None:
            raise am.Invalid("bad_inputs")
        out[k] = v
    return out


async def _find_script(hass, connection, msg, cmds, need: str):
    items = await hass.async_add_executor_job(_read_scripts, hass)
    sid = msg["script_id"]
    caps = _caps(hass, connection.user)
    if sid not in items:
        _err(connection, msg, "not_found")
        return None
    cls, _r, model = _script_model_of(sid, items[sid], cmds)
    if not rs.may_see(cls, caps):
        _err(connection, msg, "not_found")
        return None
    ok = {"see": True, "change": rs.may_change(cls, model, caps), "operate": rs.may_operate(cls, caps)}[need]
    if not ok:
        _err(connection, msg, "not_allowed")
        return None
    return items, items[sid], cls, model, _script_eid(hass, sid)


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/script_list"})
@websocket_api.async_response
@_scenes
async def ws_script_list(hass, connection, msg):
    cmds = _device_cmds()
    caps = _caps(hass, connection.user)
    items = await hass.async_add_executor_job(_read_scripts, hass)
    out = []
    for sid, cfg in items.items():
        cls, _r, model = _script_model_of(sid, cfg, cmds)
        if not rs.may_see(cls, caps):
            continue
        eid = _script_eid(hass, sid)
        st = hass.states.get(eid) if eid else None
        area, labels = _area_labels(hass, eid)
        name = model["name"] if model else str((cfg or {}).get("alias") or sid)[:am.NAME_MAX * 2]
        out.append({"id": sid, "entity_id": eid, "name": name, "area": area, "labels": labels,
                    "running": bool(st and st.state == "on"), "last_run": st.attributes.get("last_triggered") if st else None,
                    "kind": rs.KIND[cls], "summary": rs.summary(model) if model else None,
                    "inputs": (model or {}).get("fields") or None,
                    "editable": model is not None and rs.may_change(cls, model, caps),
                    "full_editor": bool(model and am.needs_automate(model))})
    out.sort(key=lambda x: (x["kind"] == "builtin", x["name"].casefold()))
    connection.send_result(msg["id"], {"items": out, "limits": {"routines": rs.MAX_ROUTINES, "blocks": am.MAX_BLOCKS}})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/script_get", vol.Required("script_id"): str})
@websocket_api.async_response
@_scenes
async def ws_script_get(hass, connection, msg):
    cmds = _device_cmds()
    found = await _find_script(hass, connection, msg, cmds, "see")
    if not found:
        return
    _items, cfg, cls, model, eid = found
    caps = _caps(hass, connection.user)
    connection.send_result(msg["id"], {"id": msg["script_id"], "entity_id": eid, "kind": rs.KIND[cls], "rev": rs.rev(cfg),
                                       "model": model, "editable": model is not None and rs.may_change(cls, model, caps)})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/script_save", vol.Optional("script_id"): str, vol.Optional("rev"): str,
    vol.Required("model"): dict,
})
@websocket_api.async_response
@_scenes
async def ws_script_save(hass, connection, msg):
    cmds = _device_cmds()
    caps = _caps(hass, connection.user)
    try:
        model = rs.clean_model(msg["model"], cmds, "script")
    except am.Invalid as e:
        _err(connection, msg, e.key, **e.info)
        return
    if am.needs_automate(model) and "automate" not in caps:
        _err(connection, msg, "not_allowed")
        return
    bad = await _check_refs(hass, model, connection.user)
    if bad:
        _err(connection, msg, bad[0], **bad[1])
        return
    sid = msg.get("script_id")
    async with sc._LOCK:
        await _pre_p3(hass)
        items = await hass.async_add_executor_job(_read_scripts, hass)
        if sid:
            if sid not in items:
                _err(connection, msg, "not_found")
                return
            cls, _r, old = _script_model_of(sid, items[sid], cmds)
            if not rs.may_see(cls, caps):
                _err(connection, msg, "not_found")
                return
            if old is None:
                _err(connection, msg, "not_editable", kind=rs.KIND[cls])
                return
            if not rs.may_change(cls, old, caps):
                _err(connection, msg, "not_allowed")
                return
            if msg.get("rev") != rs.rev(items[sid]):
                _err(connection, msg, "rev_conflict")
                return
        else:
            if sum(1 for k in items if k not in _builtin()) >= rs.MAX_ROUTINES:
                _err(connection, msg, "limit", max=rs.MAX_ROUTINES)
                return
            taken = set(items) | {s.entity_id.split(".", 1)[1] for s in hass.states.async_all("script")}
            sid = rs.new_script_id(model["name"], taken)
        if any(str((c or {}).get("alias", "")).casefold() == model["name"].casefold() and k != sid
               for k, c in items.items() if isinstance(c, dict)):
            _err(connection, msg, "duplicate_name")
            return
        cfg = am.build(model, sid, cmds, "script")
        if not await _ha_validate(hass, "script", sid, cfg):
            _audit(hass, connection.user, "script_save", sid, "rejected")
            _err(connection, msg, "rejected")
            return
        new = dict(items)
        new[sid] = cfg
        await hass.async_add_executor_job(_write_scripts, hass, new)
        await sc._reload(hass, "script")
        eid = _script_eid(hass, sid)
        if not eid or hass.states.get(eid) is None:
            await hass.async_add_executor_job(_write_scripts, hass, items)
            await sc._reload(hass, "script")
            _audit(hass, connection.user, "script_save", sid, "rejected")
            _err(connection, msg, "rejected")
            return
    _audit(hass, connection.user, "script_save", sid, "ok",
           {"name": model["name"], "blocks": am.count_blocks(model), "new": not msg.get("script_id")})
    connection.send_result(msg["id"], {"id": sid, "entity_id": eid, "rev": rs.rev(cfg)})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/script_delete", vol.Required("script_id"): str,
                                  vol.Optional("rev"): str})
@websocket_api.async_response
@_scenes
async def ws_script_delete(hass, connection, msg):
    cmds = _device_cmds()
    async with sc._LOCK:
        found = await _find_script(hass, connection, msg, cmds, "change")
        if not found:
            return
        items, cfg, _cls, _model, eid = found
        if "rev" in msg and msg["rev"] != rs.rev(cfg):
            _err(connection, msg, "rev_conflict")
            return
        await _pre_p3(hass)
        await hass.async_add_executor_job(_write_scripts, hass, {k: v for k, v in items.items() if k != msg["script_id"]})
        await sc._reload(hass, "script")
        if eid and er.async_get(hass).async_get(eid):
            er.async_get(hass).async_remove(eid)
    _audit(hass, connection.user, "script_delete", msg["script_id"], "ok")
    connection.send_result(msg["id"], {"ok": True})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/script_run", vol.Required("script_id"): str,
                                  vol.Optional("inputs"): dict})
@websocket_api.async_response
@_scenes
async def ws_script_run(hass, connection, msg):
    """Start a routine (script.turn_on, does not wait). Inputs only for the routine's own fields."""
    found = await _find_script(hass, connection, msg, _device_cmds(), "operate")
    if not found:
        return
    _items, _cfg, _cls, model, eid = found
    if not eid or hass.states.get(eid) is None:
        _err(connection, msg, "not_loaded")
        return
    try:
        inputs = _clean_inputs(model, msg.get("inputs"))
    except am.Invalid as e:
        _err(connection, msg, e.key)
        return
    data: dict[str, Any] = {"entity_id": eid}
    if inputs:
        data["variables"] = inputs
    try:
        await hass.services.async_call("script", "turn_on", data, blocking=True, context=connection.context(msg))
    except Exception:  # noqa: BLE001
        _LOGGER.info("script_run %s failed", msg["script_id"], exc_info=True)
        _audit(hass, connection.user, "script_run", msg["script_id"], "error")
        _err(connection, msg, "run_failed")
        return
    _audit(hass, connection.user, "script_run", msg["script_id"], "ok", {"inputs": sorted(inputs)})
    connection.send_result(msg["id"], {"ok": True})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/script_duplicate", vol.Required("script_id"): str})
@websocket_api.async_response
@_scenes
async def ws_script_duplicate(hass, connection, msg):
    found = await _find_script(hass, connection, msg, _device_cmds(), "change")
    if not found:
        return
    if found[3] is None:
        _err(connection, msg, "not_editable", kind=rs.KIND[found[2]])
        return
    connection.send_result(msg["id"], {"model": found[3]})


# ---------------------------------------------------------------- Runs (plan 3.2 and 4.2; cap `automate`)

async def _item_model(hass, kind: str, item_id: str, cmds) -> tuple[bool, str | None, dict[str, Any] | None]:
    """-> (exists, class, model or None) for a rule or routine."""
    if kind == "automation":
        _, ap = sc._paths(hass)
        items = await hass.async_add_executor_job(sc._read, ap)
        cfg = next((c for c in items if str(c.get("id", "")) == item_id), None)
        if cfg is None:
            return False, None, None
        cls, _r, model = _model_of(cfg, cmds)
        return True, cls, model
    scripts = await hass.async_add_executor_job(_read_scripts, hass)
    cfg = scripts.get(item_id)
    if not isinstance(cfg, dict):
        return False, None, None
    cls, _r, model = _script_model_of(item_id, cfg, cmds)
    return True, cls, model


async def _context_changes(hass, ctx_id: str | None, start: str | None, end: str | None) -> list[tuple[str, str]]:
    """Logbook rows of this run's context (in-process, as P2-B activity) -> [(iso time, display name)]."""
    if not ctx_id or not start:
        return []
    from datetime import timedelta
    from homeassistant.util import dt as dt_util
    try:
        from homeassistant.components.logbook.processor import EventProcessor
        from homeassistant.components.logbook.helpers import async_determine_event_types
        from homeassistant.components.recorder import get_instance
        s = dt_util.parse_datetime(start)
        e = (dt_util.parse_datetime(end) if end else dt_util.utcnow()) + timedelta(seconds=5)
        proc = EventProcessor(hass, async_determine_event_types(hass, None, None), context_id=ctx_id,
                              timestamp=True, include_entity_name=False)
        rows = await get_instance(hass).async_add_executor_job(proc.get_events, s, e)
    except Exception:  # noqa: BLE001 - Runs still work without the "changed" list
        _LOGGER.debug("run changes query failed", exc_info=True)
        return []
    out = []
    for r in rows:
        eid = r.get("entity_id")
        if not eid or eid.split(".")[0] in ("automation", "script"):
            continue
        st = hass.states.get(eid)
        name = str(st.attributes.get("friendly_name") or eid) if st else eid
        when = r.get("when")
        at = dt_util.utc_from_timestamp(when).isoformat() if isinstance(when, (int, float)) else str(when or "")
        out.append((at, name[:80]))
    return out


_RUN_SCHEMA = {vol.Required("kind"): vol.In(("automation", "script")), vol.Required("item_id"): str}


async def _run_access(hass, connection, msg, cmds):
    exists, cls, model = await _item_model(hass, msg["kind"], msg["item_id"], cmds)
    if not exists or not rs.may_see(cls, _caps(hass, connection.user)):
        _err(connection, msg, "not_found")
        return None
    return cls, model


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/run_list", **_RUN_SCHEMA})
@websocket_api.async_response
@_automate
async def ws_run_list(hass, connection, msg):
    """-> {runs: [{run_id, started, finished, trigger{id,key,args}|None, result}]}, newest first. No HA text."""
    cmds = _device_cmds()
    acc = await _run_access(hass, connection, msg, cmds)
    if not acc:
        return
    from homeassistant.components.trace.util import async_get_trace, async_list_traces
    key = f"{msg['kind']}.{msg['item_id']}"
    try:
        shorts = await async_list_traces(hass, msg["kind"], key)
    except Exception:  # noqa: BLE001
        shorts = []
    runs = []
    for sh in shorts:
        trig = None
        if msg["kind"] == "automation":
            try:
                full = await async_get_trace(hass, key, sh["run_id"])
                trig = ru.trigger_of(full.get("trace") or {}, acc[1])
            except Exception:  # noqa: BLE001
                trig = None
        row = ru.run_row(sh, trig)
        if row:
            runs.append(row)
    runs.sort(key=lambda r: r["started"] or "", reverse=True)
    connection.send_result(msg["id"], {"runs": runs})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/run_get", **_RUN_SCHEMA, vol.Required("run_id"): str})
@websocket_api.async_response
@_automate
async def ws_run_get(hass, connection, msg):
    """-> {run, steps:[{path (block id), kind, key, args, state, at, changed:[names], error_key?}]}. The raw trace stays
    on the hub (support bundle)."""
    cmds = _device_cmds()
    acc = await _run_access(hass, connection, msg, cmds)
    if not acc:
        return
    from homeassistant.components.trace.util import async_get_trace
    try:
        full = await async_get_trace(hass, f"{msg['kind']}.{msg['item_id']}", msg["run_id"])
    except Exception:  # noqa: BLE001
        _err(connection, msg, "not_found")
        return
    trace = full.get("trace") or {}
    ts = full.get("timestamp") or {}
    ctx = full.get("context")
    ctx_id = getattr(ctx, "id", None) or (ctx.get("id") if isinstance(ctx, dict) else None)
    changed = await _context_changes(hass, ctx_id, ru._ts(ts.get("start")), ru._ts(ts.get("finish")))
    trig = ru.trigger_of(trace, acc[1]) if msg["kind"] == "automation" else None
    connection.send_result(msg["id"], {"run": ru.run_row(full, trig), "steps": ru.steps(trace, acc[1], changed),
                                       "editable_model": acc[1] is not None})


# ---------------------------------------------------------------- editor catalog (plan 3.2)

@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_catalog", vol.Optional("device_id"): str})
@websocket_api.async_response
@_scenes
async def ws_automation_catalog(hass, connection, msg):
    """-> the blocks this caller may use (Sentinel keys) and device commands. With `device_id`: that device's button
    and remote triggers (device_automation/trigger/list in-process, P3-0 decision a), for the "button pressed" block."""
    automate = "automate" in _caps(hass, connection.user)
    out = rs.catalog(_device_cmds(), automate)
    if msg.get("device_id"):
        if not automate:
            _err(connection, msg, "not_allowed")
            return
        from homeassistant.components.device_automation import DeviceAutomationType, async_get_device_automations
        from homeassistant.helpers import device_registry as dr
        did = msg["device_id"]
        if dr.async_get(hass).async_get(did) is None:
            _err(connection, msg, "unknown_device")
            return
        try:
            offered = (await async_get_device_automations(hass, DeviceAutomationType.TRIGGER, [did])).get(did, [])
        except Exception:  # noqa: BLE001
            _LOGGER.info("device triggers failed", exc_info=True)
            offered = []
        skip = {"device_id", "platform", "trigger", "metadata"}
        out["device_triggers"] = [
            {k: v for k, v in t.items() if k not in skip} for t in offered
            if isinstance(t, dict) and all(isinstance(v, str) for k, v in t.items() if k not in skip)
            and t.get("domain") not in ("light", "switch", "fan", "cover", "lock", "climate", "media_player",
                                        "binary_sensor", "sensor")   # entity state changes use the Device changes block
        ]
    connection.send_result(msg["id"], out)


# ---------------------------------------------------------------- what a rule uses / what uses it (plan 3.2)

@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_refs",
                                  vol.Required("kind"): vol.In(("automation", "script", "scene", "entity")),
                                  vol.Required("item_id"): str})
@websocket_api.async_response
@_scenes
async def ws_automation_refs(hass, connection, msg):
    """-> {devices:[{entity_id, name}], rules:[...], routines:[...], scenes:[...]}: display names only.
    Wraps HA's related-items search in-process (search/related); Built-in rules are left out for non-support callers."""
    from homeassistant.components.search import ItemType, Searcher
    from homeassistant.helpers.entity import entity_sources
    kind, iid = msg["kind"], msg["item_id"]
    if kind == "automation":
        eid = sc._auto_eid(hass, iid)
    elif kind == "script":
        eid = _script_eid(hass, iid)
    elif kind == "scene":
        eid = sc._scene_eid(hass, iid)
    else:
        eid = iid
    if not eid or not _on_node(hass, eid):
        _err(connection, msg, "not_found")
        return
    item_type = {"automation": ItemType.AUTOMATION, "script": ItemType.SCRIPT, "scene": ItemType.SCENE}.get(
        eid.split(".")[0], ItemType.ENTITY)
    try:
        res = Searcher(hass, entity_sources(hass)).async_search(item_type, eid)
    except Exception:  # noqa: BLE001
        _LOGGER.info("automation_refs failed", exc_info=True)
        res = {}
    support = "infra" in _caps(hass, connection.user)
    builtin_eids = {sc._auto_eid(hass, b) for b in _builtin()} - {None}

    def row(e: str) -> dict[str, Any]:
        st = hass.states.get(e)
        return {"entity_id": e, "name": str(st.attributes.get("friendly_name") or e)[:80] if st else e}
    out: dict[str, list] = {"devices": [], "rules": [], "routines": [], "scenes": []}
    ents = set(res.get("entity", set())) | set(res.get("automation", set())) | set(res.get("script", set())) \
        | set(res.get("scene", set()))
    for e in sorted(ents - {eid}):
        dom = e.split(".")[0]
        if dom == "automation":
            if e in builtin_eids and not support:
                continue
            out["rules"].append(row(e))
        elif dom == "script":
            out["routines"].append(row(e))
        elif dom == "scene":
            out["scenes"].append(row(e))
        elif dom not in ("zone", "sun"):
            out["devices"].append(row(e))
    connection.send_result(msg["id"], out)


# ---------------------------------------------------------------- support code view (plan 3.2, D-P3-1; superadmin only)

_infra = _cap("infra", "Tez support only")


def _yaml_text(cfg: Any) -> str:
    from homeassistant.util.yaml import dump
    return dump(cfg)


def _parse_code(text: str) -> Any:
    """Plain YAML only: no !include, !secret, !env_var or other tags (safe loader refuses them)."""
    import yaml
    if len(text) > 100_000:
        raise ValueError("too_long")
    return yaml.safe_load(text)


def _diff(old: str, new: str) -> str:
    import difflib
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), "before", "after", n=2))


async def _code_get(hass, connection, msg, kind: str) -> None:
    iid = msg["item_id"]
    if kind == "automation":
        _, ap = sc._paths(hass)
        items = await hass.async_add_executor_job(sc._read, ap)
        cfg = next((c for c in items if str(c.get("id", "")) == iid), None)
    else:
        cfg = (await hass.async_add_executor_job(_read_scripts, hass)).get(iid)
    if cfg is None:
        _err(connection, msg, "not_found")
        return
    _audit(hass, connection.user, f"{kind}_code_view", iid, "ok")
    connection.send_result(msg["id"], {"item_id": iid, "yaml": _yaml_text(cfg), "rev": rs.rev(cfg)})


async def _code_save(hass, connection, msg, kind: str) -> None:
    """dry_run (default) -> {diff, valid}; then the same call with dry_run false writes it. rev-checked, HA-validated,
    rolled back if it does not load, audit-logged with the diff size."""
    iid = msg["item_id"]
    try:
        new = _parse_code(msg["yaml"])
    except Exception:  # noqa: BLE001
        _err(connection, msg, "yaml_invalid")
        return
    if not isinstance(new, dict):
        _err(connection, msg, "yaml_invalid")
        return
    if kind == "automation":
        new["id"] = iid
    async with sc._LOCK:
        if kind == "automation":
            _, ap = sc._paths(hass)
            items = await hass.async_add_executor_job(sc._read, ap)
            cur = next((c for c in items if str(c.get("id", "")) == iid), None)
        else:
            scripts = await hass.async_add_executor_job(_read_scripts, hass)
            cur = scripts.get(iid)
        if cur is None:
            _err(connection, msg, "not_found")
            return
        if msg["rev"] != rs.rev(cur):
            _err(connection, msg, "rev_conflict")
            return
        diff = _diff(_yaml_text(cur), _yaml_text(new))
        valid = await _ha_validate(hass, kind, iid, new)
        if msg.get("dry_run", True) or not valid:
            connection.send_result(msg["id"], {"diff": diff, "valid": valid, "saved": False})
            return
        await _pre_p3(hass)
        if kind == "automation":
            await hass.async_add_executor_job(sc._write, ap, [new if c is cur else c for c in items])
            await sc._reload(hass, "automation")
            ok = bool((e := sc._auto_eid(hass, iid)) and hass.states.get(e))
            if not ok:
                await hass.async_add_executor_job(sc._write, ap, items)
                await sc._reload(hass, "automation")
        else:
            await hass.async_add_executor_job(_write_scripts, hass, {**scripts, iid: new})
            await sc._reload(hass, "script")
            ok = bool((e := _script_eid(hass, iid)) and hass.states.get(e))
            if not ok:
                await hass.async_add_executor_job(_write_scripts, hass, scripts)
                await sc._reload(hass, "script")
    _audit(hass, connection.user, f"{kind}_code_save", iid, "ok" if ok else "rejected",
           {"diff_lines": diff.count("\n"), "rev_before": msg["rev"]})
    if not ok:
        _err(connection, msg, "rejected")
        return
    connection.send_result(msg["id"], {"diff": diff, "valid": True, "saved": True, "rev": rs.rev(new)})


_CODE_GET = {vol.Required("item_id"): str}
_CODE_SAVE = {vol.Required("item_id"): str, vol.Required("rev"): str, vol.Required("yaml"): str,
              vol.Optional("dry_run", default=True): bool}


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_code", **_CODE_GET})
@websocket_api.async_response
@_infra
async def ws_automation_code(hass, connection, msg):
    await _code_get(hass, connection, msg, "automation")


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/automation_code_save", **_CODE_SAVE})
@websocket_api.async_response
@_infra
async def ws_automation_code_save(hass, connection, msg):
    await _code_save(hass, connection, msg, "automation")


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/script_code", **_CODE_GET})
@websocket_api.async_response
@_infra
async def ws_script_code(hass, connection, msg):
    await _code_get(hass, connection, msg, "script")


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/script_code_save", **_CODE_SAVE})
@websocket_api.async_response
@_infra
async def ws_script_code_save(hass, connection, msg):
    await _code_save(hass, connection, msg, "script")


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
            ws_automation_run, ws_automation_duplicate, ws_run_list, ws_run_get,
            ws_script_list, ws_script_get, ws_script_save, ws_script_delete, ws_script_run, ws_script_duplicate,
            ws_automation_catalog, ws_automation_refs, ws_automation_code, ws_automation_code_save, ws_script_code, ws_script_code_save,
            ws_automation_inventory)
