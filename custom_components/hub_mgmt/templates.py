"""Hub Mgmt P3: Tez rule templates (TEZ-670 plan rev 1, 3.2 and 4.4; D-P3-4 a).

Only templates in namespace `sentinel` are listed; HA's default blueprints are never shown. No import from a URL.
Rules from a template are saved with `automation_save` (`model.template = {id, inputs}`, handled by `save_rule`
here). The Tez catalog ships inside hub_mgmt (`templates/sentinel/`, reaches nodes with `tez-update`);
`template_install`/`template_remove` (Tez support) copy a catalog file into / out of the hub's blueprint folder.
"""
from __future__ import annotations

import logging
import os
import shutil
import uuid
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.helpers import entity_registry as er

from . import automation_model as am
from . import rule_store as rs
from . import scenes as sc
from . import template_util as tu
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_automate = _cap("automate", "Not allowed to use rule templates")
_infra = _cap("infra", "Tez support only")
CATALOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates", tu.NAMESPACE)


def _installed_dir(hass) -> str:
    return hass.config.path("blueprints", "automation", tu.NAMESPACE)


def _err(connection, msg, key: str, **args: Any) -> None:
    connection.send_error(msg["id"], key, key if not args else f"{key} {args}")


async def _installed(hass) -> dict[str, dict[str, Any]]:
    return await hass.async_add_executor_job(tu.load_dir, _installed_dir(hass))


def _entity_ok(hass):
    """Entity inputs must be on this node and match the template's device class filter."""
    ereg = er.async_get(hass)

    def ok(eid: str, field: dict[str, Any]) -> bool:
        st = hass.states.get(eid)
        if st is None and ereg.async_get(eid) is None:
            return False
        if field.get("device_classes"):
            ent = ereg.async_get(eid)
            dc = (st.attributes.get("device_class") if st else None) or (
                (ent.device_class or ent.original_device_class) if ent else None)
            return dc in field["device_classes"]
        return True
    return ok


def _uses(autos: list[dict[str, Any]]) -> dict[str, int]:
    n: dict[str, int] = {}
    for c in autos:
        t = tu.template_of(c)
        if t:
            n[t["id"]] = n.get(t["id"], 0) + 1
    return n


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/template_list"})
@websocket_api.async_response
@_automate
async def ws_template_list(hass, connection, msg):
    """-> {items:[{id, name, description, fields, usable, rules}], catalog:[ids not installed] (support only)}."""
    inst = await _installed(hass)
    _, ap = sc._paths(hass)
    uses = _uses(await hass.async_add_executor_job(sc._read, ap))
    items = [{**tu.info(tid, bp), "rules": uses.get(tid, 0)} for tid, bp in sorted(inst.items())]
    out: dict[str, Any] = {"items": items}
    from .automations import _caps
    if "infra" in _caps(hass, connection.user):
        cat = await hass.async_add_executor_job(tu.load_dir, CATALOG)
        out["catalog"] = sorted(set(cat) - set(inst))
    connection.send_result(msg["id"], out)


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/template_get", vol.Required("template_id"): str})
@websocket_api.async_response
@_automate
async def ws_template_get(hass, connection, msg):
    bp = (await _installed(hass)).get(msg["template_id"])
    if bp is None:
        _err(connection, msg, "not_found")
        return
    _, ap = sc._paths(hass)
    autos = await hass.async_add_executor_job(sc._read, ap)
    rules = [{"id": str(c.get("id")), "name": str(c.get("alias") or c.get("id"))} for c in autos
             if (t := tu.template_of(c)) and t["id"] == msg["template_id"]]
    connection.send_result(msg["id"], {**tu.info(msg["template_id"], bp), "rules": rules})


async def save_rule(hass, connection, msg) -> None:
    """automation_save with `model.template = {id, inputs}`: a rule that stays linked to a Tez template."""
    from .automations import _builtin, _caps, _model_of, _device_cmds, _ha_validate
    caps = _caps(hass, connection.user)
    if "automate" not in caps:
        _err(connection, msg, "not_allowed")
        return
    raw = msg["model"]
    t = raw.get("template")
    if not isinstance(t, dict) or not tu.valid_id(t.get("id")):
        _err(connection, msg, "bad_model")
        return
    try:
        name = rs.clean_name(raw.get("name"))
    except am.Invalid as e:
        _err(connection, msg, e.key, **e.info)
        return
    bp = (await _installed(hass)).get(t["id"])
    if bp is None:
        _err(connection, msg, "unknown_template")
        return
    try:
        inputs = tu.clean_inputs(bp, t.get("inputs") or {}, entity_ok=_entity_ok(hass))
    except tu.Invalid as e:
        _err(connection, msg, e.key, **e.info)
        return
    cmds = _device_cmds()
    rid = msg.get("rule_id")
    _, ap = sc._paths(hass)
    async with sc._LOCK:
        items = await hass.async_add_executor_job(sc._read, ap)
        if rid:
            cur = next((c for c in items if str(c.get("id", "")) == rid), None)
            if cur is None:
                _err(connection, msg, "not_found")
                return
            cls, _r, _m = _model_of(cur, cmds)
            if tu.template_of(cur) is None or not rs.may_change(cls, None, caps):
                _err(connection, msg, "not_editable", kind=rs.KIND[cls])
                return
            if msg.get("rev") != rs.rev(cur):
                _err(connection, msg, "rev_conflict")
                return
        else:
            if sum(1 for c in items if str(c.get("id", "")) not in _builtin()) >= rs.MAX_RULES:
                _err(connection, msg, "limit", max=rs.MAX_RULES)
                return
            rid = "rule_" + uuid.uuid4().hex[:12]
        if sc._dup(items, name, rid, "alias"):
            _err(connection, msg, "duplicate_name")
            return
        cfg = tu.rule_config(rid, name, t["id"], inputs)
        if not await _ha_validate(hass, "automation", rid, cfg):
            _audit(hass, connection.user, "automation_save", rid, "rejected", {"template": t["id"]})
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
            _err(connection, msg, "rejected")
            return
    _audit(hass, connection.user, "automation_save", rid, "ok", {"template": t["id"], "new": not msg.get("rule_id")})
    connection.send_result(msg["id"], {"id": rid, "entity_id": eid, "rev": rs.rev(cfg)})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/template_detach", vol.Required("rule_id"): str,
                                  vol.Required("rev"): str, vol.Optional("dry_run", default=True): bool})
@websocket_api.async_response
@_automate
async def ws_template_detach(hass, connection, msg):
    """A rule made from a Tez template -> a normal rule (same id, so history and runs stay). dry_run -> {model}."""
    from .automations import _device_cmds, _ha_validate
    cmds = _device_cmds()
    inst = await _installed(hass)
    _, ap = sc._paths(hass)
    async with sc._LOCK:
        items = await hass.async_add_executor_job(sc._read, ap)
        cur = next((c for c in items if str(c.get("id", "")) == msg["rule_id"]), None)
        t = tu.template_of(cur) if cur else None
        if cur is None or t is None or t["id"] not in inst:
            _err(connection, msg, "not_found")
            return
        if msg["rev"] != rs.rev(cur):
            _err(connection, msg, "rev_conflict")
            return
        try:
            model = tu.detach(cur, inst[t["id"]], cmds)
        except (am.NoFit, tu.Invalid):
            _err(connection, msg, "not_fits")
            return
        if msg["dry_run"]:
            connection.send_result(msg["id"], {"model": model, "detached": False})
            return
        cfg = am.build(model, msg["rule_id"], cmds, "automation")
        if not await _ha_validate(hass, "automation", msg["rule_id"], cfg):
            _err(connection, msg, "rejected")
            return
        await hass.async_add_executor_job(sc._write, ap, [cfg if c is cur else c for c in items])
        await sc._reload(hass, "automation")
    _audit(hass, connection.user, "template_detach", msg["rule_id"], "ok", {"template": t["id"]})
    connection.send_result(msg["id"], {"model": model, "detached": True, "rev": rs.rev(cfg)})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/template_install", vol.Required("template_id"): str})
@websocket_api.async_response
@_infra
async def ws_template_install(hass, connection, msg):
    tid = msg["template_id"]
    src = os.path.join(CATALOG, f"{tid}.yaml")
    if not tu.valid_id(tid) or not os.path.isfile(src):
        _err(connection, msg, "not_found")
        return

    def copy() -> None:
        os.makedirs(_installed_dir(hass), exist_ok=True)
        shutil.copyfile(src, os.path.join(_installed_dir(hass), f"{tid}.yaml"))
    await hass.async_add_executor_job(copy)
    _audit(hass, connection.user, "template_install", tid, "ok")
    connection.send_result(msg["id"], {"ok": True})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/template_remove", vol.Required("template_id"): str})
@websocket_api.async_response
@_infra
async def ws_template_remove(hass, connection, msg):
    """Refused while a rule uses it (`in_use`); detach or delete those rules first."""
    tid = msg["template_id"]
    dst = os.path.join(_installed_dir(hass), f"{tid}.yaml")
    if not tu.valid_id(tid) or not os.path.isfile(dst):
        _err(connection, msg, "not_found")
        return
    _, ap = sc._paths(hass)
    n = _uses(await hass.async_add_executor_job(sc._read, ap)).get(tid, 0)
    if n:
        _err(connection, msg, "in_use", count=n)
        return
    await hass.async_add_executor_job(os.remove, dst)
    _audit(hass, connection.user, "template_remove", tid, "ok")
    connection.send_result(msg["id"], {"ok": True})


COMMANDS = (ws_template_list, ws_template_get, ws_template_detach, ws_template_install, ws_template_remove)
