"""Sentinel Agent commands (P5, TEZ-675 step 2; TEZ-672 plan rev 1 sections 3.1, 3.3, 4.2).

Called by the Sentinel Agent gateway through the portal's exec socket, with the signed-in user's OWN session, so
`connection.user` is the speaker. Never reachable by the model directly; the gateway's tool allowlist and the portal's
AGENT_EXEC_ALLOW decide which of these it may run.

  hub_mgmt/agent_recognize  {text}                         recognise only (HA's default agent); no action runs
  hub_mgmt/agent_entities   {}                               what the speaker may at least see (the local model's entity
                                                           list); names and area aliases, never state
  hub_mgmt/agent_act        {action, entity_ids, value?, confirmed?, check_only?}
                                                           re-checks role ∩ agent ∩ Access per target, then calls the
                                                           service through the Sentinel Link command allowlist
  hub_mgmt/agent_scope_get  {preview_user_id?}             admin: the Access list, entity rows, optional preview
  hub_mgmt/agent_scope_set  {scope}                        admin: save it and re-sync HA exposure (union)

`confirmed: true` is only sent by the gateway when the user tapped a confirm card (locks, alarm, garage/gate/door). It
does not widen anything: a target that the role, the agent cap or the Access list refuses stays refused.
"""
from __future__ import annotations

import importlib
import logging
import sys
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.core import callback
from homeassistant.helpers import area_registry as ar, device_registry as dr, entity_registry as er
from homeassistant.helpers.storage import Store

from . import agent_util as au

_LOGGER = logging.getLogger(__name__)
DOMAIN = "hub_mgmt"
STORE_KEY = "hub_mgmt.agent_scope"
GW_DATA = "sentinel_link_gateway"
ASSISTANT = "conversation"
_DATA = "hub_mgmt_agent"
MAX_TEXT = 300


_SCOPE_MOD = "custom_components.sentinel_link.gateway.agent_scope"


def _scope_mod():
    """agent_scope ships with sentinel_link; without it the agent has no rights (every command refuses)."""
    try:
        return importlib.import_module(_SCOPE_MOD)
    except Exception:  # noqa: BLE001
        return None


async def _scope_mod_async(hass):
    """Same, but the first import runs in the executor (HA flags a blocking import in the event loop)."""
    mod = sys.modules.get(_SCOPE_MOD)
    return mod if mod is not None else await hass.async_add_executor_job(_scope_mod)


def _role(hass, user) -> str:
    from . import _role as r
    return r(hass, user)


def _is_admin(hass, user) -> bool:
    from . import ADMIN_ROLES
    return user.is_active and _role(hass, user) in ADMIN_ROLES


def _audit(hass, user, action: str, target: str, result: str, data: Any = None) -> None:
    from .entities import _audit as a
    a(hass, user, action, target, result, data)


async def _store(hass) -> tuple[Store, Any]:
    st = hass.data.setdefault(_DATA, {})
    if "store" not in st:
        st["store"] = Store(hass, 1, STORE_KEY, private=True)
        st["raw"] = await st["store"].async_load()
    return st["store"], st["raw"]


async def _scope(hass):
    S = await _scope_mod_async(hass)
    if S is None:
        return None, None
    _, raw = await _store(hass)
    return S, S.load(raw)


def _speaker(hass, S, user):
    """The member the agent acts for. A corrupt explicit assignment denies; it never falls back to the portal role. Nobody, for a disabled account."""
    if not user.is_active:
        return None
    gs = hass.data.get(GW_DATA)
    raw = (gs.members.get(user.id) if gs is not None else None)
    if raw is not None:
        try:
            explicit = S.P.Member.from_dict(raw)
        except ValueError:
            return None
        return S.speaker_member(explicit, None)
    return S.speaker_member(None, _role(hass, user))


def _target(hass, S, eid: str):
    ereg = er.async_get(hass)
    ent = ereg.async_get(eid)
    cams = S.P.cameras_of(eid, [e.entity_id for e in er.async_entries_for_device(ereg, ent.device_id, True) if e.entity_id.startswith("camera.")]
                          if ent is not None and ent.device_id else [], hass.states.async_entity_ids("camera"))
    if ent is None:
        return S.Target(eid, cameras=cams)
    area = ent.area_id
    if area is None and ent.device_id:
        dev = dr.async_get(hass).async_get(ent.device_id)
        area = dev.area_id if dev else None
    return S.Target(eid, area, ent.device_id, ent.device_class or ent.original_device_class, cams)


def _row(hass, eid: str, decision: str | None = None) -> dict[str, Any]:
    st = hass.states.get(eid)
    ent = er.async_get(hass).async_get(eid)
    area_id = ent.area_id if ent else None
    if area_id is None and ent and ent.device_id:
        dev = dr.async_get(hass).async_get(ent.device_id)
        area_id = dev.area_id if dev else None
    area = ar.async_get(hass).async_get_area(area_id) if area_id else None
    row = {"entity_id": eid, "name": (ent.name if ent and ent.name else None) or (st.attributes.get("friendly_name") if st else None) or eid,
           "area": area.name if area else None}
    if decision is not None:
        row["decision"] = decision
    if decision == "read" or decision is None:
        row["state"] = st.state if st else None
        if st is not None:
            u = st.attributes.get("unit_of_measurement")
            if u:
                row["unit"] = str(u)[:8]
    return row


# ------------------------------------------------------------------ recognise
@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/agent_recognize", vol.Required("text"): str})
@websocket_api.async_response
async def ws_agent_recognize(hass, connection, msg):
    text = " ".join(str(msg["text"]).split())[:MAX_TEXT]
    S, scope = await _scope(hass)
    member = _speaker(hass, S, connection.user) if S else None
    if S is None or member is None or member.role not in scope.roles_on:
        connection.send_error(msg["id"], "unauthorized", "Sentinel Agent is not available for this account")
        return
    try:
        from homeassistant.components.conversation import ConversationInput
        from homeassistant.components.conversation.agent_manager import get_agent_manager
        agent = get_agent_manager(hass).default_agent
        res = await agent.async_debug_recognize(ConversationInput(
            text=text, context=connection.context(msg), conversation_id=None, device_id=None, satellite_id=None,
            language="en", agent_id=agent.entity_id))
    except Exception as err:  # noqa: BLE001 - a recogniser problem is a "no match", never an action
        _LOGGER.warning("agent recognise failed: %s", type(err).__name__)
        connection.send_result(msg["id"], {"match": False, "why": "recogniser_unavailable"})
        return
    r = au.parse_debug(res)
    if not r["match"]:
        connection.send_result(msg["id"], r)
        return
    write = r["action"] in au.WRITE_ACTIONS
    dec = S.decide_all(member, scope, [_target(hass, S, e) for e in r["entity_ids"][:au.MAX_TARGETS]], write=write)
    r["decision"] = S.overall(dec)
    r["targets"] = [_row(hass, e, d) for e, d in dec.items() if not d.startswith("deny:") or r["decision"].startswith("deny:")]
    if r["decision"].startswith("deny:"):
        for t in r["targets"]:        # never leak the state or name of something the speaker may not see
            if t["decision"] in ("deny:out_of_scope", "deny:agent_cap", "deny:hidden", "deny:no_member", "deny:role_off"):
                t.pop("state", None)
                t["name"], t["area"] = None, None
    r["role"] = member.role
    connection.send_result(msg["id"], r)


# ------------------------------------------------------------------ act
@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/agent_act", vol.Required("action"): str, vol.Required("entity_ids"): [str],
    vol.Optional("value"): vol.Any(int, float, None), vol.Optional("confirmed", default=False): bool,
    vol.Optional("check_only", default=False): bool,
})
@websocket_api.async_response
async def ws_agent_act(hass, connection, msg):
    from .api_bridge import validate, CommandError
    user = connection.user
    S, scope = await _scope(hass)
    member = _speaker(hass, S, user) if S else None
    try:
        action, ids, value = au.check_action(msg["action"], msg["entity_ids"], msg.get("value"))
    except au.ActionError as err:
        connection.send_error(msg["id"], err.code, str(err))
        return
    if S is None or member is None:
        connection.send_error(msg["id"], "unauthorized", "Sentinel Agent is not available for this account")
        return
    write = action in au.WRITE_ACTIONS
    dec = S.decide_all(member, scope, [_target(hass, S, e) for e in ids], write=write)
    overall = S.overall(dec)
    if overall.startswith("deny:"):
        _audit(hass, user, "agent_act", ",".join(ids)[:255], "denied", {"action": action, "why": overall})
        connection.send_error(msg["id"], "forbidden", overall[5:])
        return
    if not write:
        connection.send_result(msg["id"], {"ok": True, "decision": overall, "targets": [_row(hass, e, "read") for e in ids]})
        return
    if msg["check_only"]:             # the gateway builds a confirm card from this; nothing runs
        connection.send_result(msg["id"], {"ok": True, "decision": overall,
                                           "targets": [_row(hass, e, d) for e, d in dec.items()]})
        return
    if overall == S.CONFIRM and not msg["confirmed"]:
        connection.send_result(msg["id"], {"ok": False, "needs_confirm": True, "targets": [_row(hass, e, d) for e, d in dec.items()]})
        return
    calls = []
    try:
        for e in ids:
            if hass.states.get(e) is None:
                raise au.ActionError("not_found", "that device is not available")
            domain, cmd, data = au.command_for(action, e, value)
            service, sdata = validate(domain, cmd, data)
            calls.append((domain, service, {**sdata, "entity_id": e}))
    except au.ActionError as err:
        connection.send_error(msg["id"], err.code, str(err))
        return
    except CommandError as err:
        connection.send_error(msg["id"], err.code, err.message)
        return
    done = []
    for domain, service, data in calls:
        try:
            await hass.services.async_call(domain, service, data, blocking=True)
            done.append(data["entity_id"])
        except Exception as err:  # noqa: BLE001
            _audit(hass, user, "agent_act", data["entity_id"], "error", {"action": action, "err": type(err).__name__})
    _audit(hass, user, "agent_act", ",".join(ids)[:255], "ok" if len(done) == len(calls) else "partial",
           {"action": action, "value": value, "confirmed": bool(msg["confirmed"]), "role": member.role})
    connection.send_result(msg["id"], {"ok": len(done) == len(calls), "done": done,
                                       "targets": [_row(hass, e, "read") for e in ids]})


# ------------------------------------------------------------------ entity list for the local model
MAX_ENTITIES = 150


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/agent_entities"})
@websocket_api.async_response
async def ws_agent_entities(hass, connection, msg):
    S, scope = await _scope(hass)
    member = _speaker(hass, S, connection.user) if S else None
    if S is None or member is None or member.role not in scope.roles_on:
        connection.send_error(msg["id"], "unauthorized", "Sentinel Agent is not available for this account")
        return
    areg = ar.async_get(hass)
    rows = []
    for t in _all_targets(hass, S):
        if not au.form_entity(t.entity_id) or S.decide(member, scope, t, write=False) != S.READ:
            continue
        r = _row(hass, t.entity_id, "see")
        area = areg.async_get_area(t.area_id) if t.area_id else None
        r["aliases"] = sorted(str(a)[:32] for a in (area.aliases if area else ()))[:4]
        rows.append(r)
    rows.sort(key=lambda r: (r["area"] or "~", r["entity_id"]))
    connection.send_result(msg["id"], {"entities": rows[:MAX_ENTITIES], "truncated": len(rows) > MAX_ENTITIES})


# ------------------------------------------------------------------ Access list (owner/admin)
def _all_targets(hass, S):
    return [_target(hass, S, st.entity_id) for st in hass.states.async_all()]


async def async_sync_exposure(hass) -> int:
    """HA's `conversation` exposure = the union of what any enabled role may reach (so the recogniser knows the
    names). Returns how many entities are exposed. The role check at action time decides; this only feeds names."""
    from homeassistant.components.homeassistant.exposed_entities import async_expose_entity, async_should_expose
    S, scope = await _scope(hass)
    if S is None:
        return 0
    targets = _all_targets(hass, S)
    want = set(S.exposure_union(scope, targets))
    for t in targets:
        if er.async_get(hass).async_get(t.entity_id) is None:
            continue                                  # HA only stores exposure for registry entities
        if async_should_expose(hass, ASSISTANT, t.entity_id) != (t.entity_id in want):
            async_expose_entity(hass, ASSISTANT, t.entity_id, t.entity_id in want)
    return len(want)


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/agent_scope_get", vol.Optional("preview_user_id"): str})
@websocket_api.async_response
async def ws_agent_scope_get(hass, connection, msg):
    if not _is_admin(hass, connection.user):
        connection.send_error(msg["id"], "unauthorized", "Only an owner or administrator can change Sentinel Agent")
        return
    S, scope = await _scope(hass)
    if S is None:
        connection.send_error(msg["id"], "unavailable", "Sentinel Agent is not installed on this node")
        return
    _, raw = await _store(hass)
    out = {"scope": scope.to_dict(), "corrupt": raw is not None and bool(S.validate(raw)),
           "roles": list(S.SPEAKER_ROLES), "levels": list(S.LEVELS)}
    uid = msg.get("preview_user_id")
    if uid:
        u = await hass.auth.async_get_user(uid)
        member = _speaker(hass, S, u) if u else None
        out["preview"] = S.preview(scope, member, _all_targets(hass, S)) if member else {}
    connection.send_result(msg["id"], out)


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/agent_scope_set", vol.Required("scope"): dict})
@websocket_api.async_response
async def ws_agent_scope_set(hass, connection, msg):
    if not _is_admin(hass, connection.user):
        connection.send_error(msg["id"], "unauthorized", "Only an owner or administrator can change Sentinel Agent")
        return
    S = await _scope_mod_async(hass)
    if S is None:
        connection.send_error(msg["id"], "unavailable", "Sentinel Agent is not installed on this node")
        return
    errs = S.validate(msg["scope"])
    if errs:
        connection.send_error(msg["id"], "invalid", "; ".join(errs)[:300])
        return
    store, _ = await _store(hass)
    d = S.AgentScope.from_dict(msg["scope"]).to_dict()
    await store.async_save(d)
    hass.data[_DATA]["raw"] = d
    n = await async_sync_exposure(hass)
    _audit(hass, connection.user, "agent_scope_set", "agent_scope", "ok", {"roles_on": d["roles_on"], "exposed": n})
    connection.send_result(msg["id"], {"ok": True, "exposed": n})


COMMANDS = (ws_agent_recognize, ws_agent_act, ws_agent_entities, ws_agent_scope_get, ws_agent_scope_set)


@callback
def async_setup_exposure_sync(hass) -> None:
    """Re-sync HA's `conversation` exposure once the core has started (TEZ-675 step 7). A node that ran HA Assist kept
    HA's own global exposure; after `tez-update migrate apply p5-agent` restarts the core, the recogniser sees exactly
    the union of what any enabled role may reach. Errors are logged, never raised: the role check at action time still
    decides, so a failed sync only means the recogniser knows too few or too many names until the next save."""
    from homeassistant.helpers.start import async_at_started

    async def _sync(_hass) -> None:
        try:
            n = await async_sync_exposure(hass)
            _LOGGER.info("Sentinel Agent: exposure synced at start (%d entities)", n)
        except Exception:  # noqa: BLE001
            _LOGGER.exception("Sentinel Agent: exposure sync at start failed")

    async_at_started(hass, _sync)
