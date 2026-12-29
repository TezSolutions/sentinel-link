"""Hub Mgmt: camera rights for the portal's Cameras pages (TEZ-643 F2 plan §2.3, TEZ-660 step 1).

`hub_mgmt/vision_scope` answers, for the signed-in caller, which vision cameras they may see and whether they may watch
live, review recordings and open the daily report. The rule is the gateway's own `entity_in_scope()` (household roles,
G1), so the portal and the Home Sentinel app can never disagree. The portal keeps the backend camera name server-side.
"""
from __future__ import annotations

import importlib
import logging
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.helpers import area_registry as ar, device_registry as dr, entity_registry as er

from . import vision_util as vu
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
GW_DATA = "sentinel_link_gateway"


def _rows(hass) -> list[dict[str, Any]]:
    from .ent_util import brand
    ereg, dreg, areg = er.async_get(hass), dr.async_get(hass), ar.async_get(hass)
    out = []
    for eid in sorted(hass.states.async_entity_ids("camera")):
        e = ereg.async_get(eid)
        if e is None or e.disabled_by:
            continue
        backend = vu.backend_name(e.platform, e.unique_id)
        if backend is None:
            continue
        s = hass.states.get(eid)
        area_id = e.area_id
        if not area_id and e.device_id and (d := dreg.async_get(e.device_id)):
            area_id = d.area_id
        a = areg.async_get_area(area_id) if area_id else None
        out.append({"entity_id": eid, "backend": backend,
                    "name": brand((s.attributes.get("friendly_name") if s else None) or eid),
                    "area_id": area_id, "area": a.name if a else None,
                    "online": bool(s) and s.state not in ("unavailable", "unknown")})
    return out


def _member(hass, user) -> tuple[Any, Any]:
    """(member, policy module). member: a policy.Member, None (no assignment) or vu.CORRUPT. policy None = no gateway."""
    gs = hass.data.get(GW_DATA)
    if gs is None:
        return None, None
    policy = importlib.import_module(type(gs).__module__ + ".policy")
    if user.id in getattr(gs, "invalid_members", ()):
        return vu.CORRUPT, policy
    d = gs.members.get(user.id)
    if d is None:
        return None, policy
    try:
        return policy.Member.from_dict(d), policy
    except ValueError:
        return vu.CORRUPT, policy


def may_see(hass, user) -> Any:
    """(entity_id, area_id) -> bool for the older still-picture commands (camera_list, camera_snapshot): the same household rule as
    vision_scope, over every camera entity. Portal roles other than homeowner keep what they had."""
    from . import _role
    if _role(hass, user) != "homeowner":
        return lambda *_: True
    member, policy = _member(hass, user)
    if policy is None or member is vu.CORRUPT:
        return lambda *_: False
    member = member or policy.Member(policy.ADULT)

    def ok(eid, area_id):
        try:
            return bool(policy.entity_in_scope(member, eid, area_id))
        except Exception:  # noqa: BLE001 - a rule error denies that camera
            return False
    return ok


def sees(hass, user) -> Any:
    """entity_id -> bool for every other device value the portal hands out (lists, states, history, activity, Home, scenes): the gateway's
    own Scope, so the portal, the app and the agent hide the same things, a hidden camera's values included (TEZ-1037, finding 3).
    Owner and vendor see everything. So does an installer, on purpose: they commission and repair devices, and need names, states and
    history for that; they get no recordings (vision_scope) and are not household members."""
    from . import _role
    if _role(hass, user) != "homeowner":
        return lambda _eid: True
    member, policy = _member(hass, user)
    if policy is None or member is vu.CORRUPT:
        return lambda _eid: False
    scope = importlib.import_module(policy.__name__.rsplit(".", 1)[0] + ".session").Scope(hass, member or policy.Member(policy.ADULT))

    def ok(eid) -> bool:
        try:
            return bool(scope.ok(eid))
        except Exception:  # noqa: BLE001 - a rule error denies that entity
            return False
    return ok


def names_people(hass, user) -> bool:
    """May this person choose people for a rule ("when Asha comes home")? Everyone the portal shows Places to, except children and guests."""
    from . import _role
    if _role(hass, user) != "homeowner":
        return True
    member, policy = _member(hass, user)
    return policy is not None and member is not vu.CORRUPT and (member is None or member.role in (policy.OWNER, policy.SUPPORT, policy.ADULT))


def manages_people(hass, user) -> bool:
    """The household half of the `users` right (TEZ-1039): may this person make, change or remove accounts, set passwords, and manage other
    people's access keys and sign-in links? policy.Member.manages_people is the rule; an assignment that cannot be read refuses.
    The hub's own owner account and the vendor always may, so a bad assignment can never lock everybody out. It holds for an
    administrator with an assignment too. Without the gateway nobody's limits can be read: only administrators may. A disabled account never may."""
    from . import _role
    if not user.is_active:
        return False
    role = _role(hass, user)
    if role == "superadmin" or user.is_owner:
        return True
    member, policy = _member(hass, user)
    if member is vu.CORRUPT:
        return False
    if policy is None:
        return role == "admin"
    return member is None or member.manages_people


def moves(hass, user) -> Any:
    """(the device's own area) -> bool: may this person move that device to another room (TEZ-1040)? policy.Member.may_move_device is the
    rule. It comes on top of sees(), and like there only home owner accounts are held to it."""
    from . import _role
    if _role(hass, user) != "homeowner":
        return lambda _area: True
    member, policy = _member(hass, user)
    if policy is None or member is vu.CORRUPT:
        return lambda _area: False
    return member.may_move_device if member else lambda _area: True


def usable(hass, user) -> Any:
    """entity_id -> bool: what this person may name in a rule or a scene."""
    ok, people = sees(hass, user), names_people(hass, user)
    return lambda eid: eid.startswith("zone.") or (people and eid.startswith(("person.", "device_tracker."))) or ok(eid)


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/vision_scope"})
@websocket_api.async_response
@_cap("vision", "Not allowed to view cameras")
async def ws_vision_scope(hass, connection, msg):
    from . import _role
    role = _role(hass, connection.user)
    rows = _rows(hass)
    member, policy = _member(hass, connection.user) if role == "homeowner" else (None, None)
    if role == "homeowner" and policy is None:
        # no gateway, so no household rule to apply: deny rather than guess
        res: dict[str, Any] | None = {"role": None, "health": False, "audit": False, "cameras": [], "reason": "no_policy"}
    else:
        res = vu.scope(role, member, rows, policy.entity_in_scope if policy else (lambda *_: False),
                       adult=policy.Member(policy.ADULT) if policy else None)
    if res is None:
        connection.send_error(msg["id"], "unauthorized", "Not allowed to view cameras")
        return
    if res["audit"]:
        _audit(hass, connection.user, "vision_scope", "cameras", "ok", {"cameras": len(res["cameras"])})
    connection.send_result(msg["id"], res)


COMMANDS = (ws_vision_scope,)
