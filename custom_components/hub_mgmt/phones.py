"""Hub Mgmt: the portal page People > Phones (TEZ-1016). Capability `phones`: home owner and administrators without household limits.

  hub_mgmt/phones_list     phones with their person and last use, and the people who can get one
  hub_mgmt/phone_invite    {user_id, set_role?} -> the "Add phone" code as a QR picture and as a link
  hub_mgmt/phone_remove    {phone} -> the phone loses everything at once, the portal session in its app included
  hub_mgmt/phone_session   portal only: a portal session was opened inside the app; tie it to its phone

Sentinel Link's gateway owns the phones; this file only turns them into portal commands. A phone's `id` here is its portal
mark: the browser never sees the webhook id.
"""
from __future__ import annotations

import logging

import voluptuous as vol

from homeassistant.components import websocket_api

from .entities import _cap

_LOGGER = logging.getLogger(__name__)
_phones = _cap("phones", "Only the home owner and administrators can manage phones")
_profile = _cap("profile", "Sign in first")
_MARK = vol.Match(r"^[0-9a-f]{32}\Z")
#: What the app may do for a person who has no home role yet, from their role in the portal.
HOME_ROLE = {"admin": "owner", "homeowner": "owner"}


def home_role_for(portal_role: str) -> str:
    return HOME_ROLE.get(portal_role, "adult")


def phone_state(session: dict | None) -> str:
    return "active" if session else "signed_out"


def _gs(hass):
    return hass.data.get("sentinel_link_gateway")


def _role(hass, user) -> str:
    from . import _role as r
    return r(hass, user)


def _gone(connection, msg) -> None:
    connection.send_error(msg["id"], "unavailable", "Phones are not available on this node")


def _may_set_role(hass, caller, target) -> bool:
    """A home role is given to yourself, or to somebody whose account you may manage."""
    from . import _manageable_roles
    return target.id == caller.id or _role(hass, target) in _manageable_roles(hass, caller)


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/phones_list"})
@websocket_api.async_response
@_phones
async def ws_phones_list(hass, connection, msg):
    gs = _gs(hass)
    if gs is None:
        return _gone(connection, msg)
    from custom_components.sentinel_link.gateway.phones import REMOTE_HOST_FILE, invite_target_error, portal_mark, read_remote_host
    users = {u.id: u for u in await hass.auth.async_get_users()}
    vendor = set(hass.data["hub_mgmt"].get("superadmins", ()))

    def name(uid):
        return "Tez Solutions support" if uid in vendor else users[uid].name if uid in users else None
    rows = []
    for wid, d in gs.devices.items():
        ses = gs.api.book.tokens.get(d.get("session") or "")
        rows.append({"id": portal_mark(wid), "name": d.get("name") or "Phone", "user_id": d["user_id"], "user": name(d["user_id"]),
                     "created": d.get("created"), "last_used": (ses or {}).get("last_used"), "state": phone_state(ses),
                     "alerts_away": bool(d.get("relay_url"))})
    rows.sort(key=lambda r: r["created"] or 0, reverse=True)
    people = []
    for u in users.values():
        if u.system_generated or not u.is_active or u.id in vendor:
            continue
        m = gs.member_for(u)
        if m is None:
            if u.id in gs.members or not _may_set_role(hass, connection.user, u):
                continue
            people.append({"id": u.id, "name": u.name, "home_role": None, "new_role": home_role_for(_role(hass, u))})
        elif invite_target_error(m, u, connection.user) is None:
            people.append({"id": u.id, "name": u.name, "home_role": m.role, "new_role": None})
    people.sort(key=lambda p: (p["name"] or "").casefold())
    away = await hass.async_add_executor_job(read_remote_host, hass.config.path(REMOTE_HOST_FILE))
    connection.send_result(msg["id"], {"phones": rows, "people": people, "away": away is not None, "me": connection.user.id})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/phone_invite", vol.Required("user_id"): str,
                                  vol.Optional("set_role"): vol.In(("owner", "adult"))})
@websocket_api.async_response
@_phones
async def ws_phone_invite(hass, connection, msg):
    gs = _gs(hass)
    if gs is None:
        return _gone(connection, msg)
    from custom_components.sentinel_link.gateway.phones import InviteError, make_invite
    from homeassistant.auth.mfa_modules import totp as totp_mod
    me = connection.user
    target = await hass.auth.async_get_user(msg["user_id"])
    if target is None or target.system_generated or not target.is_active or target.id in hass.data["hub_mgmt"].get("superadmins", ()):
        connection.send_error(msg["id"], "not_found", "This person cannot have a phone")
        return
    if gs.member_for(target) is None:
        # The page said which home role the person gets; the answer must be the same one, so nobody gets a role unseen.
        want = home_role_for(_role(hass, target))
        if target.id in gs.members or not _may_set_role(hass, me, target):
            connection.send_error(msg["id"], "unauthorized", "You cannot give this person a home role")
            return
        if msg.get("set_role") != want:
            connection.send_error(msg["id"], "role_needed", "This person has no home role yet")
            return
        gs.set_member(target.id, {"role": want})
        gs.log(actor_id=me.id, actor=me.name, role=None, kind="admin", command="gateway/member/set", result="ok", detail={"reason": want})
    try:
        inv = await make_invite(hass, gs, target, me)
    except InviteError as e:
        connection.send_error(msg["id"], e.code, str(e))
        return
    try:
        svg = await hass.async_add_executor_job(totp_mod._generate_qr_code, inv["qr"])      # noqa: SLF001 - as in users.py
    except Exception:  # noqa: BLE001 - the link alone is enough on the phone itself
        svg = None
    connection.send_result(msg["id"], {"qr_svg": svg, "link": inv["qr"], "expires_in": inv["expires_in"], "name": target.name})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/phone_remove", vol.Required("phone"): _MARK})
@websocket_api.async_response
@_phones
async def ws_phone_remove(hass, connection, msg):
    gs = _gs(hass)
    if gs is None:
        return _gone(connection, msg)
    wid = gs.find_mark(msg["phone"])
    out = await gs.remove_phone(wid, connection.user) if wid else None
    if out is None:
        connection.send_error(msg["id"], "not_found", "This phone is not connected any more")
        return
    connection.send_result(msg["id"], {"ok": True, "portal_sessions": out["portal_sessions"]})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/phone_session", vol.Optional("mark"): _MARK})
@websocket_api.async_response
@_profile
async def ws_phone_session(hass, connection, msg):
    gs = _gs(hass)
    if gs is None:
        return _gone(connection, msg)
    if not connection.refresh_token_id or not await gs.bind_portal_session(connection.refresh_token_id, msg.get("mark")):
        await gs.history("phone_refused", connection.user.id, None)
        connection.send_error(msg["id"], "phone_removed", "This phone was removed from the hub. Ask the home owner to add it again.")
        return
    connection.send_result(msg["id"], {"ok": True})


COMMANDS = (ws_phones_list, ws_phone_invite, ws_phone_remove, ws_phone_session)
