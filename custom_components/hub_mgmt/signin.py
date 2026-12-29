"""Sign-in methods (Google / Apple links) for the node portal (TEZ-790 H2).

The portal relays ``hub_mgmt/*`` websocket commands as the signed-in person, so these commands are how the portal's
Users page and My account manage links.  The links themselves live in Sentinel Link (``sentinel_link_identity``, the
same store the phone app's sign-in uses); this module only adds the portal's permission rules on top:

* ``signin_methods``   own links, or a person you may manage (``users`` capability + the usual manageable-role rule)
* ``signin_link_email`` Google by e-mail for a person you may manage; waits 7 days for their first Google sign-in
* ``signin_self_nonce`` + ``signin_link_self``  link your own Google / Apple account (the portal's helper pop-up)
* ``signin_unlink``    your own link, or a manageable person's
* ``signin_allow``     the owner switch for Children and Guests

Every change needs the acting person's current password (step-up), every time; a wrong password is throttled with the
same limiter as the other "current password" checks.  Unlinking also ends the portal sessions that were started with
that provider.
"""
from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api

from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_profile = _cap("profile", "Sign in first")
_users = _cap("users", "Not allowed to manage users")
IDS = "sentinel_link_identity"
PROVIDERS = ("google", "apple")

ERR_TEXT = {
    "already_linked": "This person already has an account of that kind linked. Unlink it first.",
    "used_by_other": "This account is already used by another person here.",
    "email_pending_for_other": "That e-mail is already waiting to be linked to another person here.",
    "email_link_google_only": "Apple accounts can only be linked by the person, from the Home Sentinel app on their iPhone.",
    "bad_email": "Enter a valid e-mail address.",
    "bad_provider": "Unknown sign-in provider.",
    "too_many": "Too many linked accounts on this hub.",
    "not_linked": "Nothing is linked for that provider.",
}


def _ids(hass):
    return hass.data.get(IDS)


async def _view(hass, ids, user, *, manage: bool, self_: bool) -> dict[str, Any]:
    role = ids.household_role(user)          # same rule as the app's sign-in (Sentinel Link owns it)
    links = ids.store.for_user(user.id)
    allowed = ids.store.allowed(user.id, role)
    default_ok, never = ids.role_rules()
    return {
        "user_id": user.id, "self": self_, "manage": manage,
        "providers": {p: ids.enabled(p) for p in PROVIDERS},
        "links": links, "allowed": allowed,
        # Google and Apple replace only the password (TEZ-1017): with two-step sign-in on, the code comes after them; without
        # it, they work on the site network only
        "two_step": bool(await hass.auth.async_get_enabled_mfa(user)),
        # the switch only matters for people who are not allowed by default (Children, Guests, no household role)
        "allow_switch": manage and not self_ and role not in default_ok and role not in never,
    }


async def _resolve(hass, connection, msg, *, write: bool):
    """(ids, target_user, manage, self) or None after sending the error."""
    from . import _has_cap, _removable_user, _role
    ids = _ids(hass)
    if ids is None:
        connection.send_error(msg["id"], "unavailable", "Sign-in links are not available on this hub")
        return None
    uid = msg.get("user_id") or connection.user.id
    if uid == connection.user.id:
        return ids, connection.user, False, True
    if not _has_cap(hass, connection.user, "users"):
        connection.send_error(msg["id"], "unauthorized", "Not allowed to manage users")
        return None
    user = await hass.auth.async_get_user(uid)
    if user is None or user.system_generated or (_role(hass, user) == "superadmin" and _role(hass, connection.user) != "superadmin"):
        connection.send_error(msg["id"], "not_found", "Unknown user")
        return None
    manage = _removable_user(hass, user, connection.user)
    if write and not manage:
        connection.send_error(msg["id"], "forbidden", "You cannot manage this account")
        return None
    return ids, user, manage, False


async def _step_up(hass, connection, msg) -> bool:
    from .users import _check_current_password
    return await _check_current_password(hass, connection, msg, connection.user)


async def _record(hass, user, outcome: str, provider: str | None) -> None:
    svc = (hass.data.get("hub_mgmt") or {}).get("logins")
    if svc is None:
        return
    try:
        await svc.record(user=user, door="portal", outcome=outcome, kind="identity", method=provider)
    except Exception:  # noqa: BLE001 - history must not break the change
        _LOGGER.debug("login history write failed", exc_info=True)


def _end_portal_sessions(hass, ids, user, provider: str) -> int:
    n = 0
    for rt_id in ids.store.take_portal_sessions(user.id, provider):
        rt = user.refresh_tokens.get(rt_id)
        if rt is not None:
            hass.auth.async_remove_refresh_token(rt)
            n += 1
    return n


def _fail(connection, msg, code: str) -> None:
    connection.send_error(msg["id"], code, ERR_TEXT.get(code, code))


# ------------------------------------------------------------------ read
@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/signin_methods", vol.Optional("user_id"): str})
@websocket_api.async_response
@_profile
async def ws_signin_methods(hass, connection, msg):
    r = await _resolve(hass, connection, msg, write=False)
    if r is None:
        return
    ids, user, manage, self_ = r
    connection.send_result(msg["id"], await _view(hass, ids, user, manage=manage, self_=self_))


# ------------------------------------------------------------------ owner/admin: link by e-mail, allow switch
@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/signin_link_email", vol.Required("user_id"): str,
                                  vol.Required("email"): vol.All(str, vol.Length(max=254)),
                                  vol.Required("current_password"): str})
@websocket_api.async_response
@_users
async def ws_signin_link_email(hass, connection, msg):
    r = await _resolve(hass, connection, msg, write=True)
    if r is None:
        return
    ids, user, _m, self_ = r
    if not await _step_up(hass, connection, msg):
        return
    err = ids.store.link_pending(user.id, "google", msg["email"], connection.user.id)
    if err:
        _audit(hass, connection.user, "signin_link_email", user.id, "failed", {"reason": err})
        return _fail(connection, msg, err)
    ids.persist()
    _audit(hass, connection.user, "signin_link_email", user.id, "ok", {"name": user.name, "provider": "google"})
    await _record(hass, user, "link_pending", "google")
    connection.send_result(msg["id"], await _view(hass, ids, user, manage=True, self_=self_))


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/signin_allow", vol.Required("user_id"): str,
                                  vol.Required("allowed"): bool, vol.Required("current_password"): str})
@websocket_api.async_response
@_users
async def ws_signin_allow(hass, connection, msg):
    r = await _resolve(hass, connection, msg, write=True)
    if r is None:
        return
    ids, user, _m, self_ = r
    if self_:
        connection.send_error(msg["id"], "forbidden", "Only the home owner or an admin can turn this on for a person")
        return
    if not await _step_up(hass, connection, msg):
        return
    ids.store.set_allowed(user.id, msg["allowed"])
    ids.persist()
    _audit(hass, connection.user, "signin_allow", user.id, "ok", {"name": user.name, "allowed": msg["allowed"]})
    connection.send_result(msg["id"], await _view(hass, ids, user, manage=True, self_=False))


# ------------------------------------------------------------------ own account: link through the helper pop-up
@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/signin_self_nonce"})
@websocket_api.async_response
@_profile
async def ws_signin_self_nonce(hass, connection, msg):
    ids = _ids(hass)
    rt_id = getattr(connection, "refresh_token_id", None)
    if ids is None or not rt_id:
        connection.send_error(msg["id"], "unavailable", "Sign-in links are not available on this hub")
        return
    nid, nonce = ids.nonces.issue(ids.portal_binding(rt_id))
    connection.send_result(msg["id"], {"nonce_id": nid, "nonce": nonce, "expires_in": ids.NONCE_TTL,
                                       "providers": {p: ids.enabled(p) for p in PROVIDERS}})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/signin_link_self", vol.Required("provider"): vol.In(PROVIDERS),
                                  vol.Required("nonce_id"): vol.All(str, vol.Length(max=64)),
                                  vol.Required("id_token"): vol.All(str, vol.Length(max=8192)),
                                  vol.Required("current_password"): str})
@websocket_api.async_response
@_profile
async def ws_signin_link_self(hass, connection, msg):
    ids, user, provider = _ids(hass), connection.user, msg["provider"]
    rt_id = getattr(connection, "refresh_token_id", None)
    if ids is None or not rt_id:
        connection.send_error(msg["id"], "unavailable", "Sign-in links are not available on this hub")
        return
    if not ids.enabled(provider):
        connection.send_error(msg["id"], "provider_disabled", "This sign-in method is not available on this hub")
        return
    # check the provider token BEFORE the password, so a bad token never costs a password try
    nonce = ids.nonces.consume(msg["nonce_id"], ids.portal_binding(rt_id))
    if nonce is None:
        connection.send_error(msg["id"], "invalid_nonce", "The link request expired or was already used. Start again.")
        return
    try:
        who = await ids.check(provider, msg["id_token"], nonce)
    except ids.IdTokenError as e:
        _audit(hass, user, "signin_link_self", user.id, "failed", {"provider": provider, "reason": e.code})
        await _record(hass, user, "keys_unavailable" if e.code == "keys_unavailable" else "wrong_provider_token", provider)
        connection.send_error(msg["id"], e.code, "That sign-in could not be checked. Try again.")
        return
    if not await _step_up(hass, connection, msg):
        return
    err = ids.store.link_self(user.id, provider, who.sub, who.email)
    if err:
        _audit(hass, user, "signin_link_self", user.id, "failed", {"provider": provider, "reason": err})
        return _fail(connection, msg, err)
    ids.persist()
    _audit(hass, user, "signin_link_self", user.id, "ok", {"provider": provider, "email_hint": ids.email_hint(who.email)})
    await _record(hass, user, "link", provider)
    connection.send_result(msg["id"], await _view(hass, ids, user, manage=False, self_=True))


# ------------------------------------------------------------------ unlink (own, or a manageable person's)
@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/signin_unlink", vol.Optional("user_id"): str,
                                  vol.Required("provider"): vol.In(PROVIDERS), vol.Required("current_password"): str})
@websocket_api.async_response
@_profile
async def ws_signin_unlink(hass, connection, msg):
    r = await _resolve(hass, connection, msg, write=True)
    if r is None:
        return
    ids, user, manage, self_ = r
    if not await _step_up(hass, connection, msg):
        return
    provider = msg["provider"]
    gone = ids.store.unlink(user.id, provider)
    if gone is None:
        return _fail(connection, msg, "not_linked")
    ended = _end_portal_sessions(hass, ids, user, provider)
    st = hass.data.get("sentinel_link_api")
    if st is not None:      # and the phone-app sessions started with it
        try:
            st.close_tokens(st.book.revoke_user_method(user.id, provider))
            st.persist()
        except Exception:  # noqa: BLE001
            _LOGGER.debug("closing app sessions failed", exc_info=True)
    ids.persist()
    _audit(hass, connection.user, "signin_unlink", user.id, "ok", {"name": user.name, "provider": provider, "portal_sessions": ended})
    await _record(hass, user, "unlink", provider)
    connection.send_result(msg["id"], await _view(hass, ids, user, manage=manage, self_=self_))


COMMANDS = (ws_signin_methods, ws_signin_link_email, ws_signin_allow, ws_signin_self_nonce, ws_signin_link_self, ws_signin_unlink)
