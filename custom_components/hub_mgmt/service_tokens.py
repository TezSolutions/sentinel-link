"""Access keys for services (Sentinel Link long-lived tokens), for the home owner (TEZ-1017).

The Link API page shows the same tokens, but only to administrators.  The owner must be able to see and remove what can get into the
home without a person signing in, above all tokens from before the rule that every token ends and has a role limit.  Reading and removing
only: making a token stays with the administrator.  A token's secret is never here; the hub does not have it.
"""
from __future__ import annotations

import voluptuous as vol

from homeassistant.components import websocket_api

from . import login_log as ll
from .entities import _audit, _cap, _role

_users = _cap("users", "Not allowed to manage users")


def _api(hass):
    return hass.data.get("sentinel_link_api")


def _long_lived(st) -> list[dict]:
    return [r for r in st.book.list() if r["kind"] == "long_lived"]


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/service_tokens"})
@websocket_api.async_response
@_users
async def ws_service_tokens(hass, connection, msg):
    st = _api(hass)
    rows = []
    if st is not None:
        users = {u.id: u for u in await hass.auth.async_get_users()}
        vendor_sees = _role(hass, connection.user) == "superadmin"
        for r in _long_lived(st):
            u = users.get(r["user_id"])
            name = u.name if u is not None else None
            if u is not None and _role(hass, u) == "superadmin" and not vendor_sees:
                name = ll.SUPPORT_NAME
            rows.append({k: r.get(k) for k in ("id", "name", "created", "last_used", "expires", "max_role", "old_rules")} | {"user": name})
    # the ones that need a look come first
    rows.sort(key=lambda r: (not r["old_rules"], -(r["created"] or 0)))
    connection.send_result(msg["id"], {"tokens": rows, "old": sum(1 for r in rows if r["old_rules"])})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/service_token_remove", vol.Required("token_id"): vol.All(str, vol.Length(max=40))})
@websocket_api.async_response
@_users
async def ws_service_token_remove(hass, connection, msg):
    st = _api(hass)
    rec = st.book.tokens.get(msg["token_id"]) if st is not None else None
    if rec is None or rec["kind"] != "long_lived":
        connection.send_error(msg["id"], "not_found", "That access key is not there any more")
        return
    st.close_tokens(st.book.revoke(rec["id"]))
    st.log(connection.user, None, "auth:revoke_token", rec["id"], "ok", {"name": rec.get("name"), "via": "users"})
    st.persist()
    _audit(hass, connection.user, "service_token_remove", rec["id"], "ok", {"name": rec.get("name")})
    svc = (hass.data.get("hub_mgmt") or {}).get("logins")
    if svc is not None:
        owner = await hass.auth.async_get_user(rec["user_id"])
        same = owner is not None and owner.id == connection.user.id
        who = None if same else ll.SUPPORT_NAME if _role(hass, connection.user) == "superadmin" else connection.user.name
        await svc.record(user=owner, door="portal", outcome="token_removed", kind="access", item=rec.get("name"), by=who)
    connection.send_result(msg["id"], {"ok": True})


COMMANDS = (ws_service_tokens, ws_service_token_remove)
