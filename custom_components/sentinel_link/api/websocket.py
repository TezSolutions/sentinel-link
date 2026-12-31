"""WebSocket commands for MANAGEMENT (hub admins only; used by the node portal). App realtime lives in auth.py."""
from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant.components import websocket_api
from homeassistant.core import HomeAssistant, callback

from . import rbac
from . import tokens as tok
from .auth import record_access
from .core import API_DATA, ApiState


def _state(hass: HomeAssistant) -> ApiState | None:
    return hass.data.get(API_DATA)


def _need_enabled(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> ApiState | None:
    st = _state(hass)
    if st is None or not st.enabled:
        connection.send_error(msg["id"], "api_disabled", "Sentinel Link API is disabled on this node")
        return None
    return st


# --------------------------------------------------------------------------- management (HA admins only)
@websocket_api.websocket_command({vol.Required("type"): "sentinel_link/status"})
@websocket_api.require_admin
@callback
def ws_status(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    st = _state(hass)
    if st is None:
        connection.send_result(msg["id"], {"available": False, "enabled": False})
        return
    out = st.status()
    out["available"] = True
    connection.send_result(msg["id"], out)


@websocket_api.websocket_command({vol.Required("type"): "sentinel_link/users"})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_users(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    st = _state(hass)
    if st is None:
        connection.send_result(msg["id"], {"users": []})
        return
    users = await hass.auth.async_get_users()
    connection.send_result(msg["id"], {"users": st.users_overview(users)})


@websocket_api.websocket_command({vol.Required("type"): "sentinel_link/set_enabled", vol.Required("enabled"): bool})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_set_enabled(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    from .setup import async_set_enabled  # local import: avoids a cycle at load time

    st = _state(hass)
    if st is None:
        connection.send_error(msg["id"], "unavailable", "Sentinel Link is not set up")
        return
    await async_set_enabled(hass, bool(msg["enabled"]))
    st.log(connection.user, rbac.ROLE_ADMIN, "api_enabled", "-", "ok", {"enabled": bool(msg["enabled"])})
    out = st.status()
    out["available"] = True
    connection.send_result(msg["id"], out)


@websocket_api.websocket_command({vol.Required("type"): "sentinel_link/config_set", vol.Required("config"): dict})
@websocket_api.require_admin
@callback
def ws_config_set(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    st = _state(hass)
    if st is None:
        connection.send_error(msg["id"], "unavailable", "Sentinel Link is not set up")
        return
    errs = st.apply_config(msg["config"])
    if errs:
        st.log(connection.user, rbac.ROLE_ADMIN, "config", "-", "rejected", {"errors": errs})
        connection.send_error(msg["id"], "validation_failed", "; ".join(errs))
        return
    st.log(connection.user, rbac.ROLE_ADMIN, "config", "-", "ok", {"keys": sorted(msg["config"])})
    out = st.status()
    out["available"] = True
    connection.send_result(msg["id"], out)


@websocket_api.websocket_command({vol.Required("type"): "sentinel_link/audit", vol.Optional("limit", default=100): vol.All(int, vol.Range(min=1, max=200))})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_audit(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    st = _state(hass)
    connection.send_result(msg["id"], {"entries": st.audit_rows(connection.user, await hass.auth.async_get_users(), msg["limit"]) if st else []})


@websocket_api.websocket_command({vol.Required("type"): "sentinel_link/tokens"})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_tokens(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    """All long-lived tokens + app sessions + registered apps (never secrets)."""
    st = _state(hass)
    if st is None:
        connection.send_result(msg["id"], {"tokens": [], "clients": []})
        return
    rows = st.token_rows(connection.user, await hass.auth.async_get_users())
    connection.send_result(msg["id"], {"tokens": rows, "clients": list(st.book.clients.values())})


@websocket_api.websocket_command({
    vol.Required("type"): "sentinel_link/token_create", vol.Required("user_id"): str, vol.Required("name"): str,
    vol.Optional("expires_in_days"): vol.Any(None, int), vol.Optional("max_role"): vol.Any(None, str),
    vol.Optional("scopes", default=[]): [str],
})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_token_create(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    """Admin creates a long-lived token for a hub user (e.g. a wall panel). The secret is returned ONCE."""
    st = _state(hass)
    user = await hass.auth.async_get_user(msg["user_id"])
    if st is None or user is None or not user.is_active or user.system_generated:
        connection.send_error(msg["id"], "not_found", "User not found or disabled")
        return
    if user.id != connection.user.id and not st.manages_people(connection.user):
        connection.send_error(msg["id"], "forbidden", "Your account cannot manage users")
        return
    no = st.account_refusal(connection.user, user)
    if no is not None:
        st.log(connection.user, rbac.ROLE_ADMIN, "auth:create_token", user.id, "denied", {"reason": no[1]})
        connection.send_error(msg["id"], no[1], "User not found or disabled" if no[0] == 404 else no[2])
        return
    role = st.role_for(user)
    if role is None:
        connection.send_error(msg["id"], "no_role", "That user has no API role; assign one first")
        return
    rec, secret = st.book.create_long_lived(user.id, msg["name"], expires_in_days=msg.get("expires_in_days"),
                                            max_role=msg.get("max_role"), created_by=connection.user.id, own_role=role,
                                            scopes=msg.get("scopes"))
    if rec is None:
        connection.send_error(msg["id"], "validation_failed", "; ".join(secret))  # type: ignore[arg-type]
        return
    st.log(connection.user, rbac.ROLE_ADMIN, "auth:create_token", rec["id"], "ok",
           {"name": rec["name"], "for": user.name, "max_role": rec["max_role"], "scopes": rec.get("scopes"), "expires": rec["expires"]})
    await record_access(hass, "token_added", user=user, item=rec["name"], by=None if user.id == connection.user.id else connection.user, door="portal")
    st.persist()
    out = st.book.public(rec)
    out["token"] = secret
    connection.send_result(msg["id"], out)


@websocket_api.websocket_command({vol.Required("type"): "sentinel_link/token_revoke", vol.Required("token_id"): str})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_token_revoke(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    st = _state(hass)
    rec = st.book.tokens.get(msg["token_id"]) if st else None
    if st is None or rec is None:
        connection.send_error(msg["id"], "not_found", "Token not found")
        return
    if rec["user_id"] != connection.user.id and not st.manages_people(connection.user):
        connection.send_error(msg["id"], "forbidden", "Your account cannot manage users")
        return
    st.close_tokens(st.book.revoke(msg["token_id"]))
    st.log(connection.user, rbac.ROLE_ADMIN, "auth:revoke_token", msg["token_id"], "ok", {"name": rec.get("name")})
    if rec["kind"] == tok.KIND_LONG:
        owner = await hass.auth.async_get_user(rec["user_id"])
        await record_access(hass, "token_removed", user=owner, item=rec.get("name"),
                            by=None if owner is not None and owner.id == connection.user.id else connection.user, door="portal")
    st.persist()
    connection.send_result(msg["id"], {"revoked": True})


@websocket_api.websocket_command({
    vol.Required("type"): "sentinel_link/client_save", vol.Required("client_id"): str, vol.Required("name"): str,
    vol.Required("redirect_uris"): [str],
})
@websocket_api.require_admin
@callback
def ws_client_save(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    st = _state(hass)
    if st is None:
        connection.send_error(msg["id"], "unavailable", "Sentinel Link is not set up")
        return
    errs = st.book.save_client(msg["client_id"], msg["name"], msg["redirect_uris"])
    if errs:
        connection.send_error(msg["id"], "validation_failed", "; ".join(errs))
        return
    st.log(connection.user, rbac.ROLE_ADMIN, "auth:client_save", msg["client_id"], "ok")
    st.persist()
    connection.send_result(msg["id"], st.book.clients[msg["client_id"]])


@websocket_api.websocket_command({vol.Required("type"): "sentinel_link/client_remove", vol.Required("client_id"): str})
@websocket_api.require_admin
@callback
def ws_client_remove(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
    st = _state(hass)
    if st is None or msg["client_id"] not in st.book.clients:
        connection.send_error(msg["id"], "not_found", "App not found")
        return
    st.close_tokens(st.book.remove_client(msg["client_id"]))
    st.log(connection.user, rbac.ROLE_ADMIN, "auth:client_remove", msg["client_id"], "ok")
    st.persist()
    connection.send_result(msg["id"], {"removed": True})


# ---- cloud (portal, admin only) -------------------------------------------------------------------------------
def _cloud_call(kind: str):
    @websocket_api.websocket_command({vol.Required("type"): f"sentinel_link/cloud_{kind}", vol.Optional("endpoint"): str, vol.Optional("code"): str,
                                      vol.Optional("level"): str, vol.Optional("name"): str, vol.Optional("paused"): bool, vol.Optional("minutes"): vol.Any(None, int)})
    @websocket_api.require_admin
    @websocket_api.async_response
    async def handler(hass: HomeAssistant, connection: Any, msg: dict[str, Any]) -> None:
        from .cloud import CloudError
        st = _state(hass)
        if st is None:
            connection.send_error(msg["id"], "unavailable", "Link API is not running")
            return
        u = connection.user
        try:
            if kind == "status":
                pass
            elif kind == "enroll":
                await st.cloud.enroll(u, msg.get("endpoint"), msg.get("code"), msg.get("level"), msg.get("name"))
                st.log(u, rbac.ROLE_ADMIN, "cloud.enroll", str(st.cloud.cfg.get("endpoint")), "ok", {"cloud_node_id": st.cloud.cfg.get("cloud_node_id"), "level": st.cloud.cfg.get("level")})
            elif kind == "set":
                ch = {k: msg[k] for k in ("level", "paused", "name", "endpoint") if k in msg}
                errs = st.cloud.configure(ch)
                if errs:
                    connection.send_error(msg["id"], "validation_failed", "; ".join(errs))
                    return
                st.log(u, rbac.ROLE_ADMIN, "cloud.configure", "cloud", "ok", ch)
            elif kind == "disconnect":
                cid = st.cloud.cfg.get("cloud_node_id")
                await st.cloud.disconnect()
                st.log(u, rbac.ROLE_ADMIN, "cloud.disconnect", str(cid), "ok")
            elif kind == "debug_approve":
                if not st.cloud.enrolled:
                    connection.send_error(msg["id"], "not_enrolled", "This node is not connected to a cloud platform")
                    return
                err = st.cloud.approve_debug(msg.get("minutes"), u)
                if err:
                    connection.send_error(msg["id"], "validation_failed", err)
                    return
                st.log(u, rbac.ROLE_ADMIN, "cloud.debug_approve", "cloud", "ok", {"minutes": msg.get("minutes", 60)})
            elif kind == "debug_revoke":
                st.cloud.approval.revoke()
                st.log(u, rbac.ROLE_ADMIN, "cloud.debug_revoke", "cloud", "ok")
        except CloudError as e:
            st.log(u, rbac.ROLE_ADMIN, f"cloud.{kind}", "cloud", "error", {"code": e.code})
            connection.send_error(msg["id"], e.code, e.message)
            return
        if kind != "status":
            st.persist()
        connection.send_result(msg["id"], st.cloud.status())
    handler.__name__ = f"ws_cloud_{kind}"
    return handler


CLOUD_COMMANDS = tuple(_cloud_call(k) for k in ("status", "enroll", "set", "disconnect", "debug_approve", "debug_revoke"))


ALL_COMMANDS = (ws_status, ws_users, ws_set_enabled, ws_config_set, ws_audit, ws_tokens, ws_token_create, ws_token_revoke, ws_client_save,
                ws_client_remove) + CLOUD_COMMANDS
