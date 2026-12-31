"""Gateway v2 HTTP views (TEZ-640 P1-3).

  GET  /api/sentinel_link/v1/gateway/websocket                     HA WebSocket protocol, allowlist v1 + role
  POST /api/sentinel_link/v1/gateway/mobile_app/registrations      HA's own registration, push_url -> notify hook
  POST /api/sentinel_link/v1/gateway/mobile_app/webhook/{id}       HA's own webhook handler, bound to the device; only
                                                                   what the app sends (phone_rules.py, TEZ-1071)
  POST /api/sentinel_link/v1/gateway/push/{hook}                   loopback notify hook (HA's push_url)
  GET  /api/sentinel_link/v1/gateway/status                        owner, support
  GET/PUT/DELETE  .../gateway/members[/{user_id}]                  owner (support: read)
  GET/PATCH       .../gateway/settings                             owner (support: read)
  PUT/DELETE      .../gateway/relay_credential                     owner, support (never returned)
  GET  /api/sentinel_link/v1/gateway/audit                         owner, support
  GET/DELETE      .../gateway/devices[/{webhook_id}]               own devices; owner: all (DELETE also removes
                                                                   the hub's mobile_app registration)
  POST            .../gateway/phones/invites                       owner (TEZ-671: one-time "Add phone" code)
  POST            .../gateway/devices/{webhook_id}/session         same person + the phone's own key (TEZ-898)
"""
from __future__ import annotations

import json
import logging
import time
from http import HTTPStatus
from typing import Any, Callable

from aiohttp import web

from homeassistant.components.http import KEY_HASS, HomeAssistantView
from homeassistant.core import HomeAssistant
from homeassistant.util.aiohttp import MockRequest

from ..api.core import API_DATA, ApiState
from ..api.tokens import is_phone
from ..api.views import PHONE_TOKEN_TEXT
from . import GW_DATA, GatewayState
from . import phone_rules
from . import policy as P
from . import push
from .migrate import phone_linked, phone_service
from .session import GatewaySession

_LOGGER = logging.getLogger(__name__)
GW = "/api/sentinel_link/v1/gateway"
_H = {"Cache-Control": "no-store"}
MOBILE_ROLES = frozenset({P.OWNER, P.ADULT, P.CHILD, P.GUEST})
_APP_DATA_KEYS = ("push_token", "push_url", "push_websocket_channel")
MAX_BODY = 256 * 1024
MAX_PUSH_BODY = 64 * 1024


def _err(status: int, code: str, message: str) -> web.Response:
    return web.json_response({"error": {"code": code, "message": message}}, status=status, headers=_H)


async def _read(request: web.Request, limit: int) -> bytes | None:
    """The whole body, or None when it is larger than `limit`."""
    if request.content_length is not None and request.content_length > limit:
        return None
    buf = bytearray()
    async for chunk in request.content.iter_chunked(16384):
        buf += chunk
        if len(buf) > limit:
            return None
    return bytes(buf)


def _parse(raw: bytes) -> Any:
    """The JSON value of a phone's message. ValueError when it is no JSON, or nested deeper than any real message."""
    try:
        v = json.loads(raw)
    except RecursionError:
        raise ValueError("nested too deep") from None
    if not phone_rules.shallow(v):
        raise ValueError("nested too deep")
    return v


def _write(body: Any) -> bytes | None:
    """A checked message for the hub, or None when a text in it has a broken character: the hub can't save that."""
    try:
        return json.dumps(body, ensure_ascii=False).encode()
    except UnicodeEncodeError:
        return None


def _client_ip(request: web.Request) -> str | None:
    from ..api.auth import _ip
    return _ip(request)


def _json_object(resp: web.StreamResponse) -> bool:
    """True when an HA webhook answer is a non-empty JSON object (HA's "{}" means it ignored the request)."""
    body = getattr(resp, "body", None)
    if not isinstance(body, (bytes, bytearray)):
        return False
    try:
        v = json.loads(body)
    except ValueError:
        return False
    return isinstance(v, dict) and bool(v)


def _gs(hass: HomeAssistant) -> tuple[ApiState, GatewayState] | None:
    st: ApiState | None = hass.data.get(API_DATA)
    gs: GatewayState | None = hass.data.get(GW_DATA)
    if st is None or not st.enabled or gs is None:
        return None
    return st, gs


class _GwBase(HomeAssistantView):
    requires_auth = False       # Sentinel Link tokens, not hub tokens (see api/views.py)
    cors_allowed = False
    phone_ok = False            # may the Sentinel app's own token use this address? (TEZ-1016: only its own paths)

    async def _ctx(self, request: web.Request, roles: frozenset[str] | None = None):
        """(hass, gs, user, member, token record) or an error Response."""
        hass: HomeAssistant = request.app[KEY_HASS]
        g = _gs(hass)
        if g is None:
            return _err(404, "api_disabled", "Sentinel Link API is disabled on this node")
        st, gs = g
        h = request.headers.get("Authorization", "")
        token = h[7:].strip() if h[:7].lower() == "bearer " else None
        auth = await st.authenticate(token, request) if token else None
        if auth is None:
            return _err(401, "unauthorized", "Missing, invalid, expired or revoked Sentinel Link token")
        user, rec, _ = auth
        if not self.phone_ok and is_phone(rec):
            gs.phone_refused(user, rec, self.name)
            return _err(403, "phone_token", PHONE_TOKEN_TEXT)
        member = None if rec.get("max_role") or "cloud" in (rec.get("scopes") or []) else gs.member_for(user)
        if member is None:
            return _err(403, "no_role", "No gateway role is assigned to this user")
        if roles is not None and member.role not in roles:
            gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="deny", command=f"http:{self.name}",
                   result="denied:unauthorized")
            return _err(403, "unauthorized", f"Role {member.role} may not use this endpoint")
        return hass, gs, user, member, rec


# ------------------------------------------------------------------ WebSocket
class GatewayWebSocketView(HomeAssistantView):
    url = f"{GW}/websocket"
    name = "api:sentinel_link:gateway:websocket"
    requires_auth = False

    async def get(self, request: web.Request) -> web.StreamResponse:
        g = _gs(request.app[KEY_HASS])
        if g is None:
            return _err(404, "api_disabled", "Sentinel Link API is disabled on this node")
        return await GatewaySession(g[1], request).run()


# ------------------------------------------------------------------ mobile_app
class _RegRequest(MockRequest):
    """HA's RegistrationsView reads request.json(), request.app[KEY_HASS] and request["hass_user"]."""

    def __init__(self, content: bytes, hass: HomeAssistant, user: Any, remote: str | None) -> None:
        super().__init__(content, mock_source="sentinel_gateway", method="POST", remote=remote)
        self.app = {KEY_HASS: hass}
        self._items = {"hass_user": user}

    def __getitem__(self, k: str) -> Any:
        return self._items[k]

    def get(self, k: str, default: Any = None) -> Any:
        return self._items.get(k, default)


def _hook_url(hass: HomeAssistant, hook: str) -> str:
    port = getattr(hass.http, "server_port", None) or 8123
    return f"http://127.0.0.1:{port}{GW}/push/{hook}"


def _rewrite_app_data(gs: GatewayState, app_data: Any, dev: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """Keep only HA's app_data keys; a relay push_url is checked, remembered and replaced by the device's hook.

    Every registration gets the hook as its push_url, also a phone with no push token yet (no Firebase, or its token
    has not arrived). Without one, HA's notify fails with a KeyError when the local channel misses its confirm, and the
    alert is lost with no trace. With the hook, HA gets a clear "Device has no relay" error and the gateway counts it
    (TEZ-671 step 10, T6)."""
    if app_data is None:
        app_data = {}
    if not isinstance(app_data, dict):
        return None, "app_data must be an object"
    out = {k: app_data[k] for k in _APP_DATA_KEYS if k in app_data}
    if "push_url" in out:
        why = push.relay_url_ok(out["push_url"], gs.settings.get("relay_hosts") or [])
        if why:
            return None, why
        dev["relay_url"] = out["push_url"]
    else:
        dev["relay_url"] = None
    out["push_url"] = _hook_url(gs.hass, dev["hook"])
    out.setdefault("push_token", "")    # HA reads it when it posts to push_url; the hook never sends it on
    return out, None


def _free_name(hass: HomeAssistant, gs: GatewayState, user_id: str, name: Any, own: Callable[[Any], bool]) -> Any:
    """The phone's name, changed when another phone on the hub has its alert service, or when a phone of another person had it:
    an automation may still alert that name. `own` tells this phone's registration from the others. The caller holds
    gs.phone_lock until the hub has taken the name."""
    name = phone_rules.as_text(name)
    if not isinstance(name, str):
        return name                     # HA refuses it
    taken = {phone_service(str(e.data.get("device_name") or "")) for e in hass.config_entries.async_entries("mobile_app") if not own(e.data)}
    return phone_rules.free_name(name, taken | phone_rules.held_by_other(gs.phone_names, user_id), phone_service)


def _own_entry(user_id: str, app_id: Any, device_id: Any) -> Callable[[Any], bool]:
    """Is this hub registration the same app on the same phone of the same person? Then a new registration replaces it."""
    return lambda d: device_id is not None and (d.get("user_id"), d.get("app_id"), d.get("device_id")) == (user_id, app_id, device_id)


def _foreign_id(hass: HomeAssistant, gs: GatewayState, user_id: str, app_id: Any, device_id: Any, own: Callable[[Any], bool]) -> bool:
    """Does another registration use this device id? The hub would replace it (same app), or share its device and its
    home/away tracker (another app). Or did a phone of another person use it? The hub would give this phone that one's device,
    which an automation may still alert."""
    return gs.phone_ids.get(phone_rules.id_key(device_id), user_id) != user_id or any(not own(e.data) and (e.unique_id == f"{app_id}-{device_id}" or str(e.data.get("device_id")) == device_id)
               for e in hass.config_entries.async_entries("mobile_app"))


class RegistrationsView(_GwBase):
    url = f"{GW}/mobile_app/registrations"
    name = "api:sentinel_link:gateway:mobile_app:registrations"
    phone_ok = True

    async def post(self, request: web.Request) -> web.Response:
        c = await self._ctx(request, MOBILE_ROLES)
        if isinstance(c, web.Response):
            return c
        hass, gs, user, member, rec = c
        if not _phones.may_register(gs.api.book, rec):
            gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="deny", command="mobile_app/register",
                   result="denied:setup_code_required")
            await gs.history("phone_refused", user.id, None, ip=_client_ip(request))
            return _err(403, "setup_code_required", "Connect a new phone with the code from People, Add phone")
        if "mobile_app" not in hass.config.components:
            return _err(503, "mobile_app_not_loaded", "mobile_app is not loaded on this node")
        raw = await _read(request, MAX_BODY)
        if raw is None:
            return _err(413, "too_large", "Body too large")
        try:
            body = _parse(raw or b"null")
        except ValueError:
            return _err(400, "invalid_body", "Body must be JSON")
        if not isinstance(body, dict):
            return _err(400, "invalid_body", "Body must be an object")
        dev: dict[str, Any] = {"user_id": user.id, "session": rec.get("refresh_id") or rec["id"],
                               "hook": push.new_hook_id(), "created": time.time(), "relay_url": None}
        app_data, why = _rewrite_app_data(gs, body.get("app_data"), dev)
        if why:
            return _err(400, "push_url_refused", why)
        body = {**body, "app_data": app_data,
                # HA's own webhook encryption is not used through the gateway: TLS protects the hop, and the
                # gateway must read update_registration to keep push_url on the notify hook.
                "supports_encryption": False}
        app_id, device_id = phone_rules.as_text(body.get("app_id")), phone_rules.as_text(body.get("device_id"))
        own = _own_entry(user.id, app_id, device_id)
        from homeassistant.components.mobile_app.http_api import RegistrationsView as HaRegistrationsView
        async with gs.phone_lock:
            if isinstance(device_id, str) and (not device_id.strip() or _foreign_id(hass, gs, user.id, app_id, device_id, own)):
                del body["device_id"]       # the hub makes a new one, and the other phone stays
            if "device_name" in body:
                body["device_name"] = _free_name(hass, gs, user.id, body["device_name"], own)
            out_body = _write(body)
            if out_body is None:
                return _err(400, "invalid_body", "A text in the body is not valid")
            resp = await HaRegistrationsView().post(_RegRequest(out_body, hass, user, request.remote))
        if resp.status != HTTPStatus.CREATED:
            return resp
        out = json.loads(resp.body)
        wid = out["webhook_id"]
        seal_on = bool(gs.settings.get("push_seal", True))
        key = push.new_key() if seal_on else None
        dev.update(name=str(body.get("device_name") or "")[:60], key=push.b64u(key) if key else None)
        gs.devices[wid] = dev
        gs.hooks[dev["hook"]] = wid
        gs.save()
        gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="admin", command="mobile_app/register",
               result="ok", detail={"webhook": wid[:8], "sealed": seal_on})
        await gs.history("phone_added", user.id, dev["name"], ip=_client_ip(request))
        out["sentinel_push_sealed"] = seal_on
        if key:
            out["sentinel_push_key"] = push.b64u(key)     # shown once, to the registering app only
        out["sentinel_webhook_url"] = f"{GW}/mobile_app/webhook/{wid}"
        return web.json_response(out, status=201, headers=_H)


class WebhookProxyView(_GwBase):
    url = f"{GW}/mobile_app/webhook/{{webhook_id}}"
    name = "api:sentinel_link:gateway:mobile_app:webhook"
    phone_ok = True

    async def post(self, request: web.Request, webhook_id: str) -> web.Response:
        c = await self._ctx(request)
        if isinstance(c, web.Response):
            return c
        hass, gs, user, member, rec = c
        dev = gs.devices.get(webhook_id)
        session = rec.get("refresh_id") or rec["id"]
        # Not this session's device: answer exactly like an unknown webhook, so ids can't be probed (S4).
        if dev is None or dev.get("user_id") != user.id or dev.get("session") != session:
            gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="deny", command="mobile_app/webhook",
                   result="denied:not_bound", detail={"webhook": webhook_id[:8]})
            return _err(404, "not_found", "Not found")
        raw = await _read(request, MAX_BODY)
        if raw is None:
            return _err(413, "too_large", "Webhook body too large")
        try:
            body = _parse(raw)
        except ValueError:
            return _err(400, "invalid_body", "Body must be JSON")
        if not isinstance(body, dict):
            return _err(400, "invalid_body", "Body must be an object")
        typ = body.get("type")
        if body.get("encrypted") or typ in ("enable_encryption",):
            return _err(400, "encryption_not_supported",
                        "HA webhook encryption is not used through the gateway (TLS protects this hop)")
        data, why = phone_rules.check(typ, body.get("data"), member.role, dev.get("alerts") or [])
        if why:
            gs.metrics["denied"] += 1
            event = body["data"].get("event_type") if typ == "fire_event" and isinstance(body.get("data"), dict) else None
            gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="deny", command="mobile_app/webhook",
                   result="denied:not_allowed", detail={"webhook": webhook_id[:8], "reason": f"{why}:{str(typ)[:40]}",
                                                        **({"event_type": event[:60]} if isinstance(event, str) else {})})
            return _err(403, "not_allowed", "No alert on this phone has this button" if why == "button"
                        else "The phone app may not send this")
        # HA gets only what was checked, written again: no other fields, nothing that HA would read in another way.
        body = {"type": typ, **({"data": data} if data is not None else {})}
        if typ == "update_registration":
            async with gs.phone_lock:
                return await self._update_registration(request, hass, gs, dev, webhook_id, body)
        resp = await self._to_hub(request, hass, webhook_id, body)
        if typ == "get_config" and resp.status == HTTPStatus.OK and _json_object(resp):
            cfg = json.loads(resp.body)
            if member.role not in phone_rules.LOCATION_ROLES:       # no home/away for them, so no need to know where the home is
                for k in ("latitude", "longitude", "elevation"):
                    cfg.pop(k, None)
            # The app offers home/away only when the hub has linked this phone to the person who uses it.
            return web.json_response({**cfg, "sentinel_person_linked": phone_linked(hass, webhook_id, user.id)}, headers=_H)
        return resp

    @staticmethod
    async def _to_hub(request: web.Request, hass: HomeAssistant, webhook_id: str, body: dict[str, Any]) -> web.Response:
        raw = _write(body)
        if raw is None:
            return _err(400, "invalid_body", "A text in the body is not valid")
        from homeassistant.components import webhook as ha_webhook
        return await ha_webhook.async_handle_webhook(
            hass, webhook_id, MockRequest(raw, mock_source="sentinel_gateway", method="POST", remote=request.remote))

    async def _update_registration(self, request: web.Request, hass: HomeAssistant, gs: GatewayState, dev: dict[str, Any],
                                   webhook_id: str, body: dict[str, Any]) -> web.Response:
        """Under gs.phone_lock: nobody else can take the name between the check and the hub's answer."""
        data = body.get("data")
        if isinstance(data, dict) and "device_name" in data:
            body = {**body, "data": {**data, "device_name": _free_name(hass, gs, dev["user_id"], data["device_name"], lambda d: d.get("webhook_id") == webhook_id)}}
        pending: dict[str, Any] | None = None
        if isinstance(body.get("data"), dict) and "app_data" in body["data"]:
            pending = dict(dev)
            app_data, why = _rewrite_app_data(gs, body["data"]["app_data"], pending)
            if why:
                return _err(400, "push_url_refused", why)
            body = {**body, "data": {**body["data"], "app_data": app_data}}
        resp = await self._to_hub(request, hass, webhook_id, body)
        # HA answers an update_registration that fails its schema with 200 "{}" and keeps the old registration, so
        # the relay URL changes only once HA has taken the update (its answer is the registration, never "{}").
        if resp.status != HTTPStatus.OK or not _json_object(resp):
            return resp
        if pending is not None and pending["relay_url"] != dev.get("relay_url"):
            dev["relay_url"] = pending["relay_url"]
            gs.save()
        name = str((body.get("data") or {}).get("device_name") or "")[:60]
        if name and name != dev.get("name"):        # renamed in the app: the list of phones shows the new name
            dev["name"] = name
            gs.save()
        out = json.loads(resp.body)
        if isinstance(out.get("app_data"), dict):
            out["app_data"].pop("push_url", None)       # the phone's own notify hook: whoever knows it can send that phone buttons
        return web.json_response(out, headers=_H)


class PushHookView(HomeAssistantView):
    """HA's mobile_app posts here (the rewritten push_url). Answers at once; the relay POST is queued.

    The guard is the hook id itself (192 random bits, one per device, never shown to the app). nginx never routes
    this path (TEZ-671 nginx rule); the loopback check only matters where nothing proxies to the core."""

    url = f"{GW}/push/{{hook}}"
    name = "api:sentinel_link:gateway:push"
    requires_auth = False
    cors_allowed = False

    async def post(self, request: web.Request, hook: str) -> web.Response:
        hass: HomeAssistant = request.app[KEY_HASS]
        gs: GatewayState | None = hass.data.get(GW_DATA)
        wid = gs.hooks.get(hook) if gs is not None else None
        dev = gs.devices.get(wid) if gs is not None and wid else None
        if gs is None or dev is None or request.remote not in ("127.0.0.1", "::1"):
            return web.json_response({"message": "Not found"}, status=404)
        gs.metrics["push_in"] += 1
        raw = await _read(request, MAX_PUSH_BODY)
        try:
            ha_body = json.loads(raw) if raw is not None else None
        except ValueError:
            ha_body = None
        if not isinstance(ha_body, dict):
            return web.json_response({"message": "Invalid notification"}, status=400)
        if ha_body.get("message") == phone_rules.CLEAR:       # withdrawn, also when that can't reach the phone: its buttons end now
            gs.alert_sent(wid, ha_body)
        if not await gs.push_allowed(wid, dev):
            # Taken and dropped, not refused: an error here would stop the hub's automation before it alerts the others.
            return web.json_response({}, status=201)
        if not dev.get("relay_url"):
            gs.metrics["push_dropped"] += 1
            gs.log(actor_id=dev.get("user_id"), actor=None, role=None, kind="push", command="notify/relay",
                   result="no_relay", detail={"webhook": wid[:8]})
            return web.json_response({"message": "This phone has no remote alert path. It gets alerts only while "
                                                 "it is connected to the hub"}, status=400)
        if not gs.relay_credential:
            gs.metrics["push_dropped"] += 1
            return web.json_response({"message": "This node has no push relay credential yet"}, status=503)
        key = push.b64u_dec(dev["key"]) if dev.get("key") else None
        body, sealed = push.build_relay_body(ha_body, wid, key, bool(gs.settings.get("push_seal", True)) and key is not None)
        if len(body) > push.FCM_DATA_LIMIT:
            gs.metrics["push_dropped"] += 1
            gs.log(actor_id=dev.get("user_id"), actor=None, role=None, kind="push", command="notify/relay",
                   result="too_large", detail={"webhook": wid[:8], "bytes": len(body), "sealed": sealed})
            return web.json_response({"message": "Notification too large for push (about 2.9 KB of text when sealed)"},
                                     status=413)
        try:
            gs.push_queue.put_nowait((wid, body, sealed, time.monotonic()))
        except Exception:  # noqa: BLE001 - QueueFull
            gs.metrics["push_dropped"] += 1
            return web.json_response({"message": "Push queue full"}, status=429)
        gs.alert_sent(wid, ha_body)
        return web.json_response({}, status=201)


# ------------------------------------------------------------------ owner / support administration
_ADMIN = frozenset({P.OWNER, P.SUPPORT})
_OWNER = frozenset({P.OWNER})


class StatusView(_GwBase):
    url = f"{GW}/status"
    name = "api:sentinel_link:gateway:status"

    async def get(self, request: web.Request) -> web.Response:
        c = await self._ctx(request, _ADMIN)
        if isinstance(c, web.Response):
            return c
        return web.json_response(c[1].status(), headers=_H)


class MembersView(_GwBase):
    url = f"{GW}/members"
    name = "api:sentinel_link:gateway:members"

    async def get(self, request: web.Request) -> web.Response:
        c = await self._ctx(request, _ADMIN)
        if isinstance(c, web.Response):
            return c
        hass, gs, user, *_ = c
        users = {u.id: u for u in await hass.auth.async_get_users() if not u.system_generated
                 and (gs.is_support(user.id) or not gs.is_support(u.id))}       # the support account is not listed for the customer
        rows = []
        for uid, u in users.items():
            m = gs.member_for(u)
            rows.append({"user_id": uid, "name": u.name, "explicit": uid in gs.members,
                         "member": m.to_dict() if m else None})
        return web.json_response({"members": rows, "roles": list(P.ROLES)}, headers=_H)


class MemberView(_GwBase):
    url = f"{GW}/members/{{user_id}}"
    name = "api:sentinel_link:gateway:member"

    def _refused(self, gs: GatewayState, user: Any, member: P.Member, user_id: str, target: Any) -> web.Response | None:
        why = P.member_change_error(target, user, support=gs.is_support(user_id))
        if why is None:
            return None
        gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="deny", command=f"http:{self.name}", result="denied:unauthorized")
        return _err(403, "unauthorized", why)

    async def put(self, request: web.Request, user_id: str) -> web.Response:
        c = await self._ctx(request, _OWNER)
        if isinstance(c, web.Response):
            return c
        hass, gs, user, member, _ = c
        target = await hass.auth.async_get_user(user_id)
        if target is None or target.system_generated:
            return _err(404, "not_found", "No such user")
        if (why := self._refused(gs, user, member, user_id, target)) is not None:
            return why
        try:
            body = await request.json()
        except ValueError:
            return _err(400, "invalid_body", "Body must be JSON")
        errs = P.validate_member(body)
        if errs:
            return _err(400, "validation_failed", "; ".join(errs))
        if user_id == user.id and body.get("role") != P.OWNER:
            return _err(409, "self_demotion", "Owners cannot change their own role here")
        gs.set_member(user_id, body)
        gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="admin", command="gateway/member/set",
               result="ok", detail={"reason": body.get("role")})
        return web.json_response(gs.members[user_id], headers=_H)

    async def delete(self, request: web.Request, user_id: str) -> web.Response:
        c = await self._ctx(request, _OWNER)
        if isinstance(c, web.Response):
            return c
        hass, gs, user, member, _ = c
        if user_id == user.id:
            return _err(409, "self_demotion", "Owners cannot remove their own role here")
        if (why := self._refused(gs, user, member, user_id, await hass.auth.async_get_user(user_id))) is not None:
            return why
        gs.set_member(user_id, None)
        gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="admin", command="gateway/member/remove",
               result="ok")
        return web.json_response({}, headers=_H)


class SettingsView(_GwBase):
    url = f"{GW}/settings"
    name = "api:sentinel_link:gateway:settings"

    async def get(self, request: web.Request) -> web.Response:
        c = await self._ctx(request, _ADMIN)
        if isinstance(c, web.Response):
            return c
        return web.json_response(c[1].settings, headers=_H)

    async def patch(self, request: web.Request) -> web.Response:
        c = await self._ctx(request, _OWNER)
        if isinstance(c, web.Response):
            return c
        _hass, gs, user, member, _ = c
        try:
            body = await request.json()
        except ValueError:
            return _err(400, "invalid_body", "Body must be JSON")
        if not isinstance(body, dict):
            return _err(400, "invalid_body", "Body must be an object")
        errs = gs.update_settings(body)
        if errs:
            return _err(400, "validation_failed", "; ".join(errs))
        for k in sorted(body):
            gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="admin", command=f"gateway/settings/{k}",
                   result="ok", detail={"reason": str(body[k])[:60]})
        return web.json_response(gs.settings, headers=_H)


class RelayCredentialView(_GwBase):
    url = f"{GW}/relay_credential"
    name = "api:sentinel_link:gateway:relay_credential"

    async def put(self, request: web.Request) -> web.Response:
        c = await self._ctx(request, _ADMIN)
        if isinstance(c, web.Response):
            return c
        _hass, gs, user, member, _ = c
        try:
            body = await request.json()
        except ValueError:
            return _err(400, "invalid_body", "Body must be JSON")
        value = body.get("credential") if isinstance(body, dict) else None
        if not push.credential_ok(value):
            return _err(400, "validation_failed", "credential must be the full '<node id>.<secret>' value")
        await gs.set_credential(value)
        gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="admin", command="gateway/relay_credential/set",
               result="ok")
        return web.json_response({"relay_credential": True}, headers=_H)

    async def delete(self, request: web.Request) -> web.Response:
        c = await self._ctx(request, _ADMIN)
        if isinstance(c, web.Response):
            return c
        _hass, gs, user, member, _ = c
        await gs.set_credential(None)
        gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="admin",
               command="gateway/relay_credential/remove", result="ok")
        return web.json_response({"relay_credential": False}, headers=_H)


class AuditView(_GwBase):
    url = f"{GW}/audit"
    name = "api:sentinel_link:gateway:audit"

    async def get(self, request: web.Request) -> web.Response:
        c = await self._ctx(request, _ADMIN)
        if isinstance(c, web.Response):
            return c
        hass, gs, *_ = c
        try:
            limit = max(1, min(1000, int(request.query.get("limit", "200"))))
        except ValueError:
            limit = 200
        gs.flush_audit()
        rows = await hass.async_add_executor_job(gs.audit.read, limit, request.query.get("kind") or None,
                                                 request.query.get("actor_id") or None)
        return web.json_response({"rows": rows}, headers=_H)


class DevicesView(_GwBase):
    url = f"{GW}/devices"
    name = "api:sentinel_link:gateway:devices"

    async def get(self, request: web.Request) -> web.Response:
        c = await self._ctx(request)
        if isinstance(c, web.Response):
            return c
        _hass, gs, user, member, _ = c
        rows = [{"webhook_id": wid, "user_id": d["user_id"], "name": d.get("name"), "created": d.get("created"),
                 "relay": bool(d.get("relay_url")), "sealed": bool(d.get("key"))}
                for wid, d in gs.devices.items() if member.role == P.OWNER or d["user_id"] == user.id]
        return web.json_response({"devices": rows}, headers=_H)


class DeviceView(_GwBase):
    url = f"{GW}/devices/{{webhook_id}}"
    name = "api:sentinel_link:gateway:device"
    phone_ok = True

    async def delete(self, request: web.Request, webhook_id: str) -> web.Response:
        """Remove a phone: the gateway binding and the hub's registration (webhook, push hook, sensors) go at once."""
        c = await self._ctx(request)
        if isinstance(c, web.Response):
            return c
        _hass, gs, user, member, rec = c
        d = gs.devices.get(webhook_id)
        if d is None or (member.role != P.OWNER and d["user_id"] != user.id):
            return _err(404, "not_found", "Not found")
        if is_phone(rec) and d.get("session") != rec.get("refresh_id"):     # a phone removes itself, never another phone
            gs.phone_refused(user, rec, self.name)
            return _err(404, "not_found", "Not found")
        out = await gs.remove_phone(webhook_id, user)
        if out is None:                              # somebody else removed it in the same moment
            return _err(404, "not_found", "Not found")
        return web.json_response(out, headers=_H)


class DeviceSessionView(_GwBase):
    """Tie a phone the hub already knows to the session it just signed in with (TEZ-898).

    A phone is bound to the session that registered it. When that session ends (Google unlinked, tokens revoked) the
    person signs in again and gets a new one, which the webhook would refuse as unknown. Two things are needed: the same
    person, and the phone's own push key (``phones.session_proof``). Another phone of the same person can't take it over."""

    url = f"{GW}/devices/{{webhook_id}}/session"
    name = "api:sentinel_link:gateway:device:session"
    phone_ok = True

    async def post(self, request: web.Request, webhook_id: str) -> web.Response:
        c = await self._ctx(request, MOBILE_ROLES)
        if isinstance(c, web.Response):
            return c
        _hass, gs, user, member, rec = c
        raw = await _read(request, 4096)
        try:
            body = json.loads(raw or b"")
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return _err(400, "invalid_body", "Body must be {\"proof\": \"...\"}")

        def deny(status: int, code: str, message: str) -> web.Response:
            gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="deny", command="gateway/device/session",
                   result=f"denied:{code}", detail={"webhook": webhook_id[:8]})
            return _err(status, code, message)

        dev = gs.devices.get(webhook_id)
        if dev is None:
            return deny(404, "not_found", "Not found")
        if dev.get("user_id") != user.id:
            return deny(409, "other_person", "This phone is connected for another person")
        if not dev.get("key"):      # registered while sealing was off: nothing to prove it with
            return deny(409, "setup_code_required", "Connect this phone again with the code from People, Add phone")
        token = request.headers.get("Authorization", "")[7:].strip()
        if not _phones.session_proof_ok(dev["key"], token, body.get("proof")):
            return deny(403, "proof_failed", "This is not the phone that was connected")
        old, new = dev.get("session"), rec.get("refresh_id") or rec["id"]
        if old != new:
            dev["session"] = new
            gs.save()
            st, prev = gs.api, gs.api.book.tokens.get(old or "")
            if prev is not None and prev.get("kind") == "refresh":      # one phone, one session
                st.close_tokens(st.book.revoke(old))
                st.persist()
        gs.log(actor_id=user.id, actor=user.name, role=member.role, kind="admin", command="gateway/device/session",
               result="ok", detail={"webhook": webhook_id[:8]})
        return web.json_response({"ok": True}, headers=_H)


async def _remove_registration(hass: HomeAssistant, webhook_id: str) -> bool:
    """Delete the hub's mobile_app config entry for this webhook. False when there was none (already gone)."""
    for entry in hass.config_entries.async_entries("mobile_app"):
        if entry.data.get("webhook_id") == webhook_id:
            await hass.config_entries.async_remove(entry.entry_id)
            return True
    return False


from . import migrate as _migrate  # noqa: E402 - builds its view on _GwBase above
from . import phones as _phones  # noqa: E402 - phones builds its view on _GwBase above

GATEWAY_VIEWS = (GatewayWebSocketView, RegistrationsView, WebhookProxyView, PushHookView, StatusView, MembersView,
                 MemberView, SettingsView, RelayCredentialView, AuditView, DevicesView, DeviceView, DeviceSessionView, *_phones._views(),
                 *_migrate._views())
