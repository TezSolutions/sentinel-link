"""Gateway v2 WebSocket session: HA's own protocol, allowlist v1 + household role, handed in-process to HA.

Built from the S3 prototype (tez_gw_proto). What it adds:
  * Sentinel Link tokens and household members instead of HA tokens and a JSON role map;
  * the five S3 rules (rules.py);
  * filtered subscriptions run on a *child* ActiveConnection whose sender filters per event (R3, R5) or can be
    replaced when a registry changes (R4); the client still sees one connection and its own message ids;
  * audit rows through GatewayState.log.
"""
from __future__ import annotations

import asyncio
import logging
import secrets
from typing import TYPE_CHECKING, Any, Callable

from aiohttp import WSMsgType, web

from homeassistant.components.websocket_api import messages
from homeassistant.components.websocket_api.connection import ActiveConnection, current_connection
from homeassistant.components.websocket_api.http import WebSocketAdapter
from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import area_registry as ar
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.json import json_bytes
from homeassistant.util.json import json_loads

try:  # 2026.11 name; TargetSelectorData is the deprecated alias
    from homeassistant.helpers.target import TargetSelection, async_extract_referenced_entity_ids
except ImportError:  # pragma: no cover
    from homeassistant.helpers.target import TargetSelectorData as TargetSelection  # type: ignore[assignment]
    from homeassistant.helpers.target import async_extract_referenced_entity_ids

from ..api.tokens import is_phone
from . import policy as P
from . import rules as R

if TYPE_CHECKING:
    from . import GatewayState

_LOGGER = logging.getLogger(__name__)
RESUB_DELAY = 0.5      # coalesce a burst of registry updates into one resubscribe
RECHECK_EVERY = 60.0   # the session re-reads the user, their member entry and their Link session this often
PHONE_COMMANDS = frozenset({"mobile_app/push_notification_channel", "mobile_app/push_notification_confirm", "unsubscribe_events", "ping"})
DENIED, HANDLED, PASS = "denied", "handled", "pass"


# ---------------------------------------------------------------- R6 lookups (HA side; the decision is rules.r6_*)
_R6_CACHE = "sentinel_link_gateway_r6"
_R6_CLEAR_ON = ("entity_registry_updated", "device_registry_updated", "area_registry_updated", "automation_reloaded",
                "script_reloaded", "scene_reloaded")


def _r6_cache(hass: HomeAssistant) -> dict[str, tuple[frozenset[str], bool]]:
    """item -> (entities, opaque); cleared when a registry changes or rules/routines/scenes reload."""
    c = hass.data.get(_R6_CACHE)
    if c is None:
        c = hass.data[_R6_CACHE] = {}

        @callback
        def _clear(_ev: Any) -> None:
            c.clear()
        for ev in _R6_CLEAR_ON:
            hass.bus.async_listen(ev, _clear)
    return c


def _r6_refs_of(hass: HomeAssistant, item: str) -> dict[str, Any] | None:
    dom = item.split(".", 1)[0]
    try:
        if dom == "automation":
            from homeassistant.components import automation as a
            ent = hass.data[a.DATA_COMPONENT].get_entity(item) if a.DATA_COMPONENT in hass.data else None
            if ent is None:
                return None
            return {"entities": a.entities_in_automation(hass, item), "devices": a.devices_in_automation(hass, item),
                    "areas": a.areas_in_automation(hass, item), "floors": a.floors_in_automation(hass, item),
                    "labels": a.labels_in_automation(hass, item), "raw": getattr(ent, "raw_config", None)}
        if dom == "script":
            from homeassistant.components import script as s
            comp = hass.data.get(s.DOMAIN)
            ent = comp.get_entity(item) if comp is not None else None
            if ent is None:
                return None
            return {"entities": s.entities_in_script(hass, item), "devices": s.devices_in_script(hass, item),
                    "areas": s.areas_in_script(hass, item), "floors": s.floors_in_script(hass, item),
                    "labels": s.labels_in_script(hass, item), "raw": getattr(ent, "raw_config", None)}
        if dom == "scene":
            from homeassistant.components.homeassistant import scene as sc
            if hass.states.get(item) is None:
                return None
            return {"entities": sc.entities_in_scene(hass, item), "raw": None}
    except Exception:  # noqa: BLE001 - unknown -> fail closed
        _LOGGER.debug("R6 lookup failed for %s", item, exc_info=True)
        return None
    return {"entities": [], "raw": None}


def _r6_device_entities(hass: HomeAssistant, device_id: str) -> list[str]:
    return [e.entity_id for e in er.async_entries_for_device(er.async_get(hass), device_id, include_disabled_entities=True)]


def _r6_area_entities(hass: HomeAssistant, area_id: str) -> list[str]:
    ereg, dreg = er.async_get(hass), dr.async_get(hass)
    out = {e.entity_id for e in er.async_entries_for_area(ereg, area_id)}
    for d in dr.async_entries_for_area(dreg, area_id):
        out |= {e.entity_id for e in er.async_entries_for_device(ereg, d.id) if e.area_id in (None, area_id)}
    return sorted(out)


def r6_refs(hass: HomeAssistant, item: str) -> tuple[frozenset[str], bool]:
    cache = _r6_cache(hass)
    if item not in cache:
        ents, opaque = R.r6_collect(item, lambda i: _r6_refs_of(hass, i), lambda d: _r6_device_entities(hass, d),
                                    lambda a: _r6_area_entities(hass, a), hass.states.async_entity_ids)
        cache[item] = (frozenset(ents), opaque)
    return cache[item]


class Scope:
    """Per-session entity scope cache; cleared when a registry changes."""

    def __init__(self, hass: HomeAssistant, member: P.Member) -> None:
        self.hass = hass
        self.m = member
        self._cache: dict[str, bool] = {}
        self._ents = er.async_get(hass)
        self._devs = dr.async_get(hass)
        self._cams: list[str] | None = None

    def clear(self) -> None:
        self._cache.clear()
        self._cams = None

    def cameras_of(self, entity_id: str) -> tuple[str, ...]:
        """policy.cameras_of from the registries."""
        if self._cams is None:
            self._cams = sorted({e.entity_id for e in self._ents.entities.values() if e.entity_id.startswith("camera.")}
                                | set(self.hass.states.async_entity_ids("camera")))
        ent = self._ents.async_get(entity_id)
        on_device = [e.entity_id for e in er.async_entries_for_device(self._ents, ent.device_id, True)
                     if e.entity_id.startswith("camera.")] if ent is not None and ent.device_id else []
        return P.cameras_of(entity_id, on_device, self._cams)

    def area_of(self, entity_id: str) -> str | None:
        ent = self._ents.async_get(entity_id)
        if ent is None:
            return None
        if ent.area_id:
            return ent.area_id
        if ent.device_id and (dev := self._devs.async_get(ent.device_id)):
            return dev.area_id
        return None

    def ok(self, entity_id: str) -> bool:
        if not self.m.scoped:
            return True
        hit = self._cache.get(entity_id)
        if hit is None:
            hit = P.entity_in_scope(self.m, entity_id, self.area_of(entity_id),
                                    self.cameras_of(entity_id) if self.m.deny_entities else ())
            self._cache[entity_id] = hit
        return hit

    def device_ok(self, device_id: str) -> bool:
        if not self.m.scoped:
            return True
        return any(self.ok(e.entity_id) for e in er.async_entries_for_device(self._ents, device_id, True))

    def allowed_ids(self) -> list[str]:
        return [s.entity_id for s in self.hass.states.async_all() if self.ok(s.entity_id)]


class _Child:
    """One filtered subscription on its own ActiveConnection; messages go through `filt` to the session."""

    def __init__(self, sess: "GatewaySession", mid: int, msg: dict[str, Any], kind: str,
                 filt: Callable[[dict[str, Any]], dict[str, Any] | None] | None) -> None:
        self.sess, self.mid, self.msg, self.kind, self.filt = sess, mid, msg, kind, filt
        self.suppress_result = False
        self.requested: list[str] | None = None
        self.current: list[str] = list(msg.get("entity_ids") or [])
        self.conn = ActiveConnection(sess.logger, sess.hass, self._send, sess.conn.user, None,  # type: ignore[union-attr]
                                     sess.remote)
        current_connection.set(sess.conn)   # ActiveConnection() sets itself as current; keep the real one

    @callback
    def _send(self, raw: bytes | str | dict[str, Any]) -> None:
        if self.filt is None and not self.suppress_result:
            self.sess.send(raw)
            return
        m = raw if isinstance(raw, dict) else json_loads(raw)
        if not isinstance(m, dict):
            self.sess.send(raw)
            return
        if m.get("type") == "result" and self.suppress_result:
            self.suppress_result = False       # R4: the client already has its result for this id
            return
        if self.filt is not None:
            m = self.filt(m)
            if m is None:
                return
        self.sess.send(m)

    def start(self) -> None:
        self.conn.async_handle(self.msg)

    def close(self) -> None:
        self.conn.async_handle_close()


class GatewaySession:
    def __init__(self, gs: "GatewayState", request: web.Request) -> None:
        self.gs = gs
        self.hass: HomeAssistant = gs.hass
        self.request = request
        self.remote = request.remote
        # nginx (host network) reaches the core on loopback and passes the real address in this header only
        self.client_ip = (request.headers.get("X-Sentinel-Client-IP") if request.remote in ("127.0.0.1", "::1") else None) \
            or request.remote
        self.ws = web.WebSocketResponse(heartbeat=30, max_msg_size=4 * 1024 * 1024)
        self.queue: asyncio.Queue[bytes | str | None] = asyncio.Queue()
        self.sid = secrets.token_hex(4)
        self.logger = WebSocketAdapter(_LOGGER, {"connid": f"gw-{self.sid}"})
        self.conn: ActiveConnection | None = None
        self.member: P.Member | None = None
        self.scope: Scope | None = None
        self.user_id: str | None = None
        self.user_name: str | None = None
        self.session_id: str | None = None    # Link refresh session or long-lived token: the device binding
        self.token: dict[str, Any] | None = None
        self.phone = False                    # opened with the Sentinel app's token
        self.outside = True                   # from the internet; read at sign-in
        self.children: dict[int, _Child] = {}
        self._unsubs: list[Callable[[], None]] = []
        self._resub_handle: asyncio.TimerHandle | None = None
        self._closing = False

    # ------------------------------------------------------------------ outbound
    @callback
    def send(self, msg: bytes | str | dict[str, Any]) -> None:
        if isinstance(msg, dict):
            msg = json_bytes(msg)
        self.queue.put_nowait(msg)

    async def _writer(self) -> None:
        send = self.ws._writer.send_frame  # noqa: SLF001  (HA's own writer does the same)
        while (m := await self.queue.get()) is not None:
            batch = [m]
            while not self.queue.empty():
                nxt = self.queue.get_nowait()
                if nxt is None:
                    self.queue.put_nowait(None)
                    break
                batch.append(nxt)
            if self.ws.closed:
                return
            raw = [b if isinstance(b, bytes) else b.encode() for b in batch]
            if len(raw) > 1 and self.conn is not None and self.conn.can_coalesce:
                await send(b"".join((b"[", b",".join(raw), b"]")), opcode=WSMsgType.TEXT)
            else:
                for b in raw:
                    await send(b, opcode=WSMsgType.TEXT)

    @callback
    def close(self, reason: str) -> None:
        if self._closing:
            return
        self._closing = True
        _LOGGER.debug("gateway session %s closing: %s", self.sid, reason)
        self.hass.async_create_task(self.ws.close(code=4004, message=reason.encode()[:120]), "sentinel gw close")

    # ------------------------------------------------------------------ session
    async def run(self) -> web.WebSocketResponse:
        await self.ws.prepare(self.request)
        writer = self.hass.async_create_background_task(self._writer(), f"sentinel gw writer {self.sid}")
        recheck: asyncio.Task[None] | None = None
        try:
            self.send({"type": "auth_required", "ha_version": HA_VERSION})
            if not await self._auth():
                await asyncio.sleep(0.1)
                return self.ws
            self.gs.sessions.add(self)
            recheck = self.hass.async_create_background_task(self._recheck_loop(), f"sentinel gw recheck {self.sid}")
            self._listen_registries()
            async for raw in self.ws:
                if raw.type != WSMsgType.TEXT:
                    break
                try:
                    data = json_loads(raw.data)
                except ValueError:
                    self.send(messages.error_message(None, "invalid_format", "Message incorrectly formatted."))  # type: ignore[arg-type]
                    continue
                for m in data if isinstance(data, list) else [data]:
                    self.handle(m)
        finally:
            self.gs.sessions.discard(self)
            if recheck is not None:
                recheck.cancel()
            for u in self._unsubs:
                u()
            if self._resub_handle is not None:
                self._resub_handle.cancel()
            for c in list(self.children.values()):
                c.close()
            self.children.clear()
            if self.conn is not None:
                self.conn.async_handle_close()
                if self.member is not None and self.member.role in P.AUDIT_ALL_ROLES:
                    self._log("session/close", "ended", kind="session")
            self.queue.put_nowait(None)
            await asyncio.wait([writer], timeout=2)
            if not self.ws.closed:
                await self.ws.close()
        return self.ws

    async def _auth(self) -> bool:
        try:
            raw = await self.ws.receive(timeout=10)
            auth = json_loads(raw.data) if raw.type == WSMsgType.TEXT else None
        except (asyncio.TimeoutError, ValueError, TypeError):
            auth = None
        res = None
        if isinstance(auth, dict) and auth.get("type") == "auth" and isinstance(auth.get("access_token"), str):
            res = await self.gs.api.authenticate(auth["access_token"], self.request)
        member = None
        if res is not None:
            user, rec, _legacy_role = res
            # A token capped to a Link v1 role, or the cloud relay's own token, never opens the gateway.
            if not rec.get("max_role") and "cloud" not in (rec.get("scopes") or []):
                member = self.gs.member_for(user)
        if res is None or member is None:
            self.send({"type": "auth_invalid", "message": "Invalid access token or no gateway role"})
            if res is not None:
                self.gs.log(actor_id=res[0].id, actor=res[0].name, role=None, kind="deny", command="auth",
                            result="no_role", session=self.sid)
            return False
        user, rec, _ = res
        self.member, self.token, self.phone = member, rec, is_phone(rec)
        from ..api.auth import _outside
        self.outside = _outside(self.request)
        self.user_id, self.user_name = user.id, user.name
        self.session_id = rec.get("refresh_id") or rec["id"]
        self.scope = Scope(self.hass, member)
        self.conn = ActiveConnection(self.logger, self.hass, self.send, user, None, self.remote, cancel_ws=self._cancel)
        self.send({"type": "auth_ok", "ha_version": HA_VERSION, "gateway": "sentinel-v2", "role": member.role,
                   "allowlist": self.gs.allowlist.version})
        if member.role in P.AUDIT_ALL_ROLES:
            self._log("session/open", "started", kind="session", detail={"remote": self.client_ip or "",
                                                                         "client": rec.get("client_id") or ""})
        return True

    @callback
    def _cancel(self) -> None:
        self.close("cancelled")

    async def _recheck_loop(self) -> None:
        """Long sessions: the user, their role and their Link session are re-read every minute. A removed or
        disabled user, a revoked session or a changed role ends the socket (the client reconnects). So does "local only"
        for a socket from the internet (TEZ-1060); its reconnect is refused."""
        while True:
            await asyncio.sleep(RECHECK_EVERY)
            user = await self.hass.auth.async_get_user(self.user_id or "")
            alive = self.session_id in self.gs.api.book.tokens or self.session_id in self.gs.api.book.access
            if (user is None or not user.is_active or not alive or self.gs.member_for(user) != self.member
                    or self.gs.api.site_rule_refuses(user, self.token or {}, self.outside)):
                self.close("session ended or role changed")
                return

    # ------------------------------------------------------------------ registries (R4)
    def _listen_registries(self) -> None:
        if not (self.member and self.member.scoped):
            return
        for ev in (er.EVENT_ENTITY_REGISTRY_UPDATED, dr.EVENT_DEVICE_REGISTRY_UPDATED, ar.EVENT_AREA_REGISTRY_UPDATED):
            self._unsubs.append(self.hass.bus.async_listen(ev, self._on_registry))

    @callback
    def _on_registry(self, _event: Any) -> None:
        assert self.scope is not None
        self.scope.clear()
        if self._resub_handle is None:
            self._resub_handle = self.hass.loop.call_later(RESUB_DELAY, self._resubscribe)

    @callback
    def _resubscribe(self) -> None:
        """R4: a scoped subscribe_entities follows its scope. Entities that left are removed on the client
        (compressed "r" event); entities that joined arrive in the new subscription's first message."""
        self._resub_handle = None
        assert self.scope is not None
        allowed = self.scope.allowed_ids()
        for mid, ch in list(self.children.items()):
            if ch.kind != "entities":
                continue
            new = R.scoped_entity_filter(ch.requested, allowed)
            changed, removed = R.resubscribe_diff(ch.current, new)
            if not changed:
                continue
            ch.close()
            if removed:
                self.send(messages.event_message(mid, {"r": removed}))
            msg = {**ch.msg, "entity_ids": new}
            nch = _Child(self, mid, msg, "entities", None)
            nch.requested = ch.requested
            nch.current = new
            nch.suppress_result = True
            self.children[mid] = nch
            nch.conn.async_handle(msg)
            self._log("subscribe_entities", "resubscribed", kind="scope", detail={"n": len(new), "subscription": mid})

    # ------------------------------------------------------------------ audit
    def _log(self, command: str, result: str, kind: str | None = None, detail: dict[str, Any] | None = None) -> None:
        assert self.member is not None
        self.gs.log(actor_id=self.user_id, actor=self.user_name, role=self.member.role,
                    kind=kind or ("agent" if self.member.role == P.AGENT else "support" if self.member.role == P.SUPPORT
                                  else "admin"),
                    command=command, result=result, session=self.sid, detail=detail)

    def _deny(self, mid: Any, t: str, code: str, text: str, detail: dict[str, Any] | None = None) -> None:
        self.gs.metrics["denied"] += 1
        self._log(t, f"denied:{code}", kind="deny", detail=detail)
        self.send(messages.error_message(mid, code, text))

    # ------------------------------------------------------------------ per command
    @callback
    def handle(self, m: Any) -> None:
        conn, member, scope = self.conn, self.member, self.scope
        assert conn is not None and member is not None and scope is not None
        if not isinstance(m, dict) or not isinstance(m.get("type"), str) or type(m.get("id")) is not int:
            conn.async_handle(m)  # HA's own format error
            return
        mid, t = m["id"], m["type"]
        if mid <= conn.last_id:
            conn.async_handle(m)  # HA's own id-reuse error
            return
        if self.phone and t not in PHONE_COMMANDS:       # the app uses this socket for direct alerts only (TEZ-1016)
            self._deny(mid, t, P.UNAUTHORIZED, f"The phone app may not use {t}.")
            conn.last_id = mid
            return
        cls, err = self.gs.allowlist.decide(member, t)
        if err is not None:
            text = ("Command not on the gateway allowlist." if err == P.NOT_ALLOWED
                    else f"Role {member.role} may not use {t}.")
            self._deny(mid, t, err, text)
            conn.last_id = mid
            return
        self.gs.metrics["passed"] += 1
        if t == "unsubscribe_events" and m.get("subscription") in self.children:
            self.children.pop(m["subscription"]).close()
            self.send(messages.result_message(mid))
            conn.last_id = mid
            return
        audited = P.needs_audit(member.role, cls)
        handler = getattr(self, f"_cls_{cls}", None)
        outcome = handler(m, mid, t) if handler is not None else PASS
        if outcome == DENIED:
            conn.last_id = mid
            return
        if audited:
            self._log(t, "passed", detail={"domain": m.get("domain"), "service": m.get("service")}
                      if t == "call_service" else ({"event_type": m.get("event_type")} if t == "subscribe_events" else None))
        if outcome == HANDLED:
            conn.last_id = mid
            return
        conn.async_handle(m)

    # Each _cls_* returns DENIED (refused and logged), HANDLED (answered here or on a child connection) or PASS.
    def _cls_read_states(self, m: dict[str, Any], mid: int, t: str) -> str:
        assert self.member is not None and self.scope is not None
        if not self.member.scoped:
            return PASS
        if t == "get_states":
            states = [s.as_dict_json for s in self.hass.states.async_all() if self.scope.ok(s.entity_id)]
            self.send(messages.construct_result_message(mid, b"[" + b",".join(states) + b"]"))
            return HANDLED
        # subscribe_entities: R2 (never an empty filter) on a child, so R4 can resubscribe it
        req = P.norm_ids(m.get("entity_ids")) if m.get("entity_ids") is not None else None
        if m.get("entity_ids") is not None and req is None:
            self._deny(mid, t, "invalid_format", "entity_ids must be a list of entity ids.")
            return DENIED
        ids = R.scoped_entity_filter(req, self.scope.allowed_ids())
        msg = {**m, "entity_ids": ids}
        ch = _Child(self, mid, msg, "entities", None)
        ch.requested = req
        ch.current = ids
        self.children[mid] = ch
        ch.conn.async_handle(msg)
        return HANDLED

    def _cls_admin_read(self, m: dict[str, Any], mid: int, t: str) -> str:
        gs = self.gs
        key = {"config/auth/list": "id", "person/list": "user_id"}.get(t)
        if key is None or gs.is_support(self.user_id or ""):
            return PASS

        # the hub's own lists of people: without the support account, as in /members (TEZ-1085)
        def others(people: Any) -> list[Any]:
            return [p for p in people or [] if not gs.is_support(p.get(key))]
        ch = _Child(self, mid, dict(m), "once", _result_filter(
            others if t == "config/auth/list" else lambda r: {k: others(v) for k, v in (r or {}).items()}))      # storage and config
        ch.start()
        self.hass.loop.call_later(30, ch.close)
        return HANDLED

    def _cls_read_entities(self, m: dict[str, Any], mid: int, t: str) -> str:
        assert self.member is not None and self.scope is not None
        if not self.member.scoped:
            return PASS
        if m.get("device_ids"):
            self._deny(mid, t, P.UNAUTHORIZED, "Your role must name entities, not devices.")
            return DENIED
        key = "statistic_ids" if t == "recorder/statistics_during_period" else "entity_ids"
        msg = dict(m)
        if R.is_empty_filter(msg.get(key)):
            msg.pop(key)                       # R2: an empty list means "everything" to HA; never forward one
        if key in msg:
            ids = P.norm_ids(msg[key])
            if ids is None:
                self._deny(mid, t, "invalid_format", f"{key} must be a list.")
                return DENIED
            if bad := [e for e in ids if not self.scope.ok(e)]:
                self._deny(mid, t, P.UNAUTHORIZED, "Entity outside your scope.", {"n_bad": len(bad)})
                return DENIED
        elif t != "logbook/event_stream":
            self._deny(mid, t, P.UNAUTHORIZED, "Your role must name the entities it asks for.")
            return DENIED
        ok = self.scope.ok
        if t == "logbook/event_stream":
            filt = _event_filter(lambda ev: R.filter_logbook_event(ev, ok))
        elif t == "history/stream":
            filt = _event_filter(lambda ev: R.filter_history_event(ev, ok))
        else:
            filt = _result_filter(lambda res: R.filter_statistics_result(res, ok))
        ch = _Child(self, mid, msg, "stream", filt)
        if t != "recorder/statistics_during_period":
            self.children[mid] = ch
        ch.start()
        if t == "recorder/statistics_during_period":
            # one-shot command: its child is done once HA has answered (answers are async; close after a tick)
            self.hass.loop.call_later(30, ch.close)
        return HANDLED

    def _cls_read_events(self, m: dict[str, Any], mid: int, t: str) -> str:
        assert self.member is not None and self.scope is not None
        et = m.get("event_type")
        verdict = self.gs.allowlist.event_type_allowed(self.member, et)
        if verdict is None:
            self._deny(mid, t, P.NOT_ALLOWED if not isinstance(et, str) else P.UNAUTHORIZED,
                       "subscribe_events needs a named event type your role may receive.",
                       {"event_type": et if isinstance(et, str) else ""})
            return DENIED
        if verdict == "pass":
            return PASS
        scope = self.scope

        def filt(msg: dict[str, Any]) -> dict[str, Any] | None:
            if msg.get("type") != "event":
                return msg
            ev = msg.get("event") or {}
            data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
            return msg if R.registry_event_visible(str(ev.get("event_type") or et), data, scope.ok, scope.device_ok) else None

        ch = _Child(self, mid, m, "events", filt)
        self.children[mid] = ch
        ch.start()
        return HANDLED

    def _cls_control(self, m: dict[str, Any], mid: int, t: str) -> str:
        err = self._check_call(m)
        if err:
            self._deny(mid, t, err[0], err[1], err[2])
            return DENIED
        return PASS

    def _cls_app_push(self, m: dict[str, Any], mid: int, t: str) -> str:
        dev = self.gs.devices.get(m.get("webhook_id") or "")
        if dev is None or dev.get("session") != self.session_id or dev.get("user_id") != self.user_id:
            self._deny(mid, t, P.UNAUTHORIZED, "Not a device registered by this session.")
            return DENIED
        return PASS

    def _check_call(self, m: dict[str, Any]) -> tuple[str, str, dict[str, Any] | None] | None:
        member, scope = self.member, self.scope
        assert member is not None and scope is not None
        if not member.scoped and member.role != P.AGENT:
            return None
        domain, service = m.get("domain"), m.get("service")
        if not isinstance(domain, str) or not isinstance(service, str):
            return ("invalid_format", "domain and service are required.", None)
        info = {"domain": domain, "service": service}
        target = R.collect_target(m)
        if R.target_is_all(target):
            return (P.UNAUTHORIZED, "Services without a target, or aimed at all entities, need the Owner role.", info)
        if not P.may_call_domain(member, domain, service):
            return (P.UNAUTHORIZED, f"Role {member.role} may not call {domain} services.", info)
        try:
            sel = async_extract_referenced_entity_ids(self.hass, TargetSelection(target), True, primary_entities_only=False)
        except Exception:  # noqa: BLE001 - malformed target: HA would refuse it too
            return ("invalid_format", "Target is not valid.", info)
        ents = R.service_targets(domain, sel.referenced | sel.indirectly_referenced)   # R1
        if not ents:
            return (P.UNAUTHORIZED, "The target resolves to no entity.", info)
        for e in sorted(ents):
            if not scope.ok(e):
                return (P.UNAUTHORIZED, "Target outside your scope.", {**info, "n_targets": len(ents)})
            st = self.hass.states.get(e)
            err = P.may_control(member, e.split(".", 1)[0], st.attributes.get("device_class") if st else None)
            if err:
                text = ("This action needs the owner's confirmation." if err == P.CONFIRM
                        else f"Role {member.role} may not control {e.split('.', 1)[0]}.")
                return (err, text, {**info, "target_domain": e.split(".", 1)[0]})
        if R.r6_applies(domain, service):   # R6: what the script or rule itself acts on
            for item in sorted(R.r6_items(domain, service, ents)):
                refs, opaque = r6_refs(self.hass, item)

                def needs_confirm(e: str) -> bool:
                    st = self.hass.states.get(e)
                    return P.may_control(member, e.split(".", 1)[0],
                                         st.attributes.get("device_class") if st else None) == P.CONFIRM
                verdict = R.r6_verdict(refs, opaque, scope.ok, needs_confirm)
                if verdict == R.R6_CONFIRM:
                    return (P.CONFIRM, "This action needs the owner's confirmation.", {**info, "r6": "confirm"})
                if verdict is not None:
                    return (P.NOT_ALLOWED, "This routine or rule acts on things outside your scope.",
                            {**info, "r6": "opaque" if opaque else "scope"})
        return None


def _event_filter(f: Callable[[dict[str, Any]], dict[str, Any]]) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    def filt(msg: dict[str, Any]) -> dict[str, Any] | None:
        if msg.get("type") == "event" and isinstance(msg.get("event"), dict):
            return {**msg, "event": f(msg["event"])}
        return msg
    return filt


def _result_filter(f: Callable[[Any], Any]) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    def filt(msg: dict[str, Any]) -> dict[str, Any] | None:
        if msg.get("type") == "result" and msg.get("success"):
            return {**msg, "result": f(msg.get("result"))}
        return msg
    return filt
