"""Runtime state + helpers shared by the REST, realtime and management layers."""
from __future__ import annotations

import logging
import time
from collections import deque
from datetime import timedelta
from typing import Any, Callable

from homeassistant.const import EVENT_STATE_CHANGED
from homeassistant.core import Event, HomeAssistant, State, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.storage import Store

from . import commands as cmds
from . import netaddr
from . import rbac
from . import tokens as tok
from .support import reset_support_accounts

_LOGGER = logging.getLogger(__name__)

API_VERSION = "1"
API_DATA = "sentinel_link_api"
STORE_KEY = "sentinel_link_api"
HUB_DOMAIN = "hub_mgmt"
AUDIT_MAX = 200
MAX_STREAMS_PER_USER = 5

# Attributes that carry per-session secrets/tokens and must never leave HA.
_STRIP_ATTRS = ("access_token", "entity_picture", "entity_picture_local")
_REDACT_DATA = ("code",)
SUPPORT_NAME = "Tez Solutions support"        # how everybody else sees the support account


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


class ApiState:
    """Everything the API needs at request time."""

    def __init__(self, hass: HomeAssistant, entry_id: str, enabled: bool, node_id: str, version: str) -> None:
        self.hass = hass
        self.entry_id = entry_id
        self.enabled = enabled
        self.node_id = node_id
        self.version = version
        self.store: Store = Store(hass, 1, STORE_KEY)
        self.exposure: dict[str, Any] = rbac.default_exposure()
        self.custom_roles: dict[str, dict[str, Any]] = {}
        self.group_roles: dict[str, str] = {}
        self.default_role: str | None = None
        self.support_reset: set[str] = set()      # support accounts whose old sign-ins were ended (support.py)
        self.audit: deque[dict[str, Any]] = deque(maxlen=AUDIT_MAX)
        # who gets state events: id -> user, send, filters
        self.subscribers: dict[int, dict[str, Any]] = {}
        # every signed-in live connection (Link WebSocket, subscribed or not, and /events), so it can be ended: id -> user_id, rec, outside, close
        self.connections: dict[int, dict[str, Any]] = {}
        self._next_sub = 1
        self._unsub_bus: Callable[[], None] | None = None
        self.skip_reload = False  # set when an option change must not reload the entry
        self.book = tok.TokenBook()          # OAuth apps, long-lived tokens, sessions
        self.throttle = tok.Throttle()        # sign-in failure lockout
        self.pending: dict[str, dict[str, Any]] = {}   # second-factor tickets (memory only)
        self._unsub_sweep: Callable[[], None] | None = None
        self.token_listeners: list[Callable[[list[str]], None]] = []   # gateway v2: revoked sessions end its sockets
        from .cloud import CloudChannel
        self.cloud = CloudChannel(self)       # optional pairing with a cloud platform (outbound channel)

    # ------------------------------------------------------------------ life
    async def async_load(self) -> None:
        data = await self.store.async_load() or {}
        self.exposure = {**rbac.default_exposure(), **(data.get("exposure") or {})}
        self.custom_roles = dict(data.get("roles") or {})
        self.group_roles = dict(data.get("group_roles") or {})
        self.default_role = data.get("default_role") or None
        self.support_reset = set(data.get("support_reset") or [])
        for item in data.get("audit") or []:
            self.audit.append(item)
        self.book.load(data.get("auth"))
        self.cloud.load(data.get("cloud"))

    @callback
    def async_start(self) -> None:
        self._unsub_bus = self.hass.bus.async_listen(EVENT_STATE_CHANGED, self._on_state_changed)
        self._unsub_sweep = async_track_time_interval(self.hass, self._sweep, timedelta(seconds=60))
        self._unsub_users = self.hass.bus.async_listen("hub_mgmt_user_changed", self._on_user_changed)
        self._unsub_logins = self.hass.bus.async_listen("hub_mgmt_login", self._on_login)
        self.cloud.start()

    @callback
    def async_stop(self) -> None:
        self.cloud.stop()
        if getattr(self, "_unsub_logins", None):
            self._unsub_logins()
            self._unsub_logins = None
        if self._unsub_bus:
            self._unsub_bus()
            self._unsub_bus = None
        if self._unsub_sweep:
            self._unsub_sweep()
            self._unsub_sweep = None
        if getattr(self, "_unsub_users", None):
            self._unsub_users()
            self._unsub_users = None
        self.end_connections()
        self.subscribers.clear()

    @callback
    def _schedule_save(self) -> None:
        self.store.async_delay_save(self._data_to_save, 5)

    async def save_now(self) -> None:
        """For changes that must survive a restart in the next seconds, such as a removed phone."""
        self.book.dirty = False
        await self.store.async_save(self._data_to_save())

    def _data_to_save(self) -> dict[str, Any]:
        return {
            "exposure": self.exposure,
            "roles": self.custom_roles,
            "group_roles": self.group_roles,
            "default_role": self.default_role,
            "support_reset": sorted(self.support_reset),
            "audit": list(self.audit),
            "auth": self.book.to_dict(),
            "cloud": self.cloud.to_dict(),
        }

    # ------------------------------------------------------------------ rbac
    def hub_roles(self) -> dict[str, str]:
        hub = self.hass.data.get(HUB_DOMAIN)
        if isinstance(hub, dict):
            roles = hub.get("user_roles")
            if isinstance(roles, dict):
                return dict(roles)
        return {}

    def rbac(self) -> rbac.RbacConfig:
        return rbac.RbacConfig(
            exposure=self.exposure,
            roles=self.custom_roles,
            user_roles=self.hub_roles(),
            group_roles=self.group_roles,
            default_role=self.default_role,
        )

    def role_for(self, user: Any, cap: str | None = None) -> str | None:
        """Current role of a hub user (read live), optionally lowered by a token's cap."""
        is_admin = bool(getattr(user, "is_admin", False) or getattr(user, "is_owner", False))
        role = self.rbac().resolve_role(user.id, is_admin, getattr(user, "group_ids", ()) or ())
        return tok.effective_role(role, cap)

    def may_hold_tokens(self, user: Any) -> bool:
        """A Link token may be issued to a user with a Link v1 role or a gateway v2 household role."""
        if self.role_for(user) is not None:
            return True
        gs = self.hass.data.get("sentinel_link_gateway")
        return gs is not None and gs.member_for(user) is not None

    def manages_people(self, user: Any) -> bool:
        """On top of the admin role: may this person touch OTHER people's sign-in links and tokens? The hub's own rule for managing users
        (hub_mgmt, TEZ-1039), so an administrator with household limits is refused here as in /users."""
        api = (self.hass.data.get("hub_mgmt") or {}).get("user_api")
        if hasattr(api, "may_manage"):
            return api.may_manage(user)
        gs = self.hass.data.get("sentinel_link_gateway")      # a hub without (or with an older) hub_mgmt
        if gs is None or getattr(user, "is_owner", False):
            return True
        m = gs.member_for(user)
        return m is not None and m.manages_people

    # ------------------------------------------------------------------ whose account it is (TEZ-1085)
    def support_ids(self) -> set[str]:
        """The Tez Solutions support accounts: named in the node's own configuration only."""
        return set((self.hass.data.get(HUB_DOMAIN) or {}).get("superadmins", ()))

    def is_support(self, user_id: str | None) -> bool:
        return user_id in self.support_ids()

    def hides(self, viewer: Any, user_id: str | None) -> bool:
        """The support account is not shown, or found, for anyone but support."""
        return self.is_support(user_id) and not self.is_support(viewer.id)

    def shown_name(self, user_id: str | None, name: str | None) -> str | None:
        """The name to write where the customer reads it."""
        return SUPPORT_NAME if self.is_support(user_id) else name

    def account_refusal(self, caller: Any, target: Any) -> tuple[int, str, str] | None:
        """Why `caller` may not change how `target` signs in (links, access keys), as (HTTP status, code, text), or None. manages_people is
        about the caller only; this is the hub's rule about the target, as in the portal: an administrator's sign-in belongs to that person."""
        if target.id == caller.id:
            return None
        if self.hides(caller, target.id):
            return 404, "not_found", "No such person"
        api = (self.hass.data.get(HUB_DOMAIN) or {}).get("user_api")
        if hasattr(api, "manages_account"):
            ok = api.manages_account(caller, target)
        else:                                                 # a hub without (or with an older) hub_mgmt
            ok = self.manages_people(caller) and not (target.is_admin or target.is_owner)
        return None if ok else (403, "forbidden", "You cannot manage this account")

    def made_by_support(self, user_id: str, maker: str | None) -> bool:
        """A link or access key of the support account counts only when support made it; one that an administrator added before TEZ-1085 is
        worth nothing. For everybody else always true."""
        return not self.is_support(user_id) or self.is_support(maker)

    def token_rows(self, viewer: Any, users: list[Any], user_id: str | None = None) -> list[dict[str, Any]]:
        names = {u.id: u.name for u in users}
        rows = self.book.list(user_id)
        for r in rows:
            hide = self.hides(viewer, r["user_id"])
            r["user"] = SUPPORT_NAME if hide else names.get(r["user_id"])
            if hide:
                r["user_id"] = None
        return rows

    def audit_rows(self, viewer: Any, users: list[Any], limit: int) -> list[dict[str, Any]]:
        """The newest log entries as `viewer` may see them: without the support account's name and id. Hidden when read, so old entries too."""
        rows, ids = list(self.audit)[:limit], self.support_ids()
        if not ids or self.is_support(viewer.id):
            return rows
        names = {u.name for u in users if u.id in ids}
        logins = {str(c.data.get("username")).casefold() for u in users if u.id in ids for c in u.credentials if c.auth_provider_type == "homeassistant"}

        def mask(v: Any) -> Any:
            if isinstance(v, dict):
                return {k: mask(x) for k, x in v.items()}
            if isinstance(v, list):
                return [mask(x) for x in v]
            if isinstance(v, str):
                for i in ids:
                    v = v.replace(i, SUPPORT_NAME)
            return v
        out = []
        for r in rows:
            about = any(i in str(r.get("target")) for i in ids)
            new = {**r, "target": mask(r.get("target")), "data": mask(r.get("data"))}
            if r.get("user_id") in ids:
                new.update(user_id=None, user=SUPPORT_NAME)
            if isinstance(new["data"], dict):
                for k in ("for", "name") if about else ("for",):       # a name is hidden only where it is a person's: "admin" is also a role
                    if new["data"].get(k) in names:
                        new["data"][k] = SUPPORT_NAME
                if "username" in new["data"] and str(new["data"]["username"]).casefold() in logins:       # a wrong password
                    new["data"]["username"] = SUPPORT_NAME
            out.append(new)
        return out

    def history_role(self, svc: Any, user: Any) -> str:
        """The hub role to read the sign-in history and its settings with: household limits included (LoginService.reader_role, TEZ-1040)."""
        if hasattr(svc, "reader_role"):
            return svc.reader_role(user)
        role = svc.role_of(user)                              # an older hub_mgmt
        return role if role == "superadmin" or self.manages_people(user) else "limited"

    # ------------------------------------------------------------------ Link credentials
    async def authenticate(self, token: str, request: Any) -> tuple[Any, dict[str, Any], str | None] | None:
        """Validate a Link bearer token -> (hub user, token record, effective role). Users and roles are read
        LIVE from the hub, so removing/disabling a user or changing a role takes effect on the next call.
        The app session of a site-only account is worth nothing from the internet, as with the hub's own sessions, and works again
        on the site (TEZ-971). So is a service token of such an account, unless it was made before that rule: those keep working."""
        rec = self.book.authenticate(token)
        if rec is None:
            return None
        user = await self.hass.auth.async_get_user(rec["user_id"])
        if user is None or not user.is_active or user.system_generated:
            self.close_tokens(self.book.revoke_user(rec["user_id"]))
            self.persist()
            return None
        from .auth import _outside
        if self.site_rule_refuses(user, rec, _outside(request)):
            return None
        if rec["kind"] == tok.KIND_LONG and not self.made_by_support(user.id, rec.get("created_by")):
            return None
        return user, rec, self.role_for(user, rec.get("max_role"))

    @staticmethod
    def site_rule_refuses(user: Any, rec: dict[str, Any], outside: bool) -> bool:
        """The one rule for new requests and for connections that are already open (TEZ-1060)."""
        from .auth import site_only
        return tok.follows_site_rule(rec) and site_only(user, outside)

    @callback
    def persist(self) -> None:
        self.book.dirty = False
        self._schedule_save()

    @callback
    def close_tokens(self, token_ids: list[str]) -> None:
        """End live connections that were opened with any of these (now revoked) tokens."""
        ids = set(token_ids)
        if not ids:
            return
        for listener in list(self.token_listeners):
            try:
                listener(list(ids))
            except Exception:  # noqa: BLE001
                _LOGGER.exception("token listener failed")
        self.end_connections(lambda c: c["rec"]["id"] in ids)

    async def _end_idle_phones(self) -> None:
        """A phone nobody used for 90 days is signed out (TEZ-1016). It stays in the list of phones until somebody removes it
        or its person signs in on it again; the portal session opened in its app ends too."""
        gs = self.hass.data.get("sentinel_link_gateway")
        for rec in self.book.idle_phones():
            self.close_tokens(self.book.revoke(rec["id"]))
            if gs is not None:
                await gs.phone_expired(rec["id"], rec["user_id"])

    async def _sweep(self, _now: Any = None) -> None:
        """Every minute: expire tokens, revoke those of removed/disabled users, end their connections and those from the internet of an account
        that is "local only" by now (TEZ-1060), flush to disk."""
        await reset_support_accounts(self.hass, self)
        await self._end_idle_phones()
        self.book.purge()
        gone, self.book.expired = self.book.expired, []
        try:
            await self.cloud.check_admin()
        except Exception:  # noqa: BLE001
            _LOGGER.debug("cloud admin check failed", exc_info=True)
        users = {u.id: u for u in await self.hass.auth.async_get_users()}
        if gone:
            from .auth import record_access
            for t in gone:
                await record_access(self.hass, "token_expired", user=users.get(t["user_id"]), item=t["name"])
        owners = {r["user_id"] for r in list(self.book.tokens.values()) + list(self.book.access.values())}
        for uid in owners:
            u = users.get(uid)
            if u is None or not u.is_active:
                self.close_tokens(self.book.revoke_user(uid))
        live = set(self.book.tokens) | set(self.book.access)
        self.close_tokens([c["rec"]["id"] for c in self.connections.values() if c["rec"]["id"] not in live])
        self.end_connections(lambda c: self.site_rule_refuses(users.get(c["user_id"]), c["rec"], c["outside"]))
        for t in [t for t, p in self.pending.items() if p["exp"] < time.time()]:
            self.pending.pop(t, None)
        if self.book.dirty:
            self.persist()

    def entity_ctx(self, entity_id: str) -> rbac.EntityCtx:
        ent = er.async_get(self.hass).async_get(entity_id)
        if ent is None:
            return rbac.EntityCtx(entity_id=entity_id, pid=entity_id)
        area = ent.area_id
        if not area and ent.device_id:
            dev = dr.async_get(self.hass).async_get(ent.device_id)
            area = dev.area_id if dev else None
        return rbac.EntityCtx(
            entity_id=entity_id,
            pid=ent.id,
            area_id=area,
            labels=tuple(sorted(ent.labels or ())),
            diagnostic=ent.entity_category is not None,
            platform=ent.platform or "",
        )

    def household_ok(self, user: Any) -> Any:
        """entity_id -> bool: the owner's household limits (gateway v2: areas, hidden entities) hold on this API too (TEZ-1037). A user
        without an assignment has none: their API role and the exposure settings decide alone, as before."""
        gs = self.hass.data.get("sentinel_link_gateway")
        if gs is None or (user.id not in gs.members and user.id not in gs.invalid_members):
            return lambda _eid: True
        m = gs.member_for(user)
        if m is None or user.id in gs.invalid_members:
            return lambda _eid: False
        from ..gateway.session import Scope
        return Scope(self.hass, m).ok

    def can(self, cfg: rbac.RbacConfig, role: str | None, entity_id: str, action: str, user: Any) -> bool:
        return cfg.can(role, self.entity_ctx(entity_id), action) and self.household_ok(user)(entity_id)

    # ------------------------------------------------------------- serialise
    def serialize(self, state: State, cfg: rbac.RbacConfig | None = None, role: str | None = None) -> dict[str, Any]:
        domain = state.domain
        attrs = {k: v for k, v in state.attributes.items() if k not in _STRIP_ATTRS}
        ctx = self.entity_ctx(state.entity_id)
        reg = er.async_get(self.hass).async_get(state.entity_id)
        out: dict[str, Any] = {
            "entity_id": state.entity_id,
            "id": ctx.pid,
            "domain": domain,
            "name": state.name,
            "state": state.state,
            "attributes": _jsonable(attrs),
            "device_id": reg.device_id if reg else None,
            "area_id": ctx.area_id,
            "last_changed": state.last_changed.isoformat(),
            "last_updated": state.last_updated.isoformat(),
        }
        if cfg is not None:
            allowed = [c for c in cmds.commands_for(domain) if cfg.can(role, ctx, c)]
            out["commands"] = allowed
        return out

    def visible_states(self, user: Any, cap: str | None = None) -> tuple[rbac.RbacConfig, str | None, list[State]]:
        cfg = self.rbac()
        role = self.role_for(user, cap)
        if role is None:
            return cfg, role, []
        ok = self.household_ok(user)
        states = [s for s in self.hass.states.async_all() if cfg.can(role, self.entity_ctx(s.entity_id), rbac.READ) and ok(s.entity_id)]
        return cfg, role, states

    # ---------------------------------------------------------------- audit
    @callback
    def log(self, user: Any, role: str | None, action: str, target: str, result: str, data: Any = None) -> None:
        if isinstance(data, dict):
            data = {k: ("***" if k in _REDACT_DATA else v) for k, v in data.items()}
        self.audit.appendleft({
            "ts": time.time(),
            "user_id": getattr(user, "id", None),
            "user": getattr(user, "name", None),
            "role": role,
            "action": action,
            "target": target,
            "result": result,
            "data": _jsonable(data) if data else None,
        })
        self._schedule_save()

    # ------------------------------------------------------------- realtime
    def add_connection(self, user: Any, rec: dict[str, Any], request: Any, close: Callable[[], None]) -> int:
        """Remember a signed-in live connection and where it came from.  ``close`` must end it for good."""
        from .auth import _outside
        cid = self._next_sub
        self._next_sub += 1
        self.connections[cid] = {"user_id": user.id, "rec": rec, "outside": _outside(request), "close": close}
        return cid

    def remove_connection(self, cid: int) -> None:
        self.connections.pop(cid, None)

    @callback
    def end_connections(self, which: Callable[[dict[str, Any]], bool] = lambda _c: True) -> None:
        for cid, c in list(self.connections.items()):
            if which(c):
                self.connections.pop(cid, None)
                try:
                    c["close"]()
                except Exception:  # noqa: BLE001
                    _LOGGER.debug("closing a live connection failed", exc_info=True)

    def add_subscriber(self, user: Any, send: Callable[[dict[str, Any]], None],
                       domains: set[str] | None = None, entity_ids: set[str] | None = None, cap: str | None = None) -> int:
        sid = self._next_sub
        self._next_sub += 1
        self.subscribers[sid] = {"user": user, "send": send, "domains": domains or set(), "entity_ids": entity_ids or set(), "cap": cap}
        return sid

    def remove_subscriber(self, sid: int) -> None:
        self.subscribers.pop(sid, None)

    def streams_for(self, user_id: str) -> int:
        return sum(1 for s in self.subscribers.values() if s["user"].id == user_id)

    @callback
    def _on_state_changed(self, event: Event) -> None:
        if not self.enabled or not self.subscribers:
            return
        entity_id: str = event.data["entity_id"]
        new: State | None = event.data.get("new_state")
        domain = entity_id.split(".", 1)[0]
        cfg = self.rbac()
        ctx = self.entity_ctx(entity_id)
        by_user: dict[tuple[str, str | None], tuple[str | None, bool]] = {}
        payloads: dict[str | None, dict[str, Any]] = {}
        for sub in list(self.subscribers.values()):
            if sub["domains"] and domain not in sub["domains"]:
                continue
            if sub["entity_ids"] and entity_id not in sub["entity_ids"]:
                continue
            user = sub["user"]
            key = (user.id, sub.get("cap"))
            if key not in by_user:
                role = self.role_for(user, sub.get("cap"))
                by_user[key] = (role, cfg.can(role, ctx, rbac.READ) and self.household_ok(user)(entity_id))
            role, visible = by_user[key]
            if not visible:
                continue
            if new is None:
                msg = {"type": "removed", "entity_id": entity_id}
            else:
                if role not in payloads:
                    payloads[role] = {"type": "state", "entity": self.serialize(new, cfg, role)}
                msg = payloads[role]
            try:
                sub["send"](msg)
            except Exception:  # noqa: BLE001
                _LOGGER.debug("realtime send failed", exc_info=True)

    @callback
    def _on_user_changed(self, event: Event) -> None:
        """User created / removed / role changed ... -> realtime event for ADMIN subscribers only."""
        if not self.enabled or not self.subscribers:
            return
        d = event.data
        msg = {"type": "user", "action": d.get("action"), "user_id": d.get("user_id"), "name": d.get("name"), "role": d.get("role")}
        cfg = self.rbac()
        for sub in list(self.subscribers.values()):
            if cfg.is_admin_role(self.role_for(sub["user"], sub.get("cap"))):
                try:
                    sub["send"](msg)
                except Exception:  # noqa: BLE001
                    _LOGGER.debug("realtime send failed", exc_info=True)

    @callback
    def _on_login(self, event: Event) -> None:
        """Sign-in history -> realtime `login` event (and `login_alert` when it triggers an alert), each subscriber getting only what
        they may read: homeowner/admin/vendor see everybody's, everyone else and whoever has household limits only their own.  Passwords/tokens are never in an entry."""
        if not self.enabled or not self.subscribers:
            return
        svc = (self.hass.data.get("hub_mgmt") or {}).get("logins")
        if svc is None:
            return
        e, alerts = event.data.get("entry"), event.data.get("alerts") or []
        if not e:
            return
        for sub in list(self.subscribers.values()):
            try:
                u = sub["user"]
                hub_role = self.history_role(svc, u)
                link_role = self.role_for(u, sub.get("cap"))
                if not svc.log.visible(e, u.id, hub_role, link_role):
                    continue
                p = svc.log.present(e, hub_role)
                sub["send"]({"type": "login", "entry": p})
                if alerts and svc.log.scope_for(hub_role, link_role) == "all":
                    sub["send"]({"type": "login_alert", "kinds": alerts, "entry": p})
            except Exception:  # noqa: BLE001
                _LOGGER.debug("realtime send failed", exc_info=True)

    # --------------------------------------------------------------- status
    def status(self) -> dict[str, Any]:
        cfg = self.rbac()
        return {
            "enabled": self.enabled,
            "api_version": API_VERSION,
            "integration_version": self.version,
            "node_id": self.node_id,
            "base_path": "/api/sentinel_link/v1",
            "local_urls": [u + "/api/sentinel_link/v1" for u in netaddr.local_urls(netaddr.local_addresses(netaddr.read_adapters()))],
            "docs_path": "/api/sentinel_link/v1/docs",
            "openapi_path": "/api/sentinel_link/v1/openapi.json",
            "exposure": self.exposure,
            "default_role": self.default_role,
            "group_roles": self.group_roles,
            "custom_roles": self.custom_roles,
            "builtin_roles": {k: v.get("description", "") for k, v in rbac.BUILTIN_ROLES.items()},
            "exposed_entities": sum(
                1 for s in self.hass.states.async_all() if cfg.exposure and rbac.is_exposed(cfg.exposure, self.entity_ctx(s.entity_id))
            ),
            "live_streams": len(self.subscribers),
            "auth": {
                "clients": len(self.book.clients),
                "long_lived_tokens": sum(1 for t in self.book.tokens.values() if t["kind"] == tok.KIND_LONG),
                "sessions": sum(1 for t in self.book.tokens.values() if t["kind"] == tok.KIND_REFRESH),
            },
            "authorize_path": "/api/sentinel_link/v1/auth/authorize",
            "new_token_path": "/api/sentinel_link/v1/auth/new-token",
            "audit_entries": len(self.audit),
        }

    def users_overview(self, users: list[Any]) -> list[dict[str, Any]]:
        out = []
        vendor = self.support_ids()  # the vendor account is not listed for the customer
        for u in users:
            if not u.is_active or u.system_generated or u.id in vendor:
                continue
            out.append({"id": u.id, "name": u.name, "is_admin": bool(u.is_admin or u.is_owner),
                        "role": self.role_for(u)})
        return out

    @callback
    def apply_config(self, patch: dict[str, Any]) -> list[str]:
        """Validate + apply a partial config update; return a list of errors."""
        errs: list[str] = []
        new_exp = None
        if "exposure" in patch:
            exp = patch["exposure"]
            if not isinstance(exp, dict):
                errs.append("exposure must be an object")
            else:
                allowed = set(rbac.default_exposure())
                unknown = set(exp) - allowed
                if unknown:
                    errs.append(f"unknown exposure keys: {sorted(unknown)}")
                for k in ("domains", "include_areas", "include_entities", "exclude_entities"):
                    if k in exp and not (isinstance(exp[k], list) and all(isinstance(x, str) for x in exp[k])):
                        errs.append(f"exposure.{k} must be a list of strings")
                if "include_diagnostic" in exp and not isinstance(exp["include_diagnostic"], bool):
                    errs.append("exposure.include_diagnostic must be boolean")
                new_exp = {**self.exposure, **exp}
        new_roles = None
        if "roles" in patch:
            roles = patch["roles"]
            if not isinstance(roles, dict):
                errs.append("roles must be an object")
            else:
                for name, rdef in roles.items():
                    if not isinstance(rdef, dict):
                        errs.append(f"role {name}: must be an object")
                        continue
                    errs.extend(f"role {name}: {e}" for e in rbac.validate_role_def(name, rdef))
                new_roles = roles
        new_groups = None
        if "group_roles" in patch:
            gr = patch["group_roles"]
            if not (isinstance(gr, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in gr.items())):
                errs.append("group_roles must map group id -> role name")
            else:
                new_groups = gr
        new_default = self.default_role
        if "default_role" in patch:
            dr_ = patch["default_role"] or None
            all_roles = {**(new_roles if new_roles is not None else self.custom_roles), **rbac.BUILTIN_ROLES}
            if dr_ is not None and (dr_ not in all_roles or dr_ == rbac.ROLE_ADMIN):
                errs.append("default_role must be an existing non-admin role or null")
            else:
                new_default = dr_
        if errs:
            return errs
        if new_exp is not None:
            self.exposure = new_exp
        if new_roles is not None:
            self.custom_roles = new_roles
        if new_groups is not None:
            self.group_roles = new_groups
        self.default_role = new_default
        self._schedule_save()
        return []
