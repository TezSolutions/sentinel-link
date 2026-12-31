"""Sentinel Gateway v2 (TEZ-640 P1-3, TEZ-671).

One WebSocket endpoint that speaks HA's own protocol, checks each command against allowlist v1 and the caller's
household role, then hands it in-process to HA's own handler (S3: re-implements nothing). Plus the scoped
mobile_app webhook proxy, the notify path to the Tez push relay, and the gateway audit log.

Auth is Sentinel Link's own OAuth2 + PKCE tokens (api/tokens.py). The hub core itself listens on loopback only
(P1-1), so this gateway is the only way in for a household member.
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import TYPE_CHECKING, Any

from homeassistant.config_entries import SIGNAL_CONFIG_ENTRY_CHANGED
from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.storage import Store

from . import audit as audit_mod
from . import phone_rules, policy, push

if TYPE_CHECKING:
    from ..api.core import ApiState

_LOGGER = logging.getLogger(__name__)

GW_DATA = "sentinel_link_gateway"
STORE_KEY = "sentinel_link_gateway"
AUDIT_FILE = ".storage/sentinel_link_gateway_audit.jsonl"
RELAY_CRED_FILE = ".storage/sentinel_link.relay_credential"
PUSH_QUEUE_MAX = 500
PUSH_WORKERS = 4
PUSH_TIMEOUT = 10.0

#: The hub core's events when an account changes or is removed, and hub_mgmt's (disabling somebody in the portal fires only that one).
PERSON_EVENTS = ("user_updated", "user_removed", "hub_mgmt_user_changed")

DEFAULT_SETTINGS: dict[str, Any] = {
    "maps_enabled": False,       # G1 decision 3: map tiles off until the owner turns maps on
    "icons_proxy": False,        # G1 decision 3: icons ship in the Sentinel UI bundle; HA's brands proxy stays off
    "push_seal": True,           # G1 decision 7: sealed on the node by default
    "relay_hosts": list(push.DEFAULT_RELAY_HOSTS),
}
SETTING_TYPES = {"maps_enabled": bool, "icons_proxy": bool, "push_seal": bool, "relay_hosts": list}


class GatewayState:
    def __init__(self, hass: HomeAssistant, api: "ApiState", allowlist: policy.Allowlist) -> None:
        self.hass = hass
        self.api = api
        self.store: Store = Store(hass, 1, STORE_KEY, private=True)
        self.allowlist = allowlist.for_ha(HA_VERSION)
        self.members: dict[str, dict[str, Any]] = {}
        self.invalid_members: frozenset[str] = frozenset()   # user ids whose stored assignment did not validate
        self.settings: dict[str, Any] = dict(DEFAULT_SETTINGS)
        self.devices: dict[str, dict[str, Any]] = {}      # webhook_id -> binding (user, session, hook, key, relay)
        self.hooks: dict[str, str] = {}                    # push hook id -> webhook_id
        self.phone_names: dict[str, str] = {}              # alert service -> the person whose phone has or had it (TEZ-1102)
        self.phone_ids: dict[str, str] = {}                # the same for device ids (phone_rules.id_key)
        self.audit = audit_mod.AuditLog(hass.config.path(AUDIT_FILE))
        self._pending_audit: list[dict[str, Any]] = []
        self._audit_scheduled = False
        self.app_sessions: list[str] = []                  # portal sessions opened in an app that did not say which phone it is
        self.ended: list[str] = []                         # portal sessions of removed phones, ended again after a hard stop
        self._refused_at: dict[str, float] = {}            # phone session -> when a refusal last went into the history
        self.phone_lock = asyncio.Lock()                   # one phone at a time takes a name or an id on the hub (TEZ-1071)
        self.sessions: set[Any] = set()                    # live gateway WebSocket sessions
        self.relay_credential: str | None = None
        self.push_queue: asyncio.Queue[tuple[str, bytes, bool, float]] = asyncio.Queue(PUSH_QUEUE_MAX)
        self._workers: list[asyncio.Task[None]] = []
        self._relay_failing = False
        self._stop_targets: Any = None                     # person alert targets (migrate.py)
        self._unsub_people: list[Any] = []
        self.metrics: dict[str, Any] = {"push_in": 0, "push_sent": 0, "push_failed": 0, "push_dropped": 0,
                                        "push_last_status": None, "push_last_ms": None, "denied": 0, "passed": 0}

    # ------------------------------------------------------------------ life
    async def async_load(self) -> None:
        data = await self.store.async_load() or {}
        raw = data.get("members") if isinstance(data.get("members"), dict) else {}
        self.members = {k: v for k, v in raw.items() if not policy.validate_member(v)}
        # remembered so callers that treat "no assignment" as a default role (portal cameras: adult) deny instead
        self.invalid_members = frozenset(k for k in raw if k not in self.members)
        self.settings = {**DEFAULT_SETTINGS, **{k: v for k, v in (data.get("settings") or {}).items() if k in DEFAULT_SETTINGS}}
        self.settings["relay_hosts"] = push.current_relay_hosts(self.settings["relay_hosts"])
        self.devices = dict(data.get("devices") or {})
        self.hooks = {d["hook"]: wid for wid, d in self.devices.items() if d.get("hook")}
        self.app_sessions = [x for x in data.get("app_sessions") or [] if isinstance(x, str)]
        self.ended = [x for x in data.get("ended") or [] if isinstance(x, str)]
        self.phone_names, self.phone_ids = ({k: v for k, v in (data.get(n) or {}).items() if isinstance(v, str)} for n in ("phone_names", "phone_ids"))
        self._drop_hub_sessions(self.ended)       # the core saves its own list a moment later than we do
        self.relay_credential = await self.hass.async_add_executor_job(self._read_credential)
        self._apply_gates()
        if not self.allowlist.active:
            _LOGGER.error("Sentinel gateway allowlist %s is not validated for HA %s (validated: %s): only plumbing "
                          "commands pass until a validated allowlist ships", self.allowlist.version, HA_VERSION,
                          ", ".join(self.allowlist.ha_versions))

    def start(self) -> None:
        for i in range(PUSH_WORKERS):
            self._workers.append(self.hass.async_create_background_task(self._push_worker(), f"sentinel gw push {i}"))
        from .migrate import start_targets
        self._stop_targets = start_targets(self.hass, self)   # notify.sentinel_<person> (TEZ-671, plan 12.2)
        self._unsub_people = [self.hass.bus.async_listen(ev, self._person_changed) for ev in PERSON_EVENTS]
        for e in self.hass.config_entries.async_entries("mobile_app"):
            self._phone_entry_changed(None, e)
        self._unsub_people.append(async_dispatcher_connect(self.hass, SIGNAL_CONFIG_ENTRY_CHANGED, self._phone_entry_changed))

    async def async_stop(self) -> None:
        if self._stop_targets is not None:
            self._stop_targets()
            self._stop_targets = None
        for unsub in self._unsub_people:
            unsub()
        self._unsub_people.clear()
        for s in list(self.sessions):
            s.close("gateway stopping")
        for w in self._workers:
            w.cancel()
        self._workers.clear()
        self.flush_audit()
        await self.store.async_save(self._data())

    def _data(self) -> dict[str, Any]:
        return {"members": self.members, "settings": self.settings, "devices": self.devices,
                "app_sessions": self.app_sessions, "ended": self.ended, "phone_names": self.phone_names, "phone_ids": self.phone_ids}

    @callback
    def save(self) -> None:
        self.store.async_delay_save(self._data, 2)

    async def save_now(self) -> None:
        await self.store.async_save(self._data())

    def _apply_gates(self) -> None:
        self.allowlist.gates = {"maps_enabled": bool(self.settings.get("maps_enabled")),
                                "icons_proxy": bool(self.settings.get("icons_proxy"))}

    # ------------------------------------------------------------------ members
    def member_for(self, user: Any) -> policy.Member | None:
        return policy.resolve_member(self.members, user.id, bool(getattr(user, "is_owner", False)),
                                     bool(getattr(user, "is_admin", False)))

    def is_support(self, user_id: str) -> bool:
        """The Tez Solutions support account: named in the node's own configuration only."""
        return user_id in (self.hass.data.get("hub_mgmt") or {}).get("superadmins", ())

    @callback
    def set_member(self, user_id: str, d: dict[str, Any] | None) -> None:
        if d is None:
            self.members.pop(user_id, None)
        else:
            self.members[user_id] = policy.Member.from_dict(d).to_dict()
        self.invalid_members = self.invalid_members - {user_id}
        for dev in self.devices.values():       # buttons sent to them in their earlier role stop working (TEZ-1071)
            if dev.get("user_id") == user_id:
                dev.pop("alerts", None)
        self.save()
        # a role change takes effect at once: the user's open sessions close and reconnect with the new role
        for s in list(self.sessions):
            if s.user_id == user_id:
                s.close("role changed")

    @callback
    def update_settings(self, patch: dict[str, Any]) -> list[str]:
        errs = []
        for k, v in patch.items():
            t = SETTING_TYPES.get(k)
            if t is None:
                errs.append(f"unknown setting {k}")
            elif not isinstance(v, t) or (k == "relay_hosts" and not all(isinstance(h, str) and h for h in v)):
                errs.append(f"{k} must be {t.__name__}")
        if errs:
            return errs
        self.settings.update(patch)
        self._apply_gates()
        self.save()
        return []

    # ------------------------------------------------------------------ sessions
    @callback
    def close_for_tokens(self, token_ids: list[str]) -> None:
        """Called by ApiState.close_tokens: a revoked session or long-lived token ends its gateway sockets."""
        ids = set(token_ids)
        for s in list(self.sessions):
            if s.session_id in ids:
                s.close("token revoked")

    # ------------------------------------------------------------------ phones (TEZ-1016)
    def find_mark(self, mark: str) -> str | None:
        """The phone (webhook id) an app's portal page belongs to."""
        from .phones import portal_mark
        return next((wid for wid in self.devices if portal_mark(wid) == mark), None)

    @callback
    def _drop_hub_sessions(self, ids: list[str]) -> int:
        """End portal sessions. Each is a refresh token of the hub core; the core closes the portal's connection with it."""
        n = 0
        for tid in ids:
            rt = self.hass.auth.async_get_refresh_token(tid)
            if rt is not None:
                self.hass.auth.async_remove_refresh_token(rt)
                n += 1
        return n

    @callback
    def _phone_entry_changed(self, _change: Any, entry: Any) -> None:
        """A registration on the hub is new, changed or removed: remember who has its name and its id. The hub tells this at once,
        so a name is known here before any phone can give it up, however that happens (renamed, removed here, in the portal or by
        the hub, registered again)."""
        if entry.domain != "mobile_app":
            return
        from .migrate import phone_service
        user_id = str(entry.data.get("user_id") or "")
        new = [phone_rules.hold(self.phone_names, phone_service(str(entry.data.get("device_name") or "")), user_id),
               phone_rules.hold(self.phone_ids, phone_rules.id_key(entry.data.get("device_id")), user_id)]
        if any(new):
            self.save()

    async def bind_portal_session(self, token_id: str, mark: str | None) -> bool:
        """A portal session was opened inside the app: tie it to the phone. False when the hub does not know that phone.
        Without a mark (an older app) the session ends when any phone is removed: too often rather than never."""
        if mark is None:
            ids = self.app_sessions
        else:
            wid = self.find_mark(mark)
            if wid is None:
                return False
            ids = self.devices[wid].setdefault("portal", [])
        ids[:] = [x for x in ids if self.hass.auth.async_get_refresh_token(x) is not None and x != token_id] + [token_id]
        await self.save_now()
        return True

    async def end_portal_sessions(self, dev: dict[str, Any]) -> int:
        ids = [*(dev.pop("portal", None) or []), *self.app_sessions]
        self.app_sessions = []
        self.ended = (self.ended + ids)[-100:]
        await self.save_now()
        return self._drop_hub_sessions(ids)

    async def remove_phone(self, webhook_id: str, actor: Any) -> dict[str, Any] | None:
        """Take a phone away: its tokens, its alerts, its hub registration and the portal session in its app, all at once.
        None when the hub does not know it."""
        d = self.devices.pop(webhook_id, None)
        if d is None:
            return None
        self.hooks.pop(d.get("hook"), None)
        # The phone's own session ends too, unless another connected phone still uses it. All is written now, not with the
        # usual delay: a hub restart in that time would bring the phone back without its registration.
        session = d.get("session") or ""
        if not any(x.get("session") == session for x in self.devices.values()):
            self.api.close_tokens(self.api.book.revoke_phone(session))
        portal = await self.end_portal_sessions(d)        # saves the removal as well
        await self.api.save_now()
        # Plan section 9: removing a phone removes it from the hub too (its mobile_app registration, the webhook, the
        # device and its sensors), not only the gateway binding. Pushes stop with the hook above.
        from .views import _remove_registration
        removed = await _remove_registration(self.hass, webhook_id)
        member = self.member_for(actor)
        self.log(actor_id=actor.id, actor=actor.name, role=member.role if member else None, kind="admin", command="gateway/device/remove",
                 result="ok", detail={"webhook": webhook_id[:8], "registration": removed, "n": portal})
        await self.history("phone_removed", d.get("user_id"), d.get("name"), by=actor)
        return {"registration_removed": removed, "portal_sessions": portal}

    # ------------------------------------------------------------------ people who are disabled or removed (TEZ-1075)
    async def _person_changed(self, event: Any) -> None:
        """Somebody was disabled or removed: their direct alert channel closes now, not at the next check a minute later. A removed
        person's phones go too."""
        uid = event.data.get("user_id")
        user = await self.hass.auth.async_get_user(uid) if uid else None
        if not uid or (user is not None and user.is_active):
            return
        for s in list(self.sessions):
            if s.user_id == uid:
                s.close("account disabled or removed")
        if user is None:
            await self.drop_phones_of(uid)

    async def drop_phones_of(self, user_id: str) -> int:
        """Forget the phones of a person who is not on the hub any more, and end every portal session in their apps, also somebody else's.
        The hub core removes the registrations itself."""
        gone = [wid for wid, d in self.devices.items() if d.get("user_id") == user_id]
        portal: list[str] = []
        for wid in gone:            # no wait in here: a second event for the same person must find nothing left
            d = self.devices.pop(wid)
            self.hooks.pop(d.get("hook"), None)
            portal += d.get("portal") or []
            self.api.close_tokens(self.api.book.revoke_phone(d.get("session") or ""))
            self.log(actor_id=None, actor=None, role=None, kind="admin", command="gateway/device/remove", result="ok",
                     detail={"webhook": wid[:8], "reason": "person removed"})
        if gone:
            await self.end_portal_sessions({"portal": portal})        # saves the removal as well
            await self.api.save_now()
        return len(gone)

    async def drop_removed_people(self) -> int:
        """At start: phones of people who were removed while this did not run, or before it existed."""
        n = 0
        for uid in {d.get("user_id") for d in self.devices.values()}:
            if await self.hass.auth.async_get_user(uid) is None:
                n += await self.drop_phones_of(uid)
        return n

    async def push_allowed(self, webhook_id: str, dev: dict[str, Any]) -> bool:
        """No alert leaves for the phone of a person who is disabled or gone. Counted and logged as dropped."""
        user = await self.hass.auth.async_get_user(dev.get("user_id"))
        if user is not None and user.is_active:
            return True
        self.metrics["push_dropped"] += 1
        self.log(actor_id=dev.get("user_id"), actor=None, role=None, kind="push", command="notify/relay", result="person_inactive",
                 detail={"webhook": webhook_id[:8]})
        return False

    async def phone_expired(self, session_id: str, user_id: str) -> None:
        dev = next((d for d in self.devices.values() if d.get("session") == session_id), None)
        if dev is not None and dev.get("portal"):
            ids, dev["portal"] = dev["portal"], []
            await self.save_now()
            self._drop_hub_sessions(ids)
        await self.history("phone_expired", user_id, dev.get("name") if dev else None)

    @callback
    def alert_sent(self, webhook_id: str, alert: Any) -> None:
        """An alert goes to this phone, over either channel: its buttons may come back (phone_rules.py). Saved, because a
        button may be pressed after a restart of the hub."""
        dev = self.devices.get(webhook_id)
        if dev is not None and phone_rules.remember(dev.setdefault("alerts", []), alert):
            self.save()

    @callback
    def phone_refused(self, user: Any, rec: dict[str, Any], what: str) -> None:
        """A phone's token was used outside the phone's own paths. Every try goes into the gateway log, one an hour per
        phone into the history that people read."""
        self.metrics["denied"] += 1
        self.log(actor_id=user.id, actor=user.name, role=None, kind="deny", command=f"http:{what}", result="denied:phone_token")
        sid, now = rec.get("refresh_id") or rec["id"], time.monotonic()
        if now - self._refused_at.get(sid, -3600.0) < 3600:
            return
        self._refused_at = {k: v for k, v in self._refused_at.items() if now - v < 3600}
        self._refused_at[sid] = now
        dev = next((d for d in self.devices.values() if d.get("session") == sid), None)
        self.hass.async_create_task(self.history("phone_refused", user.id, dev.get("name") if dev else None))

    async def history(self, outcome: str, user_id: str | None, phone: str | None, *, by: Any = None, ip: str | None = None) -> None:
        """One line in the portal's sign-in history. Never raises: the history must not stop a removal."""
        svc = (self.hass.data.get("hub_mgmt") or {}).get("logins")
        if svc is None:
            return
        try:
            who = None
            if by is not None and by.id != user_id:
                who = "Tez Solutions support" if self.is_support(by.id) else by.name
            user = await self.hass.auth.async_get_user(user_id) if user_id else None
            await svc.record(user=user, door="link_app", outcome=outcome, ip=ip, kind="access", item=(phone or "").strip()[:60] or "Phone", by=who)
        except Exception:  # noqa: BLE001
            _LOGGER.warning("phone history: could not record %s", outcome, exc_info=True)

    # ------------------------------------------------------------------ audit
    @callback
    def log(self, **kw: Any) -> None:
        self._pending_audit.append(audit_mod.row(**kw))
        if not self._audit_scheduled:
            self._audit_scheduled = True
            self.hass.loop.call_soon(self.flush_audit)

    @callback
    def flush_audit(self) -> None:
        self._audit_scheduled = False
        rows, self._pending_audit = self._pending_audit, []
        if rows:
            self.hass.async_add_executor_job(self.audit.write, rows)

    # ------------------------------------------------------------------ relay credential
    def _read_credential(self) -> str | None:
        try:
            with open(self.hass.config.path(RELAY_CRED_FILE), encoding="utf-8") as f:
                v = f.read().strip()
        except OSError:
            return None
        return v if push.credential_ok(v) else None

    def _write_credential(self, value: str | None) -> None:
        p = self.hass.config.path(RELAY_CRED_FILE)
        if value is None:
            try:
                os.remove(p)
            except OSError:
                pass
            return
        fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(value)
        os.replace(p + ".tmp", p)

    async def set_credential(self, value: str | None) -> None:
        await self.hass.async_add_executor_job(self._write_credential, value)
        self.relay_credential = value

    async def reload_credential(self) -> bool:
        """Re-read RELAY_CRED_FILE (tez-update relay-credential writes it on the host, then calls the admin service
        sentinel_link.relay_credential_reload). Returns whether a valid credential is now loaded."""
        self.relay_credential = await self.hass.async_add_executor_job(self._read_credential)
        return self.relay_credential is not None

    # ------------------------------------------------------------------ push
    async def _push_worker(self) -> None:
        session = async_get_clientsession(self.hass)
        import aiohttp
        while True:
            webhook_id, body, sealed, t_in = await self.push_queue.get()
            dev = self.devices.get(webhook_id)
            if dev is None or not await self.push_allowed(webhook_id, dev):      # disabled while the alert waited
                continue
            t0 = time.monotonic()
            status: int | None = None
            try:
                async with asyncio.timeout(PUSH_TIMEOUT):
                    async with session.post(dev["relay_url"], data=body, headers=push.relay_headers(self.relay_credential),
                                            allow_redirects=False) as r:
                        status = r.status
                        await r.read()
            except (TimeoutError, aiohttp.ClientError) as err:
                failure = type(err).__name__
            else:
                failure = f"HTTP {status}"
            ms = round((time.monotonic() - t0) * 1000, 1)
            ok = status is not None and 200 <= status < 300
            # A failing relay must be visible in HA's log, once per outage (not per push): no push content, no URL
            if not ok and not self._relay_failing:
                _LOGGER.warning("Sentinel gateway: push relay delivery failing (%s); further failures at debug", failure)
            elif not ok:
                _LOGGER.debug("relay push failed: %s", failure)
            elif self._relay_failing:
                _LOGGER.warning("Sentinel gateway: push relay delivery recovered")
            self._relay_failing = not ok
            self.metrics["push_sent" if ok else "push_failed"] += 1
            self.metrics["push_last_status"], self.metrics["push_last_ms"] = status, ms
            self.log(actor_id=dev.get("user_id"), actor=None, role=None, kind="push", command="notify/relay",
                     result="sent" if ok else "failed",
                     detail={"webhook": webhook_id[:8], "status": status if status is not None else 0, "sealed": sealed,
                             "bytes": len(body), "ms": ms})

    def status(self) -> dict[str, Any]:
        return {"allowlist": {"version": self.allowlist.version, "ha_versions": list(self.allowlist.ha_versions),
                              "active": self.allowlist.active, "counts": self.allowlist.counts()},
                "ha_version": HA_VERSION, "settings": self.settings, "members": len(self.members),
                "devices": len(self.devices), "sessions": len(self.sessions),
                "relay_credential": self.relay_credential is not None, "push_queue": self.push_queue.qsize(),
                "metrics": self.metrics}


async def async_setup_gateway(hass: HomeAssistant, api: "ApiState") -> GatewayState:
    old: GatewayState | None = hass.data.get(GW_DATA)
    if old is not None:
        await old.async_stop()
    # the allowlist file is read in the executor: no blocking I/O on the event loop (HA flags it)
    gs = GatewayState(hass, api, await hass.async_add_executor_job(policy.Allowlist.load))
    await gs.async_load()
    from .phones import ensure_client
    if ensure_client(api.book):      # TEZ-671: the Home Sentinel app is registered on every hub
        api.persist()
    hass.data[GW_DATA] = gs
    gs.start()
    api.token_listeners.append(gs.close_for_tokens)
    await gs.drop_removed_people()
    _register_services(hass)
    return gs


SERVICE_RELAY_CRED_RELOAD = "relay_credential_reload"


def _register_services(hass: HomeAssistant) -> None:
    """sentinel_link.relay_credential_reload: admin users only (the tez-update account). The credential itself never
    passes through a service call or the event bus; the host writes the file and this only re-reads it."""
    if hass.services.has_service("sentinel_link", SERVICE_RELAY_CRED_RELOAD):
        return
    from homeassistant.core import ServiceCall
    from homeassistant.exceptions import HomeAssistantError
    from homeassistant.helpers.service import async_register_admin_service

    async def _reload(call: ServiceCall) -> None:
        gs = get(hass)
        if gs is None:
            raise HomeAssistantError("Sentinel gateway is not running")
        had = gs.relay_credential is not None
        ok = await gs.reload_credential()
        user = await hass.auth.async_get_user(call.context.user_id) if call.context.user_id else None
        gs.log(actor_id=user.id if user else None, actor=user.name if user else None, role=None, kind="admin",
               command="gateway/relay_credential/reload",
               result="ok" if ok else ("removed" if had else "missing"))

    async_register_admin_service(hass, "sentinel_link", SERVICE_RELAY_CRED_RELOAD, _reload)


async def async_unload_gateway(hass: HomeAssistant) -> None:
    gs: GatewayState | None = hass.data.pop(GW_DATA, None)
    if gs is not None:
        await gs.async_stop()


def get(hass: HomeAssistant) -> GatewayState | None:
    return hass.data.get(GW_DATA)

