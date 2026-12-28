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

from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store

from . import audit as audit_mod
from . import policy, push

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
        self.audit = audit_mod.AuditLog(hass.config.path(AUDIT_FILE))
        self._pending_audit: list[dict[str, Any]] = []
        self._audit_scheduled = False
        self.sessions: set[Any] = set()                    # live gateway WebSocket sessions
        self.relay_credential: str | None = None
        self.push_queue: asyncio.Queue[tuple[str, bytes, bool, float]] = asyncio.Queue(PUSH_QUEUE_MAX)
        self._workers: list[asyncio.Task[None]] = []
        self._relay_failing = False
        self._stop_targets: Any = None                     # person alert targets (migrate.py)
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

    async def async_stop(self) -> None:
        if self._stop_targets is not None:
            self._stop_targets()
            self._stop_targets = None
        for s in list(self.sessions):
            s.close("gateway stopping")
        for w in self._workers:
            w.cancel()
        self._workers.clear()
        self.flush_audit()
        await self.store.async_save(self._data())

    def _data(self) -> dict[str, Any]:
        return {"members": self.members, "settings": self.settings, "devices": self.devices}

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

    @callback
    def set_member(self, user_id: str, d: dict[str, Any] | None) -> None:
        if d is None:
            self.members.pop(user_id, None)
        else:
            self.members[user_id] = policy.Member.from_dict(d).to_dict()
        self.invalid_members = self.invalid_members - {user_id}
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
            if dev is None:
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

