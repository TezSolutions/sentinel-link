"""Passkeys as a second step (TEZ-1018): who has which, the rules for adding and removing, and the portal's commands.

The check itself is ``tez_passkey.py``, a copy of the file the client consoles use (tools/tez_passkey).  The rules here:

* a passkey comes after the password (or Google), never instead of it, and only while the authenticator app is on; when that goes, they go
* at most 5 per person, each made for one public address of the portal (``<node>.portal.tezsolutions.in``) and good for that one only
* adding and removing need the current password AND a second step entered again in this session (``step_up``)
* every change is in the sign-in history and sends an alert; a passkey that is removed ends the person's other sessions

``PasskeyService`` is also what the portal's sign-in and the Link sign-in page ask, through ``hass.data["hub_mgmt"]["passkeys"]``.
"""
from __future__ import annotations

import logging
import re
import time
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.helpers.storage import Store

from . import tez_passkey as tp
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_profile = _cap("profile", "Sign in first")
STORE_KEY = "hub_mgmt_passkeys"
MAX_KEYS, MAX_NAME = 5, 40
STEP_S = 300                    # how long a second step entered again counts, as in the portal (portal.py STEP_S)
ADDRESS_RE = re.compile(r"^[a-z0-9-]{1,63}\.portal\.tezsolutions\.in$")

NEEDS_STEP = "Confirm your second step first."
NOT_HERE = "Passkeys work on the public address of this portal only."
FAILED = "That passkey did not work. Try again, or use the code."


def address_of(host: Any) -> str | None:
    """The public address a passkey can belong to, or None: an IP address, the site name and ``mgmt`` names have none."""
    name = str(host or "").strip().lower()
    name = name[:-4] if name.endswith(":443") else name
    return name if ADDRESS_RE.fullmatch(name) else None


def clean_name(text: Any) -> str:
    return re.sub(r"[\x00-\x1f\x7f<>\[\]`]", "", " ".join(str(text or "").split()))[:MAX_NAME].strip()


class PasskeyService:
    Error = tp.PasskeyError
    address_of = staticmethod(address_of)

    def __init__(self, hass) -> None:
        self.hass = hass
        self.store: Store = Store(hass, 1, STORE_KEY)
        self.users: dict[str, list[dict[str, Any]]] = {}
        self.checks = tp.Passkeys()
        self._steps: dict[str, float] = {}      # portal session (refresh token id) -> its second step counts until then

    async def async_load(self) -> None:
        data = await self.store.async_load()
        users = data.get("users") if isinstance(data, dict) else None
        self.users = {u: [k for k in ks if isinstance(k, dict) and k.get("id") and k.get("key") and k.get("rp_id")]
                      for u, ks in (users or {}).items() if isinstance(ks, list)}
        self._follow_totp()
        self.hass.bus.async_listen("user_removed", self._user_removed)

    async def _save(self) -> None:
        await self.store.async_save({"users": self.users})

    # ------------------------------------------------------------------ the authenticator app stays the first second step
    def _follow_totp(self) -> None:
        """Whoever turns the authenticator app off, on whichever page of the hub, takes the passkeys with it."""
        mod = self.hass.auth.get_auth_mfa_module("totp")
        if mod is None or getattr(mod.async_depose_user, "takes_passkeys", False):
            return
        orig = mod.async_depose_user

        async def depose(user_id: str) -> None:
            await orig(user_id)
            svc = (self.hass.data.get("hub_mgmt") or {}).get("passkeys")
            if svc is not None:
                await svc.clear(user_id)

        depose.takes_passkeys = True
        mod.async_depose_user = depose

    async def _user_removed(self, event) -> None:
        uid = event.data.get("user_id")
        self.checks.forget(uid)
        if self.users.pop(uid, None):
            await self._save()

    async def two_step(self, user) -> bool:
        mod = self.hass.auth.get_auth_mfa_module("totp")
        return bool(mod and await mod.async_is_user_setup(user.id))

    def count(self, user_id: str) -> int:
        return len(self.users.get(user_id, ()))

    async def clear(self, user_id: str, by: Any = None) -> int:
        """Take all of them away (reset, authenticator app turned off)."""
        self.checks.forget(user_id)
        gone = self.users.pop(user_id, None) or []
        if gone:
            await self._save()
            user = await self.hass.auth.async_get_user(user_id)
            if user is not None:
                await self.note(user, "passkey_removed", ", ".join(k["name"] for k in gone), by=by)
        return len(gone)

    async def note(self, user, outcome: str, item: str, *, by: Any = None, ip: str | None = None) -> None:
        """History, and from there the alert."""
        svc = (self.hass.data.get("hub_mgmt") or {}).get("logins")
        if svc is not None:
            await svc.record(user=user, door="portal", outcome=outcome, kind="identity", method="passkey", item=item, ip=ip,
                             by=by.name if by is not None and by.id != user.id else None)

    # ------------------------------------------------------------------ the second step entered again
    def mark_step(self, session_id: str | None) -> None:
        now = time.time()
        self._steps = {k: v for k, v in self._steps.items() if v > now}
        if session_id:
            self._steps[session_id] = now + STEP_S

    def step_fresh(self, session_id: str | None) -> bool:
        return bool(session_id) and self._steps.get(session_id, 0) > time.time()

    # ------------------------------------------------------------------ use
    async def ask(self, purpose: str, user, address: str | None, bound: str) -> dict[str, Any] | None:
        """Options for the browser, or None: no passkey here, no authenticator app, or not the public address."""
        if user is None or not user.is_active or not address or not self.users.get(user.id) or not await self.two_step(user):
            return None
        return self.checks.begin_use(purpose, user_id=user.id, rp_id=address, keys=self.users[user.id], bound=bound)

    async def check(self, answer: Any, purpose: str, user, address: str | None, bound: str) -> bool:
        """True: the person used one of their passkeys.  The caller counts a False like a wrong code."""
        if user is None or not user.is_active or not address or not await self.two_step(user):
            return False
        keys = self.users.get(user.id, [])
        try:
            used = self.checks.finish_use(answer, purpose, user_id=user.id, rp_id=address, keys=keys, bound=bound)
        except tp.PasskeyError as e:
            if e.code == "copied":
                _LOGGER.warning("A passkey of %s gave an old counter: it may have been copied. The sign-in was refused", user.name)
            else:
                _LOGGER.info("Passkey refused (%s): %s", e.code, e)
            return False
        key = next(k for k in keys if k["id"] == used["id"])
        key.update(count=used["count"], synced=used["synced"], last_used=time.time())
        await self._save()
        return True

    # ------------------------------------------------------------------ what the page shows
    def view(self, user, address: str | None) -> dict[str, Any]:
        return {"available": tp.available(), "address": address, "max": MAX_KEYS, "person": tp.user_handle(user.id),
                "passkeys": [{"id": k["id"], "name": k["name"], "created": k["created"], "last_used": k.get("last_used"), "address": k["rp_id"],
                              "here": k["rp_id"] == address, "synced": bool(k.get("synced"))} for k in self.users.get(user.id, [])]}


def _svc(hass) -> PasskeyService | None:
    return hass.data["hub_mgmt"].get("passkeys")


def _session(connection) -> str | None:
    return getattr(connection, "refresh_token_id", None)


async def _may_change(hass, connection, msg, svc) -> bool:
    """The second step again, then the password.  Both, every time: an open session is not enough."""
    from .users import _check_current_password
    if not svc.step_fresh(_session(connection)):
        connection.send_error(msg["id"], "step_up", NEEDS_STEP)
        return False
    return await _check_current_password(hass, connection, msg, connection.user)


def _error(connection, msg, code: str, text: str) -> None:
    connection.send_error(msg["id"], code, text)


# ------------------------------------------------------------------ own passkeys (the portal fills in "address" itself, from the page's address)
ADDRESS = {vol.Optional("address", default=""): vol.All(str, vol.Length(max=100))}
KEY_ID = vol.All(str, vol.Length(min=1, max=1400))
PASSWORD = vol.All(str, vol.Length(max=256))


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/passkeys", **ADDRESS})
@websocket_api.async_response
@_profile
async def ws_passkeys(hass, connection, msg):
    svc = _svc(hass)
    connection.send_result(msg["id"], {**svc.view(connection.user, address_of(msg["address"])), "two_step": await svc.two_step(connection.user)})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/passkey_add_start", vol.Required("current_password"): PASSWORD, **ADDRESS})
@websocket_api.async_response
@_profile
async def ws_passkey_add_start(hass, connection, msg):
    svc, u, address = _svc(hass), connection.user, address_of(msg["address"])
    if not tp.available():
        return _error(connection, msg, "unavailable", "Passkeys are not available on this node.")
    if address is None:
        return _error(connection, msg, "not_here", NOT_HERE)
    if not await svc.two_step(u):
        return _error(connection, msg, "needs_two_step", "Turn on two-step sign-in with an authenticator app first. A passkey is an addition to it.")
    if svc.count(u.id) >= MAX_KEYS:
        return _error(connection, msg, "too_many", f"You have {MAX_KEYS} passkeys. Remove one first.")
    if not await _may_change(hass, connection, msg, svc):
        return
    from . import _ha_username
    mine = [k for k in svc.users.get(u.id, []) if k["rp_id"] == address]
    connection.send_result(msg["id"], {"options": svc.checks.begin_add(
        user_id=u.id, name=_ha_username(u) or u.name or "user", display=u.name or "", rp_id=address, rp_name=hass.config.location_name or "Sentinel Hub",
        keys=mine, bound=_session(connection) or "")})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/passkey_add_finish", vol.Required("answer"): dict,
                                  vol.Optional("name", default=""): vol.All(str, vol.Length(max=200)), **ADDRESS})
@websocket_api.async_response
@_profile
async def ws_passkey_add_finish(hass, connection, msg):
    """Only for the challenge of ``passkey_add_start`` of this session, which asked for the password and the second step."""
    svc, u, address = _svc(hass), connection.user, address_of(msg["address"])
    if address is None:
        return _error(connection, msg, "not_here", NOT_HERE)
    two_step = await svc.two_step(u)
    taken = {k["id"] for ks in svc.users.values() for k in ks}
    try:
        rec = svc.checks.finish_add(msg["answer"], user_id=u.id, rp_id=address, taken=taken, bound=_session(connection) or "")
    except tp.PasskeyError as e:
        _audit(hass, u, "passkey_add", u.id, "failed", {"reason": e.code})
        text = {"expired": "That took too long. Start again.", "exists": "This passkey is here already."}.get(e.code, "The passkey could not be added. Try again.")
        return _error(connection, msg, e.code, text)
    # no wait between these checks and the change, so two open pages cannot pass them together
    if not two_step or svc.count(u.id) >= MAX_KEYS:
        return _error(connection, msg, "too_many", f"You can have {MAX_KEYS} passkeys, with two-step sign-in on.")
    names = {k["name"] for k in svc.users.get(u.id, [])}
    base = clean_name(msg["name"]) or "Passkey"
    name = next(n for n in (base, *(f"{base[:MAX_NAME - 2]} {i}" for i in range(2, 9))) if n not in names)
    svc.users.setdefault(u.id, []).append({**rec, "name": name, "created": time.time(), "last_used": None})
    await svc._save()  # noqa: SLF001
    _audit(hass, u, "passkey_add", u.id, "ok", {"name": name})
    await svc.note(u, "passkey_added", name)
    connection.send_result(msg["id"], {**svc.view(u, address), "added": rec["id"]})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/passkey_rename", vol.Required("passkey_id"): KEY_ID,
                                  vol.Required("name"): vol.All(str, vol.Length(max=200)), **ADDRESS})
@websocket_api.async_response
@_profile
async def ws_passkey_rename(hass, connection, msg):
    svc, u = _svc(hass), connection.user
    key = next((k for k in svc.users.get(u.id, []) if k["id"] == msg["passkey_id"]), None)
    name = clean_name(msg["name"])
    if key is None:
        return _error(connection, msg, "not_found", "That passkey is not here any more.")
    if not name or any(k["name"] == name for k in svc.users[u.id] if k is not key):
        return _error(connection, msg, "invalid", "Enter a name that you do not use yet.")
    key["name"] = name
    await svc._save()  # noqa: SLF001
    _audit(hass, u, "passkey_rename", u.id, "ok", {"name": name})
    connection.send_result(msg["id"], svc.view(u, address_of(msg["address"])))


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/passkey_remove", vol.Required("passkey_id"): KEY_ID,
                                  vol.Required("current_password"): PASSWORD, **ADDRESS})
@websocket_api.async_response
@_profile
async def ws_passkey_remove(hass, connection, msg):
    """Works on the site network too: the phone may be lost, and its passkey must go."""
    from .users import _drop_other_sessions
    svc, u = _svc(hass), connection.user
    if not any(k["id"] == msg["passkey_id"] for k in svc.users.get(u.id, [])):
        return _error(connection, msg, "not_found", "That passkey is not here any more.")
    if not await _may_change(hass, connection, msg, svc):
        return
    keys = svc.users.get(u.id, [])
    key = next((k for k in keys if k["id"] == msg["passkey_id"]), None)
    if key is None:
        return _error(connection, msg, "not_found", "That passkey is not here any more.")
    keys.remove(key)
    if not keys:
        svc.users.pop(u.id, None)
    await svc._save()  # noqa: SLF001
    n = _drop_other_sessions(hass, u, _session(connection))
    _audit(hass, u, "passkey_remove", u.id, "ok", {"name": key["name"], "other_sessions_signed_out": n})
    await svc.note(u, "passkey_removed", key["name"])
    connection.send_result(msg["id"], {**svc.view(u, address_of(msg["address"])), "signed_out": n})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/passkey_challenge", **ADDRESS})
@websocket_api.async_response
@_profile
async def ws_passkey_challenge(hass, connection, msg):
    """For the second step entered again.  Only the portal sends this; the answer comes back through ``step_up``."""
    opts = await _svc(hass).ask("step", connection.user, address_of(msg["address"]), _session(connection) or "")
    connection.send_result(msg["id"], {"options": opts})


COMMANDS = (ws_passkeys, ws_passkey_add_start, ws_passkey_add_finish, ws_passkey_rename, ws_passkey_remove, ws_passkey_challenge)
