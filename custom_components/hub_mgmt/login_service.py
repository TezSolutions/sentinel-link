"""Sign-in history service for Hub Mgmt: storage, recording, alert delivery, and the hook on the hub's own sign-in flow.

The pure rules live in `login_log.py`.  This module connects them to Home Assistant:
  * `LoginService.record()` is called in-process by the node portal commands, the Link API sign-in pages and the support-file download.
  * `install_flow_hook()` wraps the hub's login-flow endpoint so sign-ins on the native door (:8123, including old integrations
    and the mobile app) are recorded too, with the real client address.
  * Alerts (repeated failures, sign-in from a new address, Tez Solutions support access) become a persistent notification in the
    hub, optional notify services, and a realtime `login_alert` event for the Link API (which cloud and user apps consume).
  * The same wrapper refuses a sign-in from the internet that passed no second step (TEZ-975).  The node portal signs people in through this
    flow too, so the portal and the hub's own page (Control Tower, phone app) share one check.
  * When an account becomes "local only", its open live connections from the internet end (TEZ-1068).  The hub itself refuses only new ones.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import time
from typing import Any

from aiohttp import web
from homeassistant.components.http import HomeAssistantView
from homeassistant.helpers.storage import Store

from . import login_log as ll
from .client_addr import NEEDS_2FA, REFUSED_TEXT, from_internet

_LOGGER = logging.getLogger(__name__)
STORE_KEY = "hub_mgmt_logins"
EVENT = "hub_mgmt_login"
SAVE_DELAY = 5


def classify(data: Any, result: Any) -> str | None:
    """Outcome of one login-flow request, or None when it is not a final answer (first form view, or the step before 2FA)."""
    if not isinstance(data, dict) or not isinstance(result, dict):
        return None
    typ, errs = result.get("type"), result.get("errors") or {}
    if "code" in data and "password" not in data:                 # second factor step
        if typ == "create_entry":
            return "success"
        if typ == "abort":
            return "blocked"
        return "wrong_2fa" if errs else None
    if "username" in data and "password" in data:                 # first step
        if typ == "create_entry":
            return "success"
        return "wrong_password" if errs else None
    return None


def door_for(client_id: str | None) -> str:
    c = (client_id or "").rstrip("/")
    return "portal" if c in ("http://127.0.0.1:8123", "http://localhost:8123") else "hub"


class LoginService:
    def __init__(self, hass) -> None:
        self.hass = hass
        self.log = ll.LoginLog()
        self.store: Store = Store(hass, 1, STORE_KEY)
        self.node = ""
        self._flow_users: dict[str, str] = {}      # login-flow id -> username typed in step 1 (so a failed 2FA names the account)

    async def async_load(self) -> None:
        self.log.load(await self.store.async_load())
        if self.log.prune():
            self._save()

    def _save(self) -> None:
        self.store.async_delay_save(self.log.dump, SAVE_DELAY)

    async def async_flush(self) -> None:
        await self.store.async_save(self.log.dump())

    # ------------------------------------------------------------------ identity helpers
    def role_of(self, user) -> str:
        from . import _role
        return _role(self.hass, user)

    def reader_role(self, user) -> str:
        """The role to READ the history or its settings with; every reader asks here, never role_of(). Whoever may not manage people because of
        household limits (vision.manages_people, TEZ-1039) sees only their own sign-ins and no settings, whatever their role (TEZ-1040)."""
        from . import vision
        role = self.role_of(user)
        return ll.LIMITED if role in ll.FULL_ROLES and not vision.manages_people(self.hass, user) else role

    async def _find(self, username: str | None):
        if not username:
            return None
        from . import _ha_username
        want = username.strip().casefold()
        for u in await self.hass.auth.async_get_users():
            if not u.system_generated and (_ha_username(u) or "").casefold() == want:
                return u
        return None

    # ------------------------------------------------------------------ recording
    async def record(self, *, user=None, username: str | None = None, door: str, outcome: str, ip: str | None = None,
                     ua: str | None = None, kind: str = "signin", method: str | None = None, item: str | None = None,
                     by: str | None = None) -> dict[str, Any] | None:
        try:
            from . import _ha_username
            if user is None and username:
                user = await self._find(username)
            if user is not None:
                uname, name, role, uid = _ha_username(user) or username, user.name, self.role_of(user), user.id
            else:
                uname, name, role, uid = None, ll.UNKNOWN_NAME, None, None     # what was typed is not stored for unknown accounts
            e = self.log.append(kind=kind, user_id=uid, username=uname, name=name, role=role, door=door, outcome=outcome,
                                ip=(ip or None), device=ll.device_label(ua), method=method, item=item, by=by)
            self.log.prune()
            self._save()
            self._announce(e)
            return e
        except Exception:  # noqa: BLE001 - recording must never break a sign-in
            _LOGGER.exception("sign-in history: could not record an entry")
            return None

    def _announce(self, e: dict[str, Any]) -> None:
        kinds = self.log.alert_kinds(e)
        self.hass.bus.async_fire(EVENT, {"entry": e, "alerts": kinds})
        if not kinds:
            return
        from homeassistant.components import persistent_notification
        for k in kinds:
            title, msg = ll.alert_text(e, k, self.node)
            persistent_notification.async_create(self.hass, msg, title, f"sentinel_login_{k}_{e['seq']}")
            for svc in self.log.settings.get("notify_services", []):
                self.hass.async_create_task(self._notify(svc, title, msg))

    async def _notify(self, svc: str, title: str, msg: str) -> None:
        try:
            await self.hass.services.async_call("notify", svc, {"title": title, "message": msg}, blocking=False)
        except Exception:  # noqa: BLE001
            _LOGGER.debug("notify.%s failed", svc, exc_info=True)

    # ------------------------------------------------------------------ the hub's native sign-in flow
    async def after_flow(self, request, flow_id: str | None, response, *, refused: bool = False) -> None:
        """`response` is the hub's own answer; `refused` = it was a success that the visitor does not get (no second step)."""
        if getattr(response, "status", 0) != 200:
            return
        try:
            data = await request.json()
            result = json.loads(response.body)
        except Exception:  # noqa: BLE001
            return
        outcome = NEEDS_2FA if refused else classify(data, result)
        username = data.get("username") if isinstance(data, dict) else None
        if flow_id and username:
            self._flow_users[flow_id] = str(username)[:60]
            if len(self._flow_users) > 200:
                self._flow_users.pop(next(iter(self._flow_users)))
        if outcome is None:
            return
        if not username and flow_id:
            username = self._flow_users.get(flow_id)
        if flow_id and outcome in ("success", "blocked", NEEDS_2FA):
            self._flow_users.pop(flow_id, None)
        door = door_for(data.get("client_id"))
        await self.record(username=username, door=door, outcome=outcome,
                          ip=real_ip(request, door), ua=request.headers.get("User-Agent"))


GUARD_PATH = "/api/hub_mgmt/signin_guard"


class SigninGuardView(HomeAssistantView):
    """204 = the check on the sign-in flow is in place.  Until then the hub knows no such address (404), and the node's nginx keeps sign-ins from
    the public gateway away from the hub's own sign-in page.  No sign-in needed: the answer says nothing else."""
    url = GUARD_PATH
    name = "api:hub_mgmt:signin_guard"
    requires_auth = False

    async def get(self, request) -> web.Response:
        return web.Response(status=204, headers={"Cache-Control": "no-store"})


def real_ip(request, door: str) -> str | None:
    """The portal signs in on the visitor's behalf from inside the local Docker network, so the hub sees the bridge address.  For the portal's
    own client id, and only from a loopback / private source, the address the portal reports is used.  Anything else keeps the socket address."""
    remote = request.remote
    if door == "portal" and remote:
        try:
            ip = ipaddress.ip_address(remote)
            if ip.is_loopback or ip.is_private:
                given = (request.headers.get("X-Tez-Client-IP") or "").strip()[:45]
                ipaddress.ip_address(given)
                return given
        except ValueError:
            pass
    return remote


def flow_step(hass, flow_id: str | None) -> str | None:
    """The step a sign-in is waiting at, read BEFORE the request is handled ("mfa" = the password was right, the code is still to come)."""
    try:
        return hass.auth.login_flow.async_get(flow_id).get("step_id")
    except Exception:  # noqa: BLE001 - unknown or finished flow
        return None


async def lacks_second_step(request, step: str | None, response) -> bool:
    """True when this answer would sign somebody in from the internet without a second step.

    The hub only finishes a flow from its "mfa" step after the code was right, so any success from another step used a password alone.  Judged
    by the step the hub itself was at, not by the fields the visitor sent.  Whatever cannot be read is refused."""
    if step == "mfa" or getattr(response, "status", 0) != 200:
        return False
    try:
        data = await request.json()
        door = door_for(data.get("client_id"))
    except Exception:  # noqa: BLE001
        door = "hub"
    # One public address is enough: a header can make a sign-in "from the internet", never "local".
    addrs = [request.remote, real_ip(request, door)]
    if "X-Tez-Client-IP" in request.headers:
        addrs.append(request.headers["X-Tez-Client-IP"])
    if not any(from_internet(a) for a in addrs):
        return False
    try:
        return json.loads(response.body).get("type") not in ("form", "abort")
    except Exception:  # noqa: BLE001
        return True


def only_known_people(hass) -> None:
    """A sign-in never creates a person (TEZ-1017).

    When the hub finds a password right but no person for it, it makes one, in the ADMINISTRATOR group.  That happened to somebody who was removed
    in the 0.2 s in which their password was being checked: they came back as an administrator.  Here people are only made on purpose (Users page, Link
    API, set-up), so a sign-in with credentials the hub does not know yet is refused.  Other ways to sign in than a password are left alone."""
    import homeassistant.auth as ha_auth
    auth = hass.auth
    if getattr(auth.async_get_or_create_user, "only_known_people", False):
        return
    orig, refuse = auth.async_get_or_create_user, getattr(ha_auth, "DuplicateCredentialsError", ValueError)    # the hub answers the first with "Sign in again"

    async def get_user(credentials):
        if credentials.is_new and credentials.auth_provider_type == "homeassistant":
            _LOGGER.warning("Refused a sign-in for an account that no longer exists")
            raise refuse("This account no longer exists")
        return await orig(credentials)

    get_user.only_known_people = True
    auth.async_get_or_create_user = get_user


START_GAP_S = 15 * 60        # longer than a hub start, and than the 10 minutes a one-time code can wait before it is used


async def end_start_gap_sessions(hass, svc) -> int:
    """A second net for the time before the check above has loaded at a hub start.  First come the portal, which applies the rule itself, and nginx,
    which waits for GUARD_PATH.  New sessions from the internet of people without two-step sign-in are ended here."""
    n, since = 0, time.time() - START_GAP_S
    for user in await hass.auth.async_get_users():
        if user.system_generated or await hass.auth.async_get_enabled_mfa(user):
            continue
        for rt in list(user.refresh_tokens.values()):
            if rt.token_type == "normal" and rt.last_used_ip and rt.created_at.timestamp() >= since and from_internet(rt.last_used_ip):
                hass.auth.async_remove_refresh_token(rt)
                await svc.record(user=user, door="hub", outcome=NEEDS_2FA, ip=rt.last_used_ip)
                n += 1
    return n


def end_internet_connections(hass, user) -> int:
    """Close this person's open connections to the hub (/api/websocket) that came from the internet; the site and the tailnet stay connected.

    Judged by the address of each connection, not by the session's "last used" address: one session can be open on the site and outside at the same
    time, and every request changes that address.  The session itself stays: the hub refuses it from the internet from now on, and it is still good on
    the site.  The hub has no public list of open connections; it keeps one callback per connection to close it when its session is removed.  Should
    a later hub not have them, sessions last used from the internet are removed instead, which closes their connections too."""
    n, by_session = 0, getattr(hass.auth, "_revoke_callbacks", None)
    for rt in list(user.refresh_tokens.values()):
        if by_session is None:
            if rt.last_used_ip and from_internet(rt.last_used_ip):
                hass.auth.async_remove_refresh_token(rt)
                n += 1
            continue
        for close in list(by_session.get(rt.id, ())):
            if from_internet(getattr(getattr(close, "__self__", None), "remote", None)):
                close()
                n += 1
    return n


def watch_local_only(hass) -> None:
    async def updated(event) -> None:
        user = await hass.auth.async_get_user(event.data["user_id"])
        if user is not None and user.local_only and (n := end_internet_connections(hass, user)):
            _LOGGER.info("An account is local only now: ended %d open connection(s) from the internet", n)

    hass.bus.async_listen("user_updated", updated)      # the hub sends it after every change of an account


_HOOKED = {"done": False}
_FLOW_PATH = "/auth/login_flow/{flow_id}"


def install_flow_hook(hass, svc: LoginService) -> bool:
    """Wrap the hub's login-flow route once.  HA binds a view's method to its route when the view is registered, so patching the
    class later has no effect; the route's handler is replaced instead.  The original does all its own work; then
      1. a success from the internet without a second step is not handed out (the one-time code in it is never sent, and expires), and
      2. the outcome goes into the history, where any failure is swallowed so a sign-in can never break because of the history."""
    if _HOOKED["done"]:
        return True
    try:
        routes = [r for res in hass.http.app.router.resources() if getattr(res, "canonical", "") == _FLOW_PATH for r in res]
        routes = [r for r in routes if r.method == "POST"]
        if not routes:
            raise LookupError("login flow route not found")
        for route in routes:
            orig = route.handler

            async def handler(request, _orig=orig):
                flow_id = request.match_info.get("flow_id")
                step = flow_step(hass, flow_id)
                resp = await _orig(request)
                refused = await lacks_second_step(request, step, resp)
                try:
                    s = hass.data.get("hub_mgmt", {}).get("logins")
                    if s is not None:
                        await s.after_flow(request, flow_id, resp, refused=refused)
                except Exception:  # noqa: BLE001
                    _LOGGER.debug("sign-in history hook failed", exc_info=True)
                if refused:         # 403 + message: the hub's sign-in page shows the message as it is
                    return web.json_response({"message": REFUSED_TEXT, "code": NEEDS_2FA}, status=403, headers={"Cache-Control": "no-store"})
                return resp

            handler.__wrapped__ = orig      # type: ignore[attr-defined]
            route._handler = handler        # noqa: SLF001 - routes cannot be added after start, but a handler can be replaced
        _HOOKED["done"] = True
    except Exception:  # noqa: BLE001
        _LOGGER.error("could not hook the native sign-in flow: sign-ins from the internet are NOT held to two-step sign-in on the portal and "
                      "the hub page, and are missing from the sign-in history", exc_info=True)
        return False
    hass.http.register_view(SigninGuardView())
    return True
