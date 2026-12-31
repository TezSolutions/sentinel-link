"""Google / Apple sign-in on the hub (TEZ-790 H1).

The phone app (native Google / Apple sign-in) or the portal helper page gets an ID token for a nonce this hub issued, and
posts it here.  The hub checks it with ``tez_idtoken`` (signature with the provider's cached keys, issuer, audience, age,
nonce), maps the provider account id (``sub``) to a linked person, and then issues the SAME one-time authorisation code the
password page issues.  The app redeems it at ``/auth/token`` with its PKCE verifier, so there is no second token path.

Google and Apple replace the PASSWORD, nothing else (TEZ-1017).  A person with two-step sign-in then enters the authenticator
code: the hub answers ``mfa_required`` with a ticket, and only ``idtoken/code`` turns ticket + code into a sign-in.  From the
internet a person without two-step sign-in is refused, exactly as with a password.  On the site network they sign in as before.

Routes (all under /api/sentinel_link/v1/auth):
  POST idtoken/nonce   {client_id, redirect_uri, code_challenge}                               -> {nonce_id, nonce, expires_in}
  POST idtoken         {client_id, redirect_uri, code_challenge, state?, provider, id_token, nonce_id} -> {code, state?}
  POST idtoken/code    {client_id, redirect_uri, code_challenge, state?, ticket, code}           -> {code, state?}
  GET  methods                                                                                  -> which sign-in methods this hub offers
  GET  identities[?user_id=]                     own links (admin: anyone's)
  POST identities      {action: nonce | link_self | link_email | unlink | allow, ...}          link management (password step-up)
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import time
from typing import Any

from aiohttp import web
from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.storage import Store

from .. import const
from . import identity as idn
from . import tez_idtoken as tit
from . import tokens as tok
from .auth import (AUTH, NEEDS_2FA, REFUSED_TEXT, SITE_ONLY, SITE_ONLY_TEXT, _address_key, _failed_password, _form, _ip, _json_err, _locked, _outside, _password_keys,
                   _record, check_code, check_password, from_internet, mfa_modules, site_only)
from .views import _JSON_HEADERS, _Base, _api, _bearer, _err

_LOGGER = logging.getLogger(__name__)
DATA = "sentinel_link_identity"
STORE_KEY = "sentinel_link.identities"
_ERR_TEXT = {
    "already_linked": "This person already has an account of that kind linked. Unlink it first.",
    "used_by_other": "This account is already used by another person here.",
    "email_pending_for_other": "That e-mail is already waiting to be linked to another person here.",
    "email_link_google_only": "Apple accounts can only be linked by the person, from the Home Sentinel app on their iPhone.",
    "bad_email": "Enter a valid e-mail address.",
    "bad_provider": "Unknown sign-in provider.",
    "too_many": "Too many linked accounts on this hub.",
}


class IdentityState:
    def __init__(self, hass: HomeAssistant) -> None:
        self.hass = hass
        self.store = idn.IdentityStore()
        self.nonces = idn.NonceBook()
        self._store = Store(hass, 1, STORE_KEY)
        self.keys: dict[str, tit.KeyCache] = {}
        self.cfg: dict[str, Any] = {}
        self._unsub = None

    async def async_load(self) -> None:
        self.store.load(await self._store.async_load())
        self.cfg = await self.hass.async_add_executor_job(self._read_cfg)
        storage = self.hass.config.path(".storage")
        for name, prov in tit.PROVIDERS.items():
            url = (self.cfg.get("jwks_urls") or {}).get(name)
            self.keys[name] = await self.hass.async_add_executor_job(
                lambda p=prov, n=name, u=url: tit.KeyCache(p, cache_path=os.path.join(storage, f"sentinel_link.jwks_{n}.json"), jwks_url=u))
        self._unsub = self.hass.bus.async_listen("hub_mgmt_user_changed", self._on_user_changed)

    def unload(self) -> None:
        if self._unsub:
            self._unsub()
            self._unsub = None

    def _read_cfg(self) -> dict[str, Any]:
        cfg: dict[str, Any] = {"google_audiences": list(const.SIGNIN_GOOGLE_AUDIENCES),
                               "apple_audiences": list(const.SIGNIN_APPLE_AUDIENCES), "jwks_urls": {}}
        path = self.hass.config.path(const.SIGNIN_CONFIG_FILE)
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            return cfg
        except (OSError, ValueError):
            _LOGGER.warning("sign-in config %s is not valid JSON; using the built-in values", path)
            return cfg
        for k in ("google_audiences", "apple_audiences"):
            v = data.get(k)
            if isinstance(v, list) and all(isinstance(x, str) and 0 < len(x) < 200 for x in v):
                cfg[k] = v
        urls = data.get("jwks_urls")
        if isinstance(urls, dict):
            cfg["jwks_urls"] = {k: v for k, v in urls.items() if k in tit.PROVIDERS and isinstance(v, str) and v.startswith("https://")}
        return cfg

    def audiences(self, provider: str) -> list[str]:
        return list(self.cfg.get(f"{provider}_audiences") or [])

    def enabled(self, provider: str) -> bool:
        return provider in tit.PROVIDERS and bool(self.audiences(provider))

    @callback
    def persist(self) -> None:
        if self.store.dirty:
            self.store.dirty = False
            self._store.async_delay_save(self.store.to_dict, 2)

    async def keys_ok(self, provider: str) -> bool:
        """Keys usable (fresh or inside the 48 h grace)?  When not, try one fetch; KeyCache allows at most one per 5 min,
        so this public route can't be used to hammer Google or Apple."""
        k = self.keys.get(provider)
        if k is None:
            return False
        if k.status()["state"] != "unavailable":
            return True

        def warm() -> None:
            try:
                k.get(None)
            except tit.IdTokenError:
                pass
        await self.hass.async_add_executor_job(warm)
        return k.status()["state"] != "unavailable"

    async def check(self, provider: str, token: str, nonce: str) -> tit.Identity:
        """Runs in the executor (key fetch is blocking urllib)."""
        return await self.hass.async_add_executor_job(
            lambda: tit.verify(provider, token, self.audiences(provider), nonce, self.keys[provider]))

    # ---- helpers for hub_mgmt (the portal's commands), so that package never imports this one
    NONCE_TTL = idn.NONCE_TTL
    IdTokenError = tit.IdTokenError
    email_hint = staticmethod(idn.email_hint)

    def household_role(self, user: Any) -> str | None:
        return household_role(self.hass, user)

    @staticmethod
    def role_rules() -> tuple[tuple[str, ...], tuple[str, ...]]:
        return tuple(idn.DEFAULT_ALLOWED_ROLES), tuple(idn.NEVER_ROLES)

    @staticmethod
    def portal_binding(refresh_token_id: str) -> str:
        return idn.session_binding("ha:" + refresh_token_id)

    @callback
    def _on_user_changed(self, event) -> None:
        if event.data.get("action") in ("removed", "deleted", "delete") and event.data.get("user_id"):
            if self.store.forget_user(event.data["user_id"]):
                self.persist()


def _ids(hass: HomeAssistant) -> IdentityState | None:
    return hass.data.get(DATA)


def household_role(hass: HomeAssistant, user: Any) -> str | None:
    gs = hass.data.get("sentinel_link_gateway")
    m = gs.member_for(user) if gs is not None else None
    if m is not None:
        return getattr(m, "role", None)
    return "owner" if getattr(user, "is_owner", False) else ("adult" if getattr(user, "is_admin", False) else None)


def may_sign_in(hass: HomeAssistant, st: Any, ids: IdentityState, user: Any, provider: str) -> bool:
    """Google or Apple named this person: may they come in that way? A link that somebody else put on the support account does not count."""
    return ids.store.allowed(user.id, household_role(hass, user)) and st.made_by_support(user.id, ids.store.linked_by(user.id, provider))


TICKET_TTL, TICKET_TRIES = 300, 5
CODE_TEXT = "Enter the code from your authenticator app, or sign in with your password and code."


def _new_ticket(st, mods: dict[str, str], uid: str, provider: str, sub: str, via: str, **bound: str) -> str:
    """Google or Apple said yes; the authenticator code is still to come.  ``via`` and ``bound`` tie the ticket to the way in it was made for."""
    tk = secrets.token_urlsafe(24)
    st.pending[tk] = {"user_id": uid, "module": next(iter(mods)), "exp": time.time() + TICKET_TTL, "via": via, "provider": provider, "sub": sub,
                      "tries": 0, **bound}
    return tk


async def _finish_ticket(hass: HomeAssistant, st, ids: IdentityState, tk: str, code: Any, via: str, ip: str, outside: bool, record,
                         **bound: str) -> tuple[Any, str, web.Response | None]:
    """Ticket + code -> (user, provider, None), or (None, "", refusal).  Everything that was true when the ticket was made is checked again."""
    restart = _json_err(400, "invalid_ticket", "The sign-in expired or was already used. Start again.")
    akey = tok.address_key(ip, outside)
    if _locked(st, akey):
        return None, "", _json_err(429, "slow_down", "Too many failed attempts. Try again later.")
    t = st.pending.get(tk)
    if not t or t.get("via") != via or t["exp"] < time.time() or any(t.get(k) != v for k, v in bound.items()):
        st.throttle.fail(akey)
        return None, "", restart
    uid, provider = t["user_id"], t["provider"]
    user = await hass.auth.async_get_user(uid)
    if user is None or not user.is_active or ids.store.find(provider, t["sub"]) != uid or not may_sign_in(hass, st, ids, user, provider):
        st.pending.pop(tk, None)
        await record("blocked", user, provider)
        return None, "", _json_err(403, "not_allowed", "This account can't sign in this way. Ask the home owner.")
    if site_only(user, outside):                    # the ticket may have been made on the site
        st.pending.pop(tk, None)
        await record("blocked", user, provider)
        return None, "", _json_err(403, SITE_ONLY, SITE_ONLY_TEXT)
    keys = tok.code_keys(ip, uid, outside)
    if _locked(st, *keys):
        await record("blocked", user, provider)
        return None, "", _json_err(429, "slow_down", "Too many failed attempts. Try again later.")
    if not await check_code(hass, user, t["module"], code):
        for k in keys:
            st.throttle.fail(k)
        t["tries"] += 1
        if t["tries"] >= TICKET_TRIES:
            st.pending.pop(tk, None)
        await record("wrong_2fa", user, provider)
        st.persist()
        return None, "", _json_err(401, "wrong_code", "That code is not right.")
    if st.pending.pop(tk, None) is None:            # the same ticket was used while the code was being checked
        return None, "", restart
    return user, provider, None


def _username(user: Any) -> str | None:
    for cred in getattr(user, "credentials", []) or []:
        if cred.auth_provider_type == "homeassistant":
            return cred.data.get("username")
    return None


# ------------------------------------------------------------------------------------------------ public: nonce, sign-in, methods
class _AppParams:
    @staticmethod
    def parse(st, f: dict[str, Any]) -> tuple[dict[str, str], web.Response | None]:
        p = {k: str(f.get(k, "") or "") for k in ("client_id", "redirect_uri", "code_challenge", "state")}
        if not st.book.clients.get(p["client_id"]) or not st.book.redirect_ok(p["client_id"], p["redirect_uri"]):
            return p, _json_err(401, "invalid_client", "Unknown app or return address")
        if not tok.valid_challenge(p["code_challenge"]):
            return p, _json_err(400, "invalid_request", "PKCE is required: send code_challenge (S256, base64url, 43 characters)")
        if len(p["state"]) > 500:
            return p, _json_err(400, "invalid_request", "state is too long")
        return p, None


class IdTokenNonceView(HomeAssistantView):
    url = f"{AUTH}/idtoken/nonce"
    name = "api:sentinel_link:auth:idtoken_nonce"
    requires_auth = False
    cors_allowed = True

    async def post(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        st, ids = _api(hass), _ids(hass)
        if st is None or ids is None:
            return _json_err(404, "api_disabled", "Sentinel Link API is disabled on this node")
        if _locked(st, _address_key(request)):
            return _json_err(429, "slow_down", "Too many failed attempts. Try again later.")
        p, bad = _AppParams.parse(st, await _form(request))
        if bad:
            return bad
        nid, nonce = ids.nonces.issue(idn.app_binding(p["client_id"], p["code_challenge"]))
        return web.json_response({"nonce_id": nid, "nonce": nonce, "expires_in": idn.NONCE_TTL}, headers=_JSON_HEADERS)


class IdTokenView(HomeAssistantView):
    url = f"{AUTH}/idtoken"
    name = "api:sentinel_link:auth:idtoken"
    requires_auth = False
    cors_allowed = True

    async def post(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        st, ids = _api(hass), _ids(hass)
        if st is None or ids is None:
            return _json_err(404, "api_disabled", "Sentinel Link API is disabled on this node")
        akey = _address_key(request)
        if _locked(st, akey):
            await _record(hass, request, "link_app", "blocked")
            return _json_err(429, "slow_down", "Too many failed attempts. Try again later.")
        f = await _form(request)
        p, bad = _AppParams.parse(st, f)
        if bad:
            st.throttle.fail(akey)
            return bad
        provider = str(f.get("provider", ""))
        if not ids.enabled(provider):
            return _json_err(400, "provider_disabled", "This sign-in method is not available on this hub. Use your password.")
        nonce = ids.nonces.consume(str(f.get("nonce_id", "")), idn.app_binding(p["client_id"], p["code_challenge"]))
        if nonce is None:
            st.throttle.fail(akey)
            await _record(hass, request, "link_app", "wrong_provider_token", method=provider)
            st.persist()
            return _json_err(400, "invalid_nonce", "The sign-in expired or was already used. Start again.")
        try:
            who = await ids.check(provider, str(f.get("id_token", "")), nonce)
        except tit.IdTokenError as e:
            if e.code == "keys_unavailable":
                await _record(hass, request, "link_app", "keys_unavailable", method=provider)
                return _json_err(503, "keys_unavailable", "Google or Apple can't be reached from this hub. Sign in with your password.")
            st.throttle.fail(akey)
            st.log(None, None, "auth:idtoken", p["client_id"], "failed", {"provider": provider, "reason": e.code})
            await _record(hass, request, "link_app", "wrong_provider_token", method=provider)
            st.persist()
            return _json_err(401, "invalid_token", "That sign-in could not be checked. Try again or use your password.")

        uid = ids.store.find(provider, who.sub)
        if uid is None and provider == "google":
            uid = ids.store.bind_pending(provider, who.sub, who.email, who.email_verified)
            if uid is not None:
                ids.persist()
                u = await hass.auth.async_get_user(uid)
                await _record(hass, request, "link_app", "link", user=u, method=provider)
                st.log(u, None, "identity:link", provider, "ok", {"email_hint": idn.email_hint(who.email), "how": "email"})
        if uid is None:
            st.throttle.fail(akey)
            await _record(hass, request, "link_app", "not_linked", method=provider)
            st.persist()
            return _json_err(401, "not_linked", "This account is not linked to anyone on this hub. Sign in with your password, "
                                                "or ask the home owner to link it.")
        user = await hass.auth.async_get_user(uid)
        if user is None or user.system_generated or not user.is_active:
            await _record(hass, request, "link_app", "blocked", user=user, method=provider)
            return _json_err(403, "inactive", "This account is disabled.")
        if _locked(st, _password_keys(request, (_username(user) or uid).casefold())[0]):
            await _record(hass, request, "link_app", "blocked", user=user, method=provider)
            return _json_err(429, "slow_down", "Too many failed attempts. Try again later.")
        if not may_sign_in(hass, st, ids, user, provider):
            await _record(hass, request, "link_app", "blocked", user=user, method=provider)
            return _json_err(403, "not_allowed", "Google and Apple sign-in are turned off for this person. Ask the home owner.")
        if site_only(user, _outside(request)):
            await _record(hass, request, "link_app", "blocked", user=user, method=provider)
            return _json_err(403, SITE_ONLY, SITE_ONLY_TEXT)
        mods = await mfa_modules(hass, user)
        if mods:
            # 403 on purpose: an app that does not know the ticket shows the text and offers the password page, which asks for the code
            tk = _new_ticket(st, mods, uid, provider, who.sub, "idtoken", client_id=p["client_id"], redirect_uri=p["redirect_uri"], challenge=p["code_challenge"])
            return _json_err(403, "mfa_required", "This account uses two-step sign-in. " + CODE_TEXT, ticket=tk, expires_in=TICKET_TTL)
        if _outside(request):
            st.log(user, None, "auth:idtoken", p["client_id"], "failed", {"provider": provider, "reason": NEEDS_2FA})
            await _record(hass, request, "link_app", NEEDS_2FA, user=user, method=provider)
            st.persist()
            return _json_err(403, NEEDS_2FA, REFUSED_TEXT)
        return await _app_signed_in(hass, st, request, user, p, provider)


async def _app_signed_in(hass: HomeAssistant, st, request: web.Request, user: Any, p: dict[str, str], provider: str) -> web.Response:
    code = st.book.new_code(p["client_id"], p["redirect_uri"], p["code_challenge"], user.id, method=provider)
    st.log(user, st.role_for(user), "auth:authorize", p["client_id"], "ok", {"method": provider})
    await _record(hass, request, "link_app", "success", user=user, method=provider)
    st.persist()
    out = {"code": code}
    if p["state"]:
        out["state"] = p["state"]
    return web.json_response(out, headers=_JSON_HEADERS)


class IdTokenCodeView(HomeAssistantView):
    """The authenticator code after Google or Apple."""

    url = f"{AUTH}/idtoken/code"
    name = "api:sentinel_link:auth:idtoken_code"
    requires_auth = False
    cors_allowed = True

    async def post(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        st, ids = _api(hass), _ids(hass)
        if st is None or ids is None:
            return _json_err(404, "api_disabled", "Sentinel Link API is disabled on this node")
        f = await _form(request)
        p, bad = _AppParams.parse(st, f)
        if bad:
            st.throttle.fail(_address_key(request))
            return bad

        async def record(outcome, user, provider):
            await _record(hass, request, "link_app", outcome, user=user, method=provider)
        user, provider, bad = await _finish_ticket(hass, st, ids, str(f.get("ticket", "")), f.get("code"), "idtoken", _ip(request), _outside(request), record,
                                                   client_id=p["client_id"], redirect_uri=p["redirect_uri"], challenge=p["code_challenge"])
        return bad if bad is not None else await _app_signed_in(hass, st, request, user, p, provider)


class MethodsView(HomeAssistantView):
    """Which sign-in methods this hub offers.  Per hub, never per person (that would tell who has a link)."""

    url = f"{AUTH}/methods"
    name = "api:sentinel_link:auth:methods"
    requires_auth = False
    cors_allowed = True

    async def get(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        ids = _ids(hass)
        out: dict[str, Any] = {"password": True, "google": False, "apple": False, "whatsapp": False}
        if _api(hass) is not None and ids is not None:
            for name in tit.PROVIDERS:
                out[name] = ids.enabled(name) and await ids.keys_ok(name)
        return web.json_response(out, headers=_JSON_HEADERS)


# ------------------------------------------------------------------------------------------------ signed in: link management
class IdentitiesView(_Base):
    url = f"{AUTH}/identities"
    name = "api:sentinel_link:auth:identities"

    async def _ctx2(self, request: web.Request):
        """Like _Base._ctx, but a household member (gateway v2 role, no Link v1 role) may manage their OWN links."""
        hass: HomeAssistant = request.app["hass"]
        st = _api(hass)
        if st is None:
            return _err(404, "api_disabled", "Sentinel Link API is disabled on this node")
        token = _bearer(request)
        auth = await st.authenticate(token, request) if token else None
        if auth is None:
            resp = _err(401, "unauthorized", "Missing, invalid, expired or revoked Sentinel Link token")
            resp.headers["WWW-Authenticate"] = 'Bearer realm="Sentinel Link"'
            return resp
        user, rec, role = auth
        request["sl_token"] = rec
        if role is None and not st.may_hold_tokens(user):
            return _err(403, "no_role", "No API role is assigned to this user")
        c = (hass, st, user, role)
        ids = _ids(c[0])
        if ids is None:
            return _err(404, "unavailable", "Sign-in links are not available")
        return (*c, ids)

    @staticmethod
    def _is_admin(st, user: Any, role: str | None, request: web.Request) -> bool:
        return st.rbac().is_admin_role(role) and st.manages_people(user) and "users:write" in ((request.get("sl_token") or {}).get("scopes") or [])

    async def get(self, request: web.Request) -> web.Response:
        c = await self._ctx2(request)
        if isinstance(c, web.Response):
            return c
        hass, st, user, role, ids = c
        target = request.query.get("user_id") or user.id
        if target != user.id and not (st.rbac().is_admin_role(role) and st.manages_people(user)):
            return _err(403, "forbidden", "Admin role required")
        tu = await hass.auth.async_get_user(target)
        if tu is None or st.hides(user, target):
            return _err(404, "not_found", "No such person")
        return web.json_response({"user_id": target, "links": ids.store.for_user(target),
                                  "allowed": ids.store.allowed(target, household_role(hass, tu)),
                                  "two_step": bool(await mfa_modules(hass, tu)),
                                  "providers": {n: ids.enabled(n) for n in tit.PROVIDERS}}, headers=_JSON_HEADERS)

    async def _step_up(self, hass, st, user, password: Any, request: web.Request) -> web.Response | None:
        """Linking, unlinking and allowing need the acting person's own password, every time."""
        uname = _username(user)
        ukey = (uname or user.id).casefold()
        if _locked(st, *_password_keys(request, ukey)):
            return _err(429, "slow_down", "Too many failed attempts. Try again later.")
        ok, _why = (await check_password(hass, uname, str(password or ""))) if uname else (None, "bad")
        if ok is None or ok.id != user.id:
            _failed_password(st, request, ukey)
            await _record(hass, request, "link_app", "wrong_password", user=user)
            st.persist()
            return _err(401, "step_up_failed", "Enter your own password to change sign-in methods.")
        return None

    async def post(self, request: web.Request) -> web.Response:
        c = await self._ctx2(request)
        if isinstance(c, web.Response):
            return c
        hass, st, user, role, ids = c
        try:
            b = await request.json()
        except ValueError:
            return _err(400, "invalid_body", "Body must be JSON")
        if not isinstance(b, dict):
            return _err(400, "invalid_body", "Body must be an object")
        action = b.get("action")
        rec = request.get("sl_token") or {}
        binding = idn.session_binding(rec.get("refresh_id") or rec.get("id") or "")

        if action == "nonce":           # for a self-link: bound to this session
            nid, nonce = ids.nonces.issue(binding)
            return web.json_response({"nonce_id": nid, "nonce": nonce, "expires_in": idn.NONCE_TTL}, headers=_JSON_HEADERS)

        target = str(b.get("user_id") or user.id)
        if target != user.id and not self._is_admin(st, user, role, request):
            return _err(403, "forbidden", "Admin role and the 'users:write' scope are needed to change another person's sign-in")
        tu = await hass.auth.async_get_user(target)
        if tu is None or tu.system_generated:
            return _err(404, "not_found", "No such person")
        no = st.account_refusal(user, tu)
        if no is not None:
            st.log(user, role, f"identity:{str(action)[:20]}", target, "denied", {"reason": no[1]})
            return _err(*no)
        provider = str(b.get("provider") or "")
        if action in ("link_self", "link_email", "unlink") and provider not in idn.PROVIDERS:
            return _err(400, "bad_provider", _ERR_TEXT["bad_provider"])
        if action not in ("link_self", "link_email", "unlink", "allow"):
            return _err(400, "invalid_action", "action must be nonce, link_self, link_email, unlink or allow")
        if action == "allow" and target == user.id:
            return _err(403, "forbidden", "Only the home owner or an admin can turn this on for a person")
        if action == "allow" and not self._is_admin(st, user, role, request):
            return _err(403, "forbidden", "Admin role required")
        if action == "link_self" and target != user.id:
            return _err(400, "invalid_action", "A person links their own account; use link_email for someone else")

        if action == "link_self":
            # check the provider token BEFORE asking for the password, so a bad token never costs a password try
            if not ids.enabled(provider):
                return _err(400, "provider_disabled", "This sign-in method is not available on this hub")
            nonce = ids.nonces.consume(str(b.get("nonce_id", "")), binding)
            if nonce is None:
                return _err(400, "invalid_nonce", "The link request expired or was already used. Start again.")
            try:
                who = await ids.check(provider, str(b.get("id_token", "")), nonce)
            except tit.IdTokenError as e:
                st.log(user, role, "identity:link", provider, "failed", {"reason": e.code})
                await _record(hass, request, "link_app", "keys_unavailable" if e.code == "keys_unavailable" else "wrong_provider_token",
                              user=user, method=provider)
                return _err(503 if e.code == "keys_unavailable" else 401, e.code, "That sign-in could not be checked. Try again.")
        bad = await self._step_up(hass, st, user, b.get("password"), request)
        if bad:
            return bad

        if action == "link_self":
            err = ids.store.link_self(user.id, provider, who.sub, who.email)
            outcome, info = "link", {"email_hint": idn.email_hint(who.email), "how": "self"}
        elif action == "link_email":
            err = ids.store.link_pending(target, provider, str(b.get("email") or ""), user.id)
            outcome, info = "link_pending", {"how": "email"}
        elif action == "unlink":
            gone = ids.store.unlink(target, provider)
            err = None if gone else "not_linked"
            if gone:
                st.close_tokens(st.book.revoke_user_method(target, provider))
                for rt_id in ids.store.take_portal_sessions(target, provider):          # as the portal does
                    if (rt := hass.auth.async_get_refresh_token(rt_id)) is not None:
                        hass.auth.async_remove_refresh_token(rt)
            outcome, info = "unlink", {}
        else:
            ids.store.set_allowed(target, bool(b.get("allowed")))
            err, outcome, info = None, None, {"allowed": bool(b.get("allowed"))}
        if err:
            st.log(user, role, f"identity:{action}", target, "failed", {"provider": provider, "reason": err})
            st.persist()
            status = 404 if err == "not_linked" else 409 if err in ("already_linked", "used_by_other", "email_pending_for_other") else 400
            return _err(status, err, _ERR_TEXT.get(err, "Nothing is linked for that provider."))
        ids.persist()
        st.log(user, role, f"identity:{action}", target, "ok", {"provider": provider or None, **info})
        if outcome:
            await _record(hass, request, "link_app", outcome, user=tu, method=provider, kind="identity")
        st.persist()
        return web.json_response({"user_id": target, "links": ids.store.for_user(target),
                                  "allowed": ids.store.allowed(target, household_role(hass, tu))}, headers=_JSON_HEADERS)


# ------------------------------------------------------------------------------------------------ node portal (TEZ-790 H2)
_PORTAL_CLIENT_RE = re.compile(r"^http://(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?/$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _from_portal(request: web.Request) -> bool:
    """The node portal runs on the host network and calls the loopback core directly.  Everything nginx forwards carries
    X-Sentinel-Client-IP (ha-proxy.inc), and nginx also answers 404 for these paths, so only the portal gets through."""
    return request.remote in ("127.0.0.1", "::1") and not request.headers.get("X-Sentinel-Client-IP")


def _portal_ip(request: web.Request) -> str:
    """The real browser address, as the portal reports it.  "portal" = it could not be read, which counts as the internet."""
    v = request.headers.get("X-Tez-Client-IP", "")
    try:
        import ipaddress
        return str(ipaddress.ip_address(v))
    except ValueError:
        return "portal"


class PortalNonceView(HomeAssistantView):
    """POST {binding}: binding = sha256 hex of a secret only the portal holds (it never reaches the browser)."""

    url = f"{AUTH}/portal/nonce"
    name = "api:sentinel_link:auth:portal_nonce"
    requires_auth = False
    cors_allowed = False

    async def post(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        ids = _ids(hass)
        if ids is None or not _from_portal(request):
            return web.json_response({"message": "Not found"}, status=404)
        f = await _form(request)
        binding = str(f.get("binding", ""))
        if not _HEX64.fullmatch(binding):
            return _json_err(400, "invalid_request", "binding must be 64 hex characters")
        provider = str(f.get("provider", "google"))
        if not ids.enabled(provider) or not await ids.keys_ok(provider):
            return _json_err(404, "provider_disabled", "This sign-in method is not available on this hub. Use your password.")
        nid, nonce = ids.nonces.issue(idn.session_binding("portal:" + binding))
        return web.json_response({"nonce_id": nid, "nonce": nonce, "expires_in": idn.NONCE_TTL}, headers=_JSON_HEADERS)


class PortalIdTokenView(HomeAssistantView):
    """POST {secret, nonce_id, provider, id_token, client_id} -> {refresh_token, access_token, expires_in, username}.

    The portal's password sign-in ends with HA tokens for the portal's client id (HA login flow); a portal session is
    always an HA refresh token held by the portal, never by the browser.  This route ends the same way, for a person
    whose Google/Apple account is linked, so the portal keeps one session type and hub_mgmt keeps enforcing roles."""

    url = f"{AUTH}/portal/idtoken"
    name = "api:sentinel_link:auth:portal_idtoken"
    requires_auth = False
    cors_allowed = False

    async def post(self, request: web.Request) -> web.Response:
        import hashlib
        hass: HomeAssistant = request.app["hass"]
        st, ids = _api(hass), _ids(hass)
        if ids is None or st is None or not _from_portal(request):
            return web.json_response({"message": "Not found"}, status=404)
        ip = _portal_ip(request)
        f = await _form(request)
        provider, client_id = str(f.get("provider", "")), str(f.get("client_id", ""))
        if not _PORTAL_CLIENT_RE.fullmatch(client_id):
            return _json_err(400, "invalid_client", "Unknown portal client")
        outside = from_internet(ip)
        akey = tok.address_key(ip, outside)
        if _locked(st, akey):
            return _json_err(429, "slow_down", "Too many failed attempts. Try again later.")
        if not ids.enabled(provider):
            return _json_err(400, "provider_disabled", "This sign-in method is not available on this hub. Use your password.")
        binding = hashlib.sha256(str(f.get("secret", "")).encode()).hexdigest()
        nonce = ids.nonces.consume(str(f.get("nonce_id", "")), idn.session_binding("portal:" + binding))
        hist = _PortalReq(request, ip)
        if nonce is None:
            st.throttle.fail(akey)
            await _record(hass, hist, "portal", "wrong_provider_token", method=provider)
            st.persist()
            return _json_err(400, "invalid_nonce", "The sign-in expired or was already used. Start again.")
        try:
            who = await ids.check(provider, str(f.get("id_token", "")), nonce)
        except tit.IdTokenError as e:
            if e.code == "keys_unavailable":
                await _record(hass, hist, "portal", "keys_unavailable", method=provider)
                return _json_err(503, "keys_unavailable", "Google can't be reached from this hub. Sign in with your password.")
            st.throttle.fail(akey)
            await _record(hass, hist, "portal", "wrong_provider_token", method=provider)
            st.persist()
            return _json_err(401, "invalid_token", "That sign-in could not be checked. Try again or use your password.")
        uid = ids.store.find(provider, who.sub)
        if uid is None and provider == "google":
            uid = ids.store.bind_pending(provider, who.sub, who.email, who.email_verified)
            if uid is not None:
                ids.persist()
                await _record(hass, hist, "portal", "link", user=await hass.auth.async_get_user(uid), method=provider, kind="identity")
        if uid is None:
            st.throttle.fail(akey)
            await _record(hass, hist, "portal", "not_linked", method=provider)
            st.persist()
            return _json_err(401, "not_linked", "This Google account is not linked to anyone on this hub. Sign in with your "
                                                "password, or ask the home owner to link it.")
        user = await hass.auth.async_get_user(uid)
        if user is None or user.system_generated or not user.is_active:
            await _record(hass, hist, "portal", "blocked", user=user, method=provider)
            return _json_err(403, "inactive", "This account is disabled.")
        if _locked(st, tok.password_keys(ip, (_username(user) or uid).casefold(), outside)[0]):
            await _record(hass, hist, "portal", "blocked", user=user, method=provider)
            return _json_err(429, "slow_down", "Too many failed attempts. Try again later.")
        if not may_sign_in(hass, st, ids, user, provider):
            await _record(hass, hist, "portal", "blocked", user=user, method=provider)
            return _json_err(403, "not_allowed", "Google sign-in is turned off for this person. Ask the home owner.")
        if site_only(user, outside):        # the session is made here, not in the hub's sign-in flow, so the hub's own check does not see it
            await _record(hass, hist, "portal", "blocked", user=user, method=provider)
            return _json_err(403, SITE_ONLY, SITE_ONLY_TEXT)
        mods = await mfa_modules(hass, user)
        if mods:            # the portal keeps the ticket, as it keeps the sign-in flow after a password, and asks for the code
            tk = _new_ticket(st, mods, uid, provider, who.sub, "portal", secret=binding, portal_client=client_id)
            return _json_err(403, "mfa_required", "This account uses two-step sign-in. " + CODE_TEXT, ticket=tk, expires_in=TICKET_TTL,
                             username=_username(user) or "")
        if outside:
            await _record(hass, hist, "portal", NEEDS_2FA, user=user, method=provider)
            st.log(user, None, "auth:portal", "portal", "failed", {"method": provider, "reason": NEEDS_2FA})
            st.persist()
            return _json_err(403, NEEDS_2FA, REFUSED_TEXT)
        return await _portal_signed_in(hass, st, ids, hist, user, provider, client_id, ip)


async def _portal_signed_in(hass: HomeAssistant, st, ids: IdentityState, hist: Any, user: Any, provider: str, client_id: str, ip: str) -> web.Response:
    from datetime import timedelta
    rt = await hass.auth.async_create_refresh_token(user, client_id=client_id, access_token_expiration=timedelta(minutes=30))
    access = hass.auth.async_create_access_token(rt, ip if ip != "portal" else None)
    ids.store.note_portal_session(user.id, provider, rt.id)
    ids.persist()
    await _record(hass, hist, "portal", "success", user=user, method=provider)
    st.log(user, st.role_for(user), "auth:portal", "portal", "ok", {"method": provider})
    st.persist()
    return web.json_response({"refresh_token": rt.token, "access_token": access, "expires_in": 1800,
                              "username": _username(user) or ""}, headers=_JSON_HEADERS)


class PortalIdTokenCodeView(HomeAssistantView):
    """POST {secret, client_id, ticket, code} -> the same answer as PortalIdTokenView, after the authenticator code."""

    url = f"{AUTH}/portal/idtoken/code"
    name = "api:sentinel_link:auth:portal_idtoken_code"
    requires_auth = False
    cors_allowed = False

    async def post(self, request: web.Request) -> web.Response:
        import hashlib
        hass: HomeAssistant = request.app["hass"]
        st, ids = _api(hass), _ids(hass)
        if ids is None or st is None or not _from_portal(request):
            return web.json_response({"message": "Not found"}, status=404)
        ip = _portal_ip(request)
        f = await _form(request)
        hist = _PortalReq(request, ip)

        async def record(outcome, user, provider):
            await _record(hass, hist, "portal", outcome, user=user, method=provider)
        client_id = str(f.get("client_id", ""))
        user, provider, bad = await _finish_ticket(hass, st, ids, str(f.get("ticket", "")), f.get("code"), "portal", ip, from_internet(ip), record,
                                                   secret=hashlib.sha256(str(f.get("secret", "")).encode()).hexdigest(), portal_client=client_id)
        return bad if bad is not None else await _portal_signed_in(hass, st, ids, hist, user, provider, client_id, ip)


class _PortalReq:
    """What _record needs from a request, with the browser address the portal reported."""

    def __init__(self, request: web.Request, ip: str) -> None:
        self.headers = {"User-Agent": request.headers.get("X-Tez-User-Agent", "")[:300],
                        "X-Sentinel-Client-IP": ip if ip != "portal" else ""}
        self.remote = "127.0.0.1"


IDTOKEN_VIEWS = (IdTokenNonceView, IdTokenView, IdTokenCodeView, MethodsView, IdentitiesView, PortalNonceView, PortalIdTokenView, PortalIdTokenCodeView)


async def async_setup_identity(hass: HomeAssistant) -> IdentityState:
    ids = hass.data.get(DATA)
    if ids is None:
        ids = IdentityState(hass)
        await ids.async_load()
        hass.data[DATA] = ids
    return ids

