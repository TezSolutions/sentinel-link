"""Passkey as the second step of a portal sign-in (TEZ-1018).  The Link sign-in page has its part in passkey_page.py.

Who has which passkey, and the check, belong to Hub Mgmt (hub_mgmt/passkeys.py); without it nothing is offered here and the code stays.
A passkey stands where the authenticator code stands and nowhere else: after the password or Google, with the same limits.

  POST portal/passkey   {action: "start",  client_id, address, flow | ticket + secret}          -> {options}      (portal only)
  POST portal/passkey   {action: "finish", client_id, address, flow | ticket + secret, answer}  -> the hub tokens of a portal session

``flow``: the hub's own sign-in after the right password, where it waits for the code.  ``ticket``: the same after Google (idtoken.py).
"""
from __future__ import annotations

import logging
import time
from ipaddress import ip_address
from typing import Any

from aiohttp import web
from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant
from homeassistant.util.network import is_local

from . import tokens as tok
from .auth import AUTH, SITE_ONLY, SITE_ONLY_TEXT, _form, _json_err, _locked, _record, from_internet, site_only
from .idtoken import _PORTAL_CLIENT_RE, _finish_ticket, _from_portal, _ids, _portal_ip, _portal_signed_in, _PortalReq
from .passkey_page import FAILED_TEXT, service
from .views import _JSON_HEADERS, _api

_LOGGER = logging.getLogger(__name__)
FLOW_TTL = 300              # the hub's own limit for the step after the password


# ------------------------------------------------------------------ portal, after the password: the hub's own sign-in, waiting for the code
def waiting_flow(hass: HomeAssistant, flow_id: Any) -> Any:
    """The hub's sign-in object, only while it waits for the code of a known person."""
    flow = getattr(hass.auth.login_flow, "_progress", {}).get(flow_id) if isinstance(flow_id, str) and flow_id else None
    try:
        if flow is None or flow.user is None or flow.credential is None or flow.cur_step.get("step_id") != "mfa":
            return None
        return flow if time.time() - flow.created_at.timestamp() < FLOW_TTL else None
    except AttributeError:          # a hub version whose sign-in looks different: no passkey, the code works as always
        _LOGGER.warning("Passkeys at sign-in are off: this hub version is not known")
        return None


def end_flow(hass: HomeAssistant, flow: Any) -> bool:
    """False when somebody else ended it first."""
    if hass.auth.login_flow._progress.get(flow.flow_id) is not flow:  # noqa: SLF001
        return False
    hass.auth.login_flow.async_abort(flow.flow_id)
    return True


def not_from_here(user: Any, ip: str, outside: bool) -> bool:
    """A "local only" account away from the site.  After the password the hub's own rule holds, which does not take the tailnet for the site
    (TEZ-1068): a passkey must not open what the code does not."""
    if site_only(user, outside):
        return True
    try:
        return bool(user is not None and user.local_only) and not is_local(ip_address(ip))
    except ValueError:          # the address could not be read
        return True


class PortalPasskeyView(HomeAssistantView):
    """nginx answers 404 for /auth/portal/, and _from_portal() refuses everybody but the portal on this node."""

    url = f"{AUTH}/portal/passkey"
    name = "api:sentinel_link:auth:portal_passkey"
    requires_auth = False
    cors_allowed = False

    async def post(self, request: web.Request) -> web.Response:
        import hashlib
        hass: HomeAssistant = request.app["hass"]
        st, ids, svc = _api(hass), _ids(hass), service(hass)
        if st is None or ids is None or svc is None or not _from_portal(request):
            return web.json_response({"message": "Not found"}, status=404)
        f, ip = await _form(request), _portal_ip(request)
        client_id, address, action = str(f.get("client_id", "")), svc.address_of(f.get("address")), f.get("action")
        if not _PORTAL_CLIENT_RE.fullmatch(client_id) or action not in ("start", "finish"):
            return _json_err(400, "invalid_request", "Unknown portal client or action")
        outside, hist = from_internet(ip), _PortalReq(request, ip)
        ticket, secret = str(f.get("ticket") or ""), hashlib.sha256(str(f.get("secret", "")).encode()).hexdigest()
        gone = _json_err(401, "invalid_ticket", "The sign-in expired or was already used. Start again.")

        flow = None
        if ticket:
            bound, t = "ticket:" + ticket, st.pending.get(ticket)
            if not t or t.get("via") != "portal" or t.get("secret") != secret or t.get("portal_client") != client_id or t["exp"] < time.time():
                return gone
            user = await hass.auth.async_get_user(t["user_id"])
        else:
            flow = waiting_flow(hass, f.get("flow"))
            if flow is None:
                return gone
            bound, user = "flow:" + flow.flow_id, await hass.auth.async_get_user(flow.user.id)

        refused = site_only(user, outside) if ticket else not_from_here(user, ip, outside)
        if action == "start":
            opts = None if refused else await svc.ask("signin", user, address, bound)
            return web.json_response({"options": opts}, headers=_JSON_HEADERS)

        async def check(person: Any) -> bool:
            return await svc.check(f.get("answer"), "signin", person, address, bound)

        async def record(outcome: str, person: Any, _provider: str | None = None) -> None:
            await _record(hass, hist, "portal", outcome, user=person, method="passkey")

        if ticket:
            user, provider, bad = await _finish_ticket(hass, st, ids, ticket, None, "portal", ip, outside, record, check=check,
                                                       secret=secret, portal_client=client_id)
            return bad if bad is not None else await _portal_signed_in(hass, st, ids, hist, user, provider, client_id, ip, method="passkey")

        if user is None or not user.is_active:
            end_flow(hass, flow)
            await record("blocked", user)
            return _json_err(403, "inactive", "This account is disabled.")
        if refused:
            end_flow(hass, flow)
            await record("blocked", user)
            return _json_err(403, SITE_ONLY, SITE_ONLY_TEXT)
        keys = tok.code_keys(ip, user.id, outside)
        if _locked(st, *keys):
            await record("blocked", user)
            return _json_err(429, "slow_down", "Too many failed attempts. Try again later.")
        if not await check(user):
            for k in keys:
                st.throttle.fail(k)
            flow.invalid_mfa_times += 1             # one count with the wrong codes of this sign-in
            over = flow.invalid_mfa_times >= getattr(hass.auth.get_auth_mfa_module("totp"), "MAX_RETRY_TIME", 5)
            if over:
                end_flow(hass, flow)
            await record("wrong_2fa", user)
            st.persist()
            return gone if over else _json_err(401, "wrong_passkey", FAILED_TEXT)
        if not end_flow(hass, flow):
            return gone
        return await _portal_signed_in(hass, st, ids, hist, user, None, client_id, ip, method="passkey", credential=flow.credential)


PASSKEY_VIEWS = (PortalPasskeyView,)
