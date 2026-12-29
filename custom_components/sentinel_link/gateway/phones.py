"""Home Sentinel phones (TEZ-671 P4, plan section 5.1): the built-in app registration and "Add phone" invites.

  POST /api/sentinel_link/v1/gateway/phones/invites   owner: {"user_id"} -> one-time code + pairing QR
  POST /api/sentinel_link/v1/gateway/devices/{webhook_id}/session   {"proof"}: a known phone after a new sign-in (views.py)

An invite lets ONE household member sign in on ONE new phone without the owner's password: the owner shows
the QR in the portal (People > Add phone), the phone scans it, pins the hub key from the QR and opens the
sign-in page with ``invite=<code>``. The code is single use, lasts 10 minutes, is bound to that member, and
only the Home Sentinel app may use it. Tez Support and Agent members can never get one (they have no phone
role, plan section 9).

The QR text must match Home Sentinel's ``Pairing.toQr`` / ``fromQr``: both sides test the same vectors.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
from typing import Any
from urllib.parse import quote

# Pure helpers import nothing from the package, so tests load this file on its own (like push.py, audit.py).
API_PATH = "/api/sentinel_link/v1"
OWNER, ADULT, CHILD, GUEST = "owner", "adult", "child", "guest"      # gateway/policy.py role names

HS_CLIENT_ID = "in.tezsolutions.homesentinel"
HS_CLIENT_NAME = "Sentinel"
HS_REDIRECT = "in.tezsolutions.homesentinel://oauth"
QR_SCHEME = "in.tezsolutions.homesentinel"
INVITE_ROLES = frozenset({OWNER, ADULT, CHILD, GUEST})
#: Google and Apple replace the password on a phone the hub already knows. They never add a new phone (TEZ-790: first
#: pairing needs the "Add phone" code).
PROVIDER_METHODS = frozenset({"google", "apple"})


def session_proof(push_key: str, access_token: str) -> str:
    """What a phone sends to be tied to a new session: HMAC-SHA256 of its access token with the push key it got once, at
    registration. It proves "same phone" and works for that one session only. Same vector as the app's PhoneSessionTest."""
    key = base64.urlsafe_b64decode(push_key + "=" * (-len(push_key) % 4))
    mac = hmac.new(key, access_token.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


def session_proof_ok(push_key: str, access_token: str, proof: Any) -> bool:
    return isinstance(proof, str) and hmac.compare_digest(session_proof(push_key, access_token).encode(), proof.encode())


def portal_mark(webhook_id: str) -> str:
    """How the portal page inside the app names its phone: ``SentinelPhone/<mark>`` in the web view's user agent. It is made
    from the phone's webhook id, which only the hub and that phone know, and says nothing about it. It is no proof and
    opens nothing: it only decides which portal sessions end with the phone. Same vector as the app's PortalTest."""
    return hashlib.sha256(b"sentinel-portal-phone:" + webhook_id.encode()).hexdigest()[:32]


def may_register(book: Any, rec: dict[str, Any]) -> bool:
    """False for a session that was started with Google or Apple."""
    session = book.tokens.get(rec.get("refresh_id") or "") or {}
    return session.get("method") not in PROVIDER_METHODS

#: The hub's public name for use away from home, written by `tez-update remote-route enable` (plan section 6). No file: LAN only.
REMOTE_HOST_FILE = ".storage/sentinel_link.remote_host"
_REMOTE_HOST_RE = re.compile(r"(?=.{4,253}\Z)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z][a-z0-9-]*[a-z0-9]\Z")


def read_remote_host(path: str) -> str | None:
    """The public name in ``path``, or None when there is none or it is not a DNS name (the app would refuse the QR)."""
    try:
        with open(path, encoding="utf-8") as f:
            v = f.read(300).strip()
    except (OSError, UnicodeDecodeError):
        return None
    return v if _REMOTE_HOST_RE.match(v) else None


def ensure_client(book: Any) -> bool:
    """Register the Home Sentinel app if it is missing or changed. Returns True when the book changed."""
    c = book.clients.get(HS_CLIENT_ID)
    if c and c.get("name") == HS_CLIENT_NAME and c.get("redirect_uris") == [HS_REDIRECT]:
        return False
    return not book.save_client(HS_CLIENT_ID, HS_CLIENT_NAME, [HS_REDIRECT])


def _enc(s: str) -> str:
    return quote(s, safe="-._~")


def pair_qr(node_id: str, host: str, port: int, fp: str, *, fp2: str | None = None, remote: str | None = None,
            code: str | None = None, api: str = API_PATH) -> str:
    """Same field order and escaping as the app's Pairing.toQr."""
    q = f"{QR_SCHEME}://pair?id={_enc(node_id)}&h={_enc(host)}&p={int(port)}&fp={_enc(fp)}"
    if fp2:
        q += f"&fp2={_enc(fp2)}"
    if remote:
        q += f"&r={_enc(remote)}"
    if code:
        q += f"&c={_enc(code)}"
    return q + f"&api={_enc(api)}"


def invite_target_error(member: Any, user: Any, by: Any, *, support: bool, manages: bool) -> str | None:
    """Why `by` cannot make a phone setup code for this hub user, or None. The code signs in as its person, so for somebody else it needs the
    right to manage that account (`manages`, TEZ-1075), and for an administrator an administrator. support: the Tez Solutions support account."""
    if user is None or not getattr(user, "is_active", False):
        return "no active hub user with that id"
    if getattr(user, "system_generated", False):
        return "system users cannot have a phone"
    if support:
        return "the support account cannot have a phone"
    if member is None or member.role not in INVITE_ROLES:
        return "only owner, adult, child and guest members can have a phone"
    if user.id == by.id:
        return None
    if getattr(user, "is_admin", False):         # nobody "manages" an administrator's account, not even another administrator
        return None if getattr(by, "is_admin", False) else "only an administrator can add a phone for an administrator"
    return None if manages else "you can add a phone only for yourself and for people whose account you can manage"


def invite_error(hass: Any, gs: Any, target: Any, by: Any) -> str | None:
    """invite_target_error with what the hub knows about both people. Every door asks here."""
    api = (hass.data.get("hub_mgmt") or {}).get("user_api")
    if target is None:
        manages = False
    elif hasattr(api, "manages_account"):
        manages = api.manages_account(by, target)
    else:                                         # a hub without (or with an older) hub_mgmt
        manages = bool(getattr(by, "is_admin", False))
    return invite_target_error(gs.member_for(target) if target else None, target, by,
                               support=target is not None and gs.is_support(target.id), manages=manages)


def advertised(hass: Any) -> dict[str, Any] | None:
    """What the hub advertises on the LAN now (address, pins), or None when discovery is off."""
    from ..api import discovery
    ad = hass.data.get(discovery._DATA_KEY)   # noqa: SLF001 - same package
    if ad is None or not ad.addrs or not ad.fp:
        return None
    return {"node_id": ad.node_id, "host": ad.addrs[0], "port": discovery.PORT, "fp": ad.fp, "fp2": getattr(ad, "fp2", None)}


class InviteError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code = status, code


async def make_invite(hass: Any, gs: Any, target: Any, by: Any) -> dict[str, Any]:
    """The "Add phone" code for one person: used by the gateway API and by the portal's Phones page."""
    from ..api import discovery
    why = invite_error(hass, gs, target, by)
    if why:
        raise InviteError(400, "not_allowed", why)
    ad = advertised(hass)
    if ad is None:
        raise InviteError(409, "not_advertised", "The hub is not advertising on the LAN yet (no address or key): try again in a minute")
    ensure_client(gs.api.book)
    code, exp = gs.api.book.new_invite(target.id, by.id)
    # read at each invite, so turning the remote route on or off needs no hub restart
    remote = await hass.async_add_executor_job(read_remote_host, hass.config.path(REMOTE_HOST_FILE))
    member = gs.member_for(by)
    gs.log(actor_id=by.id, actor=by.name, role=member.role if member else None, kind="admin", command="gateway/phones/invites",
           result="ok", detail={"user_id": target.id})
    return {"user_id": target.id, "expires_at": exp, "expires_in": int(exp - time.time()),
            "qr": pair_qr(ad["node_id"], ad["host"], ad["port"], ad["fp"], fp2=ad["fp2"], remote=remote, code=code),
            "short_pin": discovery.short_pin(ad["fp"]), "host": ad["host"]}


def _views() -> list[type]:
    from aiohttp import web

    from .views import _GwBase, _err, _H, _read

    class PhoneInvitesView(_GwBase):
        url = "/api/sentinel_link/v1/gateway/phones/invites"
        name = "api:sentinel_link:gateway:phones:invites"

        async def post(self, request):
            c = await self._ctx(request, frozenset({OWNER}))
            if isinstance(c, web.Response):
                return c
            hass, gs, user, _member, _rec = c
            raw = await _read(request, 4096)
            try:
                import json
                b = json.loads(raw or b"")
            except ValueError:
                b = None
            if not isinstance(b, dict) or not isinstance(b.get("user_id"), str):
                return _err(400, "invalid_body", "Body must be {\"user_id\": \"...\"}")
            target = await hass.auth.async_get_user(b["user_id"])
            try:
                return web.json_response(await make_invite(hass, gs, target, user), headers=_H)
            except InviteError as e:
                return _err(e.status, e.code, str(e))

    return [PhoneInvitesView]
