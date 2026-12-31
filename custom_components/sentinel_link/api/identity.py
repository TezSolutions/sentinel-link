"""Google / Apple sign-in links and one-time nonces (TEZ-790 H1).  Pure Python (no hub-core imports) so it is unit-testable.

* A person on this hub can have at most one link per provider.  A provider account (``provider``, ``sub``) links to at most
  one person on this hub.
* The owner/admin links someone by e-mail: the link is "pending" for 7 days and binds to the Google account id (``sub``) on
  the first sign-in with that verified e-mail.  After that only ``sub`` counts.  Apple hides e-mails, so Apple is self-link only.
* Nothing from the provider is stored except ``sub`` and a short e-mail hint (``a••••@gmail.com``).  No provider tokens.
* Nonces are single use, live 5 minutes and are bound to the sign-in they were issued for (app ``client_id`` + PKCE
  ``code_challenge``, or the signed-in session for a self-link).
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from typing import Any

PROVIDERS = ("google", "apple")
PENDING_TTL = 7 * 86400
NONCE_TTL = 300
MAX_NONCES = 1000
MAX_LINKS = 500
MAX_PORTAL_SESSIONS = 20
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")

# Household roles (gateway v2) that may use provider sign-in without the owner turning it on, and roles that never may.
DEFAULT_ALLOWED_ROLES = ("owner", "adult", "support")
NEVER_ROLES = ("agent",)


def email_hint(email: str | None) -> str:
    if not email or "@" not in email:
        return ""
    local, domain = email.rsplit("@", 1)
    return f"{local[:1]}••••@{domain}"


def norm_email(email: Any) -> str | None:
    if not isinstance(email, str):
        return None
    e = email.strip().casefold()
    return e if _EMAIL_RE.match(e) else None


def _email_key(email: str) -> str:
    """Pending links keep a hash of the typed e-mail, not the address itself."""
    return hashlib.sha256(email.encode()).hexdigest()


class IdentityStore:
    """``links[user_id][provider] = {provider, sub, email_hint, linked_at, linked_by, status, email_key?, expires?}``
    plus ``allow[user_id] = True|False`` (owner switch for Children and Guests)."""

    def __init__(self) -> None:
        self.links: dict[str, dict[str, dict[str, Any]]] = {}
        self.allow: dict[str, bool] = {}
        self.portal: dict[str, dict[str, list[str]]] = {}     # user_id -> provider -> HA refresh token ids (portal sessions)
        self.dirty = False

    # ------------------------------------------------------------------ persistence
    def to_dict(self) -> dict[str, Any]:
        return {"version": 1, "links": self.links, "allow": self.allow, "portal": self.portal}

    def load(self, data: dict[str, Any] | None) -> None:
        data = data or {}
        self.links = {}
        for uid, per in (data.get("links") or {}).items():
            if isinstance(per, dict):
                self.links[uid] = {p: dict(r) for p, r in per.items() if p in PROVIDERS and isinstance(r, dict)}
        self.allow = {k: bool(v) for k, v in (data.get("allow") or {}).items()}
        self.portal = {}
        for uid, per in (data.get("portal") or {}).items():
            if isinstance(per, dict):
                self.portal[uid] = {p: [str(x) for x in v][-MAX_PORTAL_SESSIONS:] for p, v in per.items()
                                    if p in PROVIDERS and isinstance(v, list)}

    # ------------------------------------------------------------------ policy
    def allowed(self, user_id: str, household_role: str | None) -> bool:
        """May this person use Google/Apple sign-in at all?  Children and Guests only when the owner turned it on."""
        if household_role in NEVER_ROLES:
            return False
        if household_role in DEFAULT_ALLOWED_ROLES:
            return True
        return bool(self.allow.get(user_id))

    def set_allowed(self, user_id: str, value: bool) -> None:
        self.allow[user_id] = bool(value)
        self.dirty = True

    # ------------------------------------------------------------------ lookups
    def _expire(self, now: float) -> None:
        for uid in list(self.links):
            for p, r in list(self.links[uid].items()):
                if r.get("status") == "pending" and r.get("expires", 0) <= now:
                    del self.links[uid][p]
                    self.dirty = True
            if not self.links[uid]:
                del self.links[uid]

    def find(self, provider: str, sub: str) -> str | None:
        """User id of the ACTIVE link for (provider, sub)."""
        for uid, per in self.links.items():
            r = per.get(provider)
            if r and r.get("status") == "active" and hmac.compare_digest(str(r.get("sub")), str(sub)):
                return uid
        return None

    def linked_by(self, user_id: str, provider: str) -> str | None:
        return ((self.links.get(user_id) or {}).get(provider) or {}).get("linked_by")

    def for_user(self, user_id: str, now: float | None = None) -> list[dict[str, Any]]:
        self._expire(time.time() if now is None else now)
        out = []
        for p, r in sorted((self.links.get(user_id) or {}).items()):
            out.append({k: r.get(k) for k in ("provider", "email_hint", "linked_at", "linked_by", "status", "expires")})
        return out

    def count(self) -> int:
        return sum(len(v) for v in self.links.values())

    # ------------------------------------------------------------------ linking
    def link_pending(self, user_id: str, provider: str, email: str, by: str, now: float | None = None) -> str | None:
        """Owner/admin links by e-mail.  Returns an error code or None."""
        now = time.time() if now is None else now
        self._expire(now)
        if provider != "google":
            return "email_link_google_only"          # Apple can hide the e-mail: self-link only
        e = norm_email(email)
        if e is None:
            return "bad_email"
        cur = (self.links.get(user_id) or {}).get(provider)
        if cur and cur.get("status") == "active":
            return "already_linked"
        key = _email_key(e)
        for uid, per in self.links.items():
            r = per.get(provider)
            if uid != user_id and r and r.get("status") == "pending" and r.get("email_key") == key:
                return "email_pending_for_other"
        if self.count() >= MAX_LINKS:
            return "too_many"
        self.links.setdefault(user_id, {})[provider] = {
            "provider": provider, "sub": None, "email_hint": email_hint(e), "email_key": key, "linked_at": None,
            "linked_by": by, "status": "pending", "created": now, "expires": now + PENDING_TTL}
        self.dirty = True
        return None

    def bind_pending(self, provider: str, sub: str, email: str | None, email_verified: bool,
                     now: float | None = None) -> str | None:
        """First sign-in after an e-mail link: bind ``sub`` to the person whose pending link matches the VERIFIED e-mail.
        Returns the user id, or None."""
        now = time.time() if now is None else now
        self._expire(now)
        e = norm_email(email)
        if not email_verified or e is None or self.find(provider, sub) is not None:
            return None
        key = _email_key(e)
        for uid, per in self.links.items():
            r = per.get(provider)
            if r and r.get("status") == "pending" and hmac.compare_digest(r.get("email_key") or "", key):
                r.update(sub=sub, status="active", linked_at=now, email_hint=email_hint(e))
                r.pop("email_key", None)
                r.pop("expires", None)
                self.dirty = True
                return uid
        return None

    def link_self(self, user_id: str, provider: str, sub: str, email: str | None, now: float | None = None) -> str | None:
        """Signed-in person links their own account (the only way for Apple).  Returns an error code or None."""
        now = time.time() if now is None else now
        self._expire(now)
        if provider not in PROVIDERS or not sub:
            return "bad_provider"
        other = self.find(provider, sub)
        if other is not None and other != user_id:
            return "used_by_other"
        cur = (self.links.get(user_id) or {}).get(provider)
        if cur and cur.get("status") == "active" and cur.get("sub") != sub:
            return "already_linked"
        if self.count() >= MAX_LINKS and not cur:
            return "too_many"
        self.links.setdefault(user_id, {})[provider] = {
            "provider": provider, "sub": sub, "email_hint": email_hint(email), "linked_at": now, "linked_by": user_id,
            "status": "active"}
        self.dirty = True
        return None

    def unlink(self, user_id: str, provider: str) -> dict[str, Any] | None:
        """Remove the link (active or pending).  Returns the removed record, or None."""
        per = self.links.get(user_id) or {}
        r = per.pop(provider, None)
        if not per:
            self.links.pop(user_id, None)
        if r is not None:
            self.dirty = True
        return r

    # ------------------------------------------------------------------ portal sessions started with a provider
    def note_portal_session(self, user_id: str, provider: str, rt_id: str) -> None:
        """The node portal keeps an HA refresh token per session; remember which ones a provider started, so unlinking
        the provider can end them (the app's own sessions record ``method`` in the token book instead)."""
        lst = self.portal.setdefault(user_id, {}).setdefault(provider, [])
        lst.append(rt_id)
        del lst[:-MAX_PORTAL_SESSIONS]
        self.dirty = True

    def take_portal_sessions(self, user_id: str, provider: str) -> list[str]:
        per = self.portal.get(user_id) or {}
        out = per.pop(provider, [])
        if not per:
            self.portal.pop(user_id, None)
        if out:
            self.dirty = True
        return out

    def forget_user(self, user_id: str) -> bool:
        gone = self.links.pop(user_id, None) is not None
        self.portal.pop(user_id, None)
        self.allow.pop(user_id, None)
        self.dirty = self.dirty or gone
        return gone


class NonceBook:
    """One-time nonces for provider sign-in.  Memory only: a hub restart simply makes the client ask again."""

    def __init__(self) -> None:
        self.items: dict[str, dict[str, Any]] = {}

    def issue(self, binding: str, now: float | None = None) -> tuple[str, str]:
        now = time.time() if now is None else now
        self.items = {k: v for k, v in self.items.items() if v["exp"] > now}
        if len(self.items) >= MAX_NONCES:
            oldest = sorted(self.items, key=lambda k: self.items[k]["exp"])[: len(self.items) - MAX_NONCES + 1]
            for k in oldest:
                self.items.pop(k, None)
        nid, nonce = secrets.token_urlsafe(18), secrets.token_urlsafe(32)
        self.items[nid] = {"nonce": nonce, "binding": binding, "exp": now + NONCE_TTL}
        return nid, nonce

    def consume(self, nonce_id: str, binding: str, now: float | None = None) -> str | None:
        """Single use: the nonce is gone after this call even when the binding is wrong."""
        now = time.time() if now is None else now
        rec = self.items.pop(str(nonce_id or ""), None)
        if rec is None or rec["exp"] <= now or not hmac.compare_digest(rec["binding"], binding):
            return None
        return rec["nonce"]


def app_binding(client_id: str, code_challenge: str) -> str:
    return f"app:{client_id}:{code_challenge}"


def session_binding(token_id: str) -> str:
    return f"session:{token_id}"
