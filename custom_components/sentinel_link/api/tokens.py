"""Sentinel Link API tokens, OAuth2 clients, authorization codes and sign-in throttling.

Pure Python (no hub-core imports) so it is unit-testable. Design:

* Link tokens are issued by Sentinel Link itself and are valid ONLY on the Link API
  (``/api/sentinel_link/*``) - never on the rest of the hub core.
* Secrets are random, shown once and stored only as SHA-256 hashes (256-bit random secrets, so a plain hash is safe).
* A new long-lived token lasts at most MAX_TOKEN_DAYS and always has a role limit (TEZ-1017). Tokens made before that
  rule keep working as they are; ``public`` marks them, so the owner can find and remove them.
* Refresh tokens rotate on every use. Every token can be revoked instantly.
* Exception: the session of a phone (the Sentinel app) ends after 90 days without use, and works only on the phone's
  own paths (TEZ-1016).
* Access tokens (from the OAuth flow) are short lived and kept in memory only.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
import time
from typing import Any
from urllib.parse import urlparse

KIND_LONG = "long_lived"
KIND_REFRESH = "refresh"
KIND_ACCESS = "access"

PREFIX = {KIND_LONG: "sll_", KIND_REFRESH: "slr_", KIND_ACCESS: "sla_"}
_PREFIX_KIND = {v: k for k, v in PREFIX.items()}

ACCESS_TTL = 30 * 60          # seconds
CODE_TTL = 300                # authorization code lifetime
INVITE_TTL = 600              # phone invite lifetime (TEZ-671: 10 minutes)
INVITE_BYTES = 18             # 24 base64url characters
MAX_INVITES = 50
REFRESH_GRACE = 60            # the previous refresh token still works this long (lost-response retry)
REMOVED_TTL = 90 * 86400      # how long a removed phone is still told that it was removed (TEZ-671)
MAX_REMOVED = 200
PHONE_CLIENT_ID = "in.tezsolutions.homesentinel"      # the Sentinel phone app (gateway/phones.py HS_CLIENT_ID)
PHONE_IDLE_TTL = 90 * 86400   # a phone's session ends after this long without use (TEZ-1016)
MAX_TOKENS_PER_USER = 50
MAX_TOKEN_DAYS = 365         # a new long-lived token never lasts longer (TEZ-1017)
MAX_CLIENTS = 50
MAX_REDIRECTS = 10

ROLE_RANK = {"viewer": 1, "operator": 2, "manager": 3, "admin": 4}
SCOPES = ("users:write", "users:password", "logins:settings", "cloud:manage")      # extra powers a token must be GRANTED; roles alone never give them
CAPPABLE = ("viewer", "operator", "manager")   # a token can be limited to these
# "admin" is a limit only for a token that is made to use a scope: managing users or the cloud link needs that role.

_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{1,127}$")
_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")           # base64url(SHA-256) without padding
_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")      # RFC 7636
_BAD_SCHEMES = frozenset({"javascript", "data", "file", "vbscript", "blob", "about", "ftp", "ws", "wss", "chrome", "intent"})


def effective_role(role: str | None, cap: str | None) -> str | None:
    """A token can never exceed its user's CURRENT role; an optional cap lowers it further.
    A custom role has no rank: it passes only a cap that is that same role, and any other combination is denied rather than guessed."""
    if role is None or not cap or role == cap:
        return role
    if role not in ROLE_RANK or cap not in ROLE_RANK:
        return None
    return role if ROLE_RANK[role] <= ROLE_RANK[cap] else cap


def is_phone(rec: dict[str, Any] | None) -> bool:
    """A token of the Sentinel phone app: it opens the phone's own paths only."""
    return bool(rec) and rec.get("client_id") == PHONE_CLIENT_ID


def phone_idle(rec: dict[str, Any], now: float) -> bool:
    """True for a phone session nobody has used for PHONE_IDLE_TTL. The app renews its token every 30 minutes in use."""
    return (is_phone(rec) and rec.get("kind") == KIND_REFRESH
            and (rec.get("last_used") or rec.get("created") or 0) + PHONE_IDLE_TTL <= now)


def follows_site_rule(rec: dict[str, Any]) -> bool:
    """A token that a "local only" account can use on the site only: every app session, and the service tokens made since TEZ-1054.
    Older service tokens and the cloud channel's own relay token do not follow it."""
    return bool(rec.get("refresh_id") or rec.get("site_rule"))


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def _eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def new_token_string(kind: str) -> tuple[str, str, str]:
    """Return (token_id, secret_hash, full_token). Format: <prefix><id>.<secret>."""
    tid = secrets.token_hex(6)
    secret = secrets.token_urlsafe(32)
    return tid, _hash(secret), f"{PREFIX[kind]}{tid}.{secret}"


def parse_token(token: str) -> tuple[str, str, str] | None:
    """Split a presented token into (kind, id, secret); None if it is not a Link token."""
    if not isinstance(token, str) or len(token) > 200:
        return None
    for pre, kind in _PREFIX_KIND.items():
        if token.startswith(pre):
            body = token[len(pre):]
            tid, dot, secret = body.partition(".")
            if dot and re.fullmatch(r"[0-9a-f]{12}", tid) and 20 <= len(secret) <= 100:
                return kind, tid, secret
            return None
    return None


# ----------------------------------------------------------------------------------------------- PKCE / URIs
def pkce_ok(verifier: str, challenge: str) -> bool:
    if not (isinstance(verifier, str) and isinstance(challenge, str) and _VERIFIER_RE.fullmatch(verifier)):
        return False
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    calc = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return hmac.compare_digest(calc.encode(), challenge.encode())


def valid_challenge(challenge: Any) -> bool:
    return isinstance(challenge, str) and bool(_CHALLENGE_RE.fullmatch(challenge))


def validate_redirect_uri(uri: str) -> str | None:
    """Return an error text, or None if the redirect URI may be registered."""
    if not isinstance(uri, str) or not uri or len(uri) > 300 or any(c in uri for c in " \r\n\t\\"):
        return "redirect URI is empty or contains invalid characters"
    try:
        u = urlparse(uri)
    except ValueError:
        return "redirect URI is not valid"
    scheme = (u.scheme or "").lower()
    if not scheme:
        return "redirect URI needs a scheme"
    if u.fragment:
        return "redirect URI must not contain a fragment"
    if scheme in _BAD_SCHEMES:
        return f"scheme '{scheme}' is not allowed"
    if scheme == "https":
        return None if u.hostname else "https redirect URI needs a host"
    if scheme == "http":
        return None if u.hostname in ("localhost", "127.0.0.1", "::1") else "http is only allowed for localhost"
    # app deep links: reverse-DNS or dashed custom scheme (com.example.app://callback), never a bare word
    if "." in scheme or "-" in scheme:
        return None
    return "custom schemes must look like com.example.app or my-app"


# ------------------------------------------------------------------------------------------------ throttle
def net_key(ip: str) -> str:
    """The address as the limits see it. One IPv6 customer has a whole /64, so the /64 counts as one address."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return "?"
    a = getattr(a, "ipv4_mapped", None) or a
    return str(ipaddress.ip_network(f"{a}/64", strict=False)) if a.version == 6 else str(a)


def address_key(ip: str, outside: bool) -> str:
    return f"net:{net_key(ip)}" if outside else f"ip:{ip}"


def password_keys(ip: str, user: str, outside: bool) -> tuple[str, str]:
    """Which counters a password try looks at and feeds: (for the account, for the address).

    From the internet the account's counter belongs to the address and the account TOGETHER, so a stranger who guesses on
    somebody's name locks out only their own address, never the person (TEZ-1017). On the site network it is as before."""
    return (f"pair:{net_key(ip)}|{user}" if outside else f"u:{user}"), address_key(ip, outside)


def code_keys(ip: str, user: str, outside: bool) -> tuple[str, str]:
    """The same for the authenticator code. Whoever gets this far has the right password, so from the internet the account's code
    step does lock: six digits must not be open to guessing from many addresses. The site network has its own counter."""
    return (f"code:{user}" if outside else f"u:{user}"), address_key(ip, outside)


class Throttle:
    """Sliding-window failure counter with lockout. Keys: see ``password_keys`` and ``code_keys``."""

    #: failures before a lock, for the keys that do not use ``max_fail``. An address from the internet can be a whole office.
    LIMITS = {"net": 20, "pair": 5, "code": 10}
    SLOW_AFTER, SLOW_STEP, SLOW_MAX = 10, 0.5, 5.0

    def __init__(self, max_fail: int = 8, window: float = 600.0, lock: float = 900.0) -> None:
        self.max_fail, self.window, self.lock = max_fail, window, lock
        self._fails: dict[str, list[float]] = {}
        self._locked: dict[str, float] = {}

    def locked(self, key: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        until = self._locked.get(key)
        if until is None:
            return False
        if now >= until:
            self._locked.pop(key, None)
            self._fails.pop(key, None)
            return False
        return True

    def fail(self, key: str, now: float | None = None) -> bool:
        """Record a failure; return True if the key is now locked."""
        now = time.time() if now is None else now
        recent = [t for t in self._fails.get(key, []) if now - t < self.window] + [now]
        self._fails[key] = recent
        if len(recent) >= self.LIMITS.get(key.partition(":")[0], self.max_fail) and not key.startswith("slow:"):
            self._locked[key] = now + self.lock
            return True
        if len(self._fails) > 5000:   # bound memory
            self._fails.pop(next(iter(self._fails)))
        return False

    def ok(self, key: str) -> None:
        self._fails.pop(key, None)

    def note_guess(self, user: str, now: float | None = None) -> None:
        """A wrong password from the internet on this name, from any address. Slows answers down, never locks."""
        self.fail(f"slow:{user}", now)

    def delay(self, user: str, now: float | None = None) -> float:
        """Seconds to wait before a password try from the internet on this name is looked at. The same for a right password and for a
        name that does not exist, so it tells nothing."""
        now = time.time() if now is None else now
        n = sum(1 for t in self._fails.get(f"slow:{user}", ()) if now - t < self.window)
        return min(self.SLOW_MAX, max(0, n - self.SLOW_AFTER + 1) * self.SLOW_STEP)


# ------------------------------------------------------------------------------------------------ the book
class TokenBook:
    """Clients, authorization codes and tokens. Persisted: clients + long-lived + refresh tokens."""

    def __init__(self) -> None:
        self.clients: dict[str, dict[str, Any]] = {}
        self.tokens: dict[str, dict[str, Any]] = {}      # long_lived + refresh (persisted)
        self.access: dict[str, dict[str, Any]] = {}      # access (memory only)
        self.codes: dict[str, dict[str, Any]] = {}       # code-hash -> record (memory only)
        self.invites: dict[str, dict[str, Any]] = {}     # phone invite code-hash -> record (memory only, TEZ-671)
        self.removed: dict[str, dict[str, Any]] = {}     # ended sessions of removed phones, hashes only (persisted)
        self.expired: list[dict[str, Any]] = []          # long-lived tokens that ran out, for the history (memory only; core.py empties it)
        self.dirty = False

    # ------------------------------------------------------------------ persistence
    def to_dict(self) -> dict[str, Any]:
        return {"clients": self.clients, "tokens": self.tokens, "removed": self.removed}

    def load(self, data: dict[str, Any] | None) -> None:
        data = data or {}
        self.clients = {k: v for k, v in (data.get("clients") or {}).items() if isinstance(v, dict)}
        self.tokens = {k: v for k, v in (data.get("tokens") or {}).items() if isinstance(v, dict) and v.get("hash")}
        self.removed = {k: v for k, v in (data.get("removed") or {}).items() if isinstance(v, dict) and v.get("hashes")}

    # ------------------------------------------------------------------ clients (OAuth apps)
    def save_client(self, client_id: str, name: str, redirect_uris: list[str]) -> list[str]:
        errs: list[str] = []
        if not isinstance(client_id, str) or not _CLIENT_ID_RE.fullmatch(client_id):
            errs.append("client_id must be 2-128 characters: letters, digits and . _ : / -")
        if not isinstance(name, str) or not (1 <= len(name.strip()) <= 60):
            errs.append("name must be 1-60 characters")
        if not isinstance(redirect_uris, list) or not (1 <= len(redirect_uris) <= MAX_REDIRECTS):
            errs.append(f"1-{MAX_REDIRECTS} redirect URIs are required")
        else:
            for u in redirect_uris:
                e = validate_redirect_uri(u)
                if e:
                    errs.append(f"{u!r}: {e}")
        if client_id not in self.clients and len(self.clients) >= MAX_CLIENTS:
            errs.append("too many registered apps")
        if errs:
            return errs
        old = self.clients.get(client_id, {})
        self.clients[client_id] = {"client_id": client_id, "name": name.strip(),
                                   "redirect_uris": sorted(set(redirect_uris)),
                                   "created": old.get("created") or time.time()}
        self.dirty = True
        return []

    def remove_client(self, client_id: str) -> list[str]:
        """Remove an app and revoke every session it holds. Returns the revoked token ids."""
        if self.clients.pop(client_id, None) is None:
            return []
        gone = [tid for tid, t in self.tokens.items() if t.get("client_id") == client_id]
        gone += [tid for tid, t in self.access.items() if t.get("client_id") == client_id]
        for tid in gone:
            self.tokens.pop(tid, None)
            self.access.pop(tid, None)
        self.dirty = True
        return gone

    def redirect_ok(self, client_id: str, redirect_uri: str) -> bool:
        c = self.clients.get(client_id)
        return bool(c) and redirect_uri in c["redirect_uris"]

    # ------------------------------------------------------------------ long-lived tokens
    def create_long_lived(self, user_id: str, name: str, *, expires_in_days: int | None = None,
                          max_role: str | None = None, created_by: str | None = None, own_role: str | None = None,
                          scopes: list[str] | None = None, now: float | None = None) -> tuple[dict[str, Any] | None, str | list[str]]:
        """Return (record, plaintext_token) or (None, [errors]). No ``expires_in_days`` = the longest time allowed.
        ``own_role`` is the user's role now: a custom role can be the limit too, because it cannot be compared with the others."""
        now = time.time() if now is None else now
        expires_in_days = MAX_TOKEN_DAYS if expires_in_days is None else expires_in_days
        limits = (*CAPPABLE, *(("admin",) if scopes else ()), *((own_role,) if own_role and own_role not in ROLE_RANK else ()))
        errs: list[str] = []
        if not isinstance(name, str) or not (1 <= len(name.strip()) <= 60):
            errs.append("name must be 1-60 characters")
        if not (isinstance(expires_in_days, int) and not isinstance(expires_in_days, bool) and 1 <= expires_in_days <= MAX_TOKEN_DAYS):
            errs.append(f"expires_in_days must be 1-{MAX_TOKEN_DAYS}")
        if max_role not in limits:
            errs.append(f"max_role is required and must be one of {list(limits)}")
        scopes = sorted(set(scopes or []))
        if any(s not in SCOPES for s in scopes):
            errs.append(f"scopes must be among {list(SCOPES)}")
        if sum(1 for t in self.tokens.values() if t["kind"] == KIND_LONG and t["user_id"] == user_id) >= MAX_TOKENS_PER_USER:
            errs.append(f"limit of {MAX_TOKENS_PER_USER} long-lived tokens per user reached")
        if errs:
            return None, errs
        tid, h, tok = new_token_string(KIND_LONG)
        rec = {"id": tid, "kind": KIND_LONG, "hash": h, "user_id": user_id, "name": name.strip(),
               "created": now, "last_used": None, "expires": now + expires_in_days * 86400,
               "max_role": max_role, "created_by": created_by or user_id, "client_id": None, "scopes": scopes,
               "site_rule": True}           # follows its account: "local only" keeps it out from the internet too (TEZ-1054); older tokens lack this
        self.tokens[tid] = rec
        self.dirty = True
        return rec, tok

    # ------------------------------------------------------------------ phone invites (TEZ-671 plan section 5.1)
    def new_invite(self, user_id: str, created_by: str, now: float | None = None) -> tuple[str, float]:
        """A single-use code that signs ONE person in on ONE new phone, for INVITE_TTL seconds. A new invite for
        the same person replaces the old one. Only the hash is kept, in memory: a restart voids open invites."""
        now = time.time() if now is None else now
        self.invites = {h: r for h, r in self.invites.items() if r["exp"] > now and r["user_id"] != user_id}
        if len(self.invites) >= MAX_INVITES:
            oldest = min(self.invites, key=lambda h: self.invites[h]["exp"])
            self.invites.pop(oldest)
        code = secrets.token_urlsafe(INVITE_BYTES)
        self.invites[_hash(code)] = {"user_id": user_id, "created_by": created_by, "exp": now + INVITE_TTL}
        return code, now + INVITE_TTL

    def peek_invite(self, code: str, now: float | None = None) -> dict[str, Any] | None:
        now = time.time() if now is None else now
        rec = self.invites.get(_hash(code or ""))
        return rec if rec and rec["exp"] > now else None

    def redeem_invite(self, code: str, now: float | None = None) -> dict[str, Any] | None:
        """Single use: consumed on the first try, valid or not expired."""
        now = time.time() if now is None else now
        rec = self.invites.pop(_hash(code or ""), None)
        return rec if rec and rec["exp"] > now else None

    # ------------------------------------------------------------------ OAuth: codes, access, refresh
    def new_code(self, client_id: str, redirect_uri: str, challenge: str, user_id: str,
                 now: float | None = None, method: str = "password") -> str:
        now = time.time() if now is None else now
        self.codes = {h: c for h, c in self.codes.items() if c["exp"] > now}   # purge
        if len(self.codes) > 500:
            self.codes.clear()
        code = secrets.token_urlsafe(32)
        self.codes[_hash(code)] = {"client_id": client_id, "redirect_uri": redirect_uri, "challenge": challenge,
                                   "user_id": user_id, "exp": now + CODE_TTL, "method": method}
        return code

    def redeem_code(self, code: str, client_id: str, redirect_uri: str, verifier: str,
                    now: float | None = None) -> dict[str, Any] | None:
        """Single use: the code is consumed even if the other checks fail."""
        now = time.time() if now is None else now
        rec = self.codes.pop(_hash(code or ""), None)
        if rec is None or rec["exp"] <= now:
            return None
        if rec["client_id"] != client_id or rec["redirect_uri"] != redirect_uri:
            return None
        if not pkce_ok(verifier, rec["challenge"]):
            return None
        return rec

    def _issue_access(self, user_id: str, client_id: str | None, refresh_id: str | None, max_role: str | None,
                      now: float) -> tuple[str, dict[str, Any]]:
        tid, h, tok = new_token_string(KIND_ACCESS)
        rec = {"id": tid, "kind": KIND_ACCESS, "hash": h, "user_id": user_id, "client_id": client_id,
               "refresh_id": refresh_id, "max_role": max_role, "expires": now + ACCESS_TTL, "created": now}
        self.access[tid] = rec
        if len(self.access) > 5000:
            self.purge(now)
        return tok, rec

    def issue_relay(self, user_id: str, max_role: str | None, ttl: int = 3600, now: float | None = None) -> str:
        """Short-lived access token for the cloud channel's own relay (memory only, scope `cloud`, never listed, never persisted).
        The relay can reach only what cloud_rules.relay_allowed permits, and never more than `max_role`."""
        if max_role not in ("viewer", "manager"):         # never an uncapped relay token (the `health` level has no relay at all)
            raise ValueError("a relay token needs a role cap of viewer or manager")
        now = time.time() if now is None else now
        tid, h, tok = new_token_string(KIND_ACCESS)
        self.access[tid] = {"id": tid, "kind": KIND_ACCESS, "hash": h, "user_id": user_id, "client_id": None, "refresh_id": None,
                            "max_role": max_role, "expires": now + ttl, "created": now, "scopes": ["cloud"], "relay": True}
        return tok

    def issue_session(self, user_id: str, client_id: str, now: float | None = None, method: str = "password") -> dict[str, Any]:
        """Create a refresh token (rotates on use; only a phone's expires, see PHONE_IDLE_TTL) + its first access token."""
        now = time.time() if now is None else now
        rid, rh, rtok = new_token_string(KIND_REFRESH)
        name = (self.clients.get(client_id) or {}).get("name") or client_id
        self.tokens[rid] = {"id": rid, "kind": KIND_REFRESH, "hash": rh, "prev_hash": None, "prev_until": 0,
                            "user_id": user_id, "client_id": client_id, "name": name, "created": now,
                            "last_used": now, "expires": None, "max_role": None, "created_by": user_id,
                            "method": method}
        self.dirty = True
        atok, arec = self._issue_access(user_id, client_id, rid, None, now)
        return {"access_token": atok, "refresh_token": rtok, "token_type": "Bearer",
                "expires_in": ACCESS_TTL, "access_id": arec["id"], "refresh_id": rid}

    def refresh(self, refresh_token: str, client_id: str, now: float | None = None) -> dict[str, Any] | None:
        now = time.time() if now is None else now
        p = parse_token(refresh_token)
        if not p or p[0] != KIND_REFRESH:
            return None
        rec = self.tokens.get(p[1])
        if not rec or rec["kind"] != KIND_REFRESH or rec.get("client_id") != client_id:
            return None
        h = _hash(p[2])
        current = _eq(h, rec["hash"])
        in_grace = (not current and bool(rec.get("prev_hash")) and now < rec.get("prev_until", 0)
                    and _eq(h, rec["prev_hash"]))
        if not (current or in_grace):
            # a retired refresh token came back after the grace window: treat as theft, kill the whole session
            if any(_eq(h, old) for old in rec.get("old") or []):
                self.revoke(rec["id"])
            return None
        if rec.get("expires") and rec["expires"] <= now:
            return None
        if phone_idle(rec, now):        # the minute sweep removes and records it; never renewed in between
            return None
        secret = secrets.token_urlsafe(32)
        rec["old"] = ((rec.get("old") or []) + [rec["hash"]])[-8:]
        if current:
            rec["prev_hash"], rec["prev_until"] = rec["hash"], now + REFRESH_GRACE   # lost-response retry window
        rec["hash"] = _hash(secret)
        rec["last_used"] = now
        self.dirty = True
        atok, arec = self._issue_access(rec["user_id"], client_id, rec["id"], rec.get("max_role"), now)
        return {"access_token": atok, "refresh_token": f"{PREFIX[KIND_REFRESH]}{rec['id']}.{secret}",
                "token_type": "Bearer", "expires_in": ACCESS_TTL, "access_id": arec["id"], "refresh_id": rec["id"],
                "user_id": rec["user_id"]}

    # ------------------------------------------------------------------ authenticate / revoke
    def authenticate(self, token: str, now: float | None = None) -> dict[str, Any] | None:
        """Return the token record for an access or long-lived token (not refresh), else None."""
        now = time.time() if now is None else now
        p = parse_token(token)
        if not p or p[0] == KIND_REFRESH:
            return None
        kind, tid, secret = p
        rec = (self.access if kind == KIND_ACCESS else self.tokens).get(tid)
        if not rec or rec["kind"] != kind or not _eq(_hash(secret), rec["hash"]):
            return None
        if rec.get("expires") and rec["expires"] <= now:
            return None
        if kind == KIND_LONG and (rec.get("last_used") is None or now - rec["last_used"] > 300):
            rec["last_used"] = now      # at most one write per 5 minutes
            self.dirty = True
        return rec

    def revoke(self, token_id: str) -> list[str]:
        """Revoke a session/token by id. Returns every token id removed (incl. access tokens of a session)."""
        gone: list[str] = []
        if self.tokens.pop(token_id, None) is not None:
            gone.append(token_id)
            self.dirty = True
        if self.access.pop(token_id, None) is not None:
            gone.append(token_id)
        for aid, a in list(self.access.items()):
            if a.get("refresh_id") == token_id:
                self.access.pop(aid, None)
                gone.append(aid)
        return gone

    def revoke_phone(self, session_id: str, now: float | None = None) -> list[str]:
        """End the session of a phone that was removed (TEZ-671). Its refresh token stops working; the hashes stay for
        REMOVED_TTL, so the phone can be told that it was removed instead of being asked to sign in again.
        Long-lived tokens belong to a person, not to a phone, and are left alone."""
        rec = self.tokens.get(session_id)
        if rec is None or rec["kind"] != KIND_REFRESH:
            return []
        self.removed[session_id] = {"at": time.time() if now is None else now, "client_id": rec.get("client_id"),
                                    "hashes": [h for h in (rec["hash"], rec.get("prev_hash")) if h]}
        while len(self.removed) > MAX_REMOVED:
            self.removed.pop(min(self.removed, key=lambda k: self.removed[k].get("at") or 0))
        return self.revoke(session_id)

    def refresh_owner(self, refresh_token: str, client_id: str) -> str | None:
        """Whose session this refresh token is, for its holder only, without using it up."""
        p = parse_token(refresh_token)
        rec = self.tokens.get(p[1]) if p and p[0] == KIND_REFRESH else None
        if rec is None or rec["kind"] != KIND_REFRESH or rec.get("client_id") != client_id:
            return None
        h = _hash(p[2])
        return rec["user_id"] if _eq(h, rec["hash"]) or (rec.get("prev_hash") and _eq(h, rec["prev_hash"])) else None

    def phone_removed(self, refresh_token: str, client_id: str) -> bool:
        """True only for the holder of the refresh token of a phone that was removed, so ids can't be probed."""
        p = parse_token(refresh_token)
        rec = self.removed.get(p[1]) if p and p[0] == KIND_REFRESH else None
        if rec is None or rec.get("client_id") != client_id:
            return False
        h = _hash(p[2])
        return any(_eq(h, x) for x in rec["hashes"])

    def revoke_presented(self, token: str) -> list[str]:
        """RFC 7009: revoke the token the caller holds (any kind), only if its secret is right."""
        p = parse_token(token)
        if not p:
            return []
        kind, tid, secret = p
        rec = (self.access if kind == KIND_ACCESS else self.tokens).get(tid)
        if not rec or not _eq(_hash(secret), rec["hash"]):
            return []
        return self.revoke(tid)

    def revoke_user(self, user_id: str) -> list[str]:
        gone: list[str] = []
        for tid in [t for t, r in self.tokens.items() if r["user_id"] == user_id]:
            gone += self.revoke(tid)
        for tid in [t for t, r in self.access.items() if r["user_id"] == user_id]:
            gone += self.revoke(tid)
        return gone

    def revoke_user_method(self, user_id: str, method: str) -> list[str]:
        """End the sessions this person started with one sign-in method (e.g. after unlinking Google)."""
        gone: list[str] = []
        for tid in [t for t, r in self.tokens.items() if r["user_id"] == user_id and r.get("method") == method]:
            gone += self.revoke(tid)
        return gone

    def idle_phones(self, now: float | None = None) -> list[dict[str, Any]]:
        """Phone sessions that ended because nobody used them (still in the book: the caller records and revokes them)."""
        now = time.time() if now is None else now
        return [r for r in self.tokens.values() if phone_idle(r, now)]

    def purge(self, now: float | None = None) -> list[str]:
        """Drop expired access/long-lived tokens and codes; return ids that were live-expired."""
        now = time.time() if now is None else now
        dead = [t for t, r in self.access.items() if r["expires"] <= now]
        dead += [t for t, r in self.tokens.items() if r.get("expires") and r["expires"] <= now]
        for t in dead:
            self.access.pop(t, None)
            rec = self.tokens.pop(t, None)
            if rec is not None:
                self.dirty = True
                if rec["kind"] == KIND_LONG:
                    self.expired = [*self.expired, self.public(rec)][-100:]
        self.codes = {h: c for h, c in self.codes.items() if c["exp"] > now}
        for t in [t for t, r in self.removed.items() if (r.get("at") or 0) + REMOVED_TTL <= now]:
            self.removed.pop(t, None)
            self.dirty = True
        return dead

    # ------------------------------------------------------------------ listing (never returns secrets)
    @staticmethod
    def old_rules(rec: dict[str, Any]) -> list[str]:
        """What a long-lived token from before TEZ-1017 lacks. Empty for tokens made since then, and for app sessions."""
        if rec["kind"] != KIND_LONG:
            return []
        exp = rec.get("expires")
        return ([] if exp and exp - (rec.get("created") or 0) <= MAX_TOKEN_DAYS * 86400 else ["no_end_date"]) + ([] if rec.get("max_role") else ["no_role_limit"])

    @staticmethod
    def public(rec: dict[str, Any]) -> dict[str, Any]:
        return {"old_rules": TokenBook.old_rules(rec), "id": rec["id"], "kind": rec["kind"], "name": rec.get("name"), "user_id": rec["user_id"],
                "client_id": rec.get("client_id"), "method": rec.get("method"), "created": rec.get("created"), "last_used": rec.get("last_used"),
                "expires": rec.get("expires"), "max_role": rec.get("max_role"), "scopes": rec.get("scopes") or []}

    def list(self, user_id: str | None = None) -> list[dict[str, Any]]:
        rows = [self.public(r) for r in self.tokens.values() if user_id is None or r["user_id"] == user_id]
        rows.sort(key=lambda r: r.get("created") or 0, reverse=True)
        return rows
