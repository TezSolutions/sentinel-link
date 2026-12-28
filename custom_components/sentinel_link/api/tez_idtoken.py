"""Check Google and Apple ID tokens on a Tez server (TEZ-790 plan rev 1, section 3).

One file, no Tez imports, so the hub (sentinel_link) and the client consoles can carry the same copy.
The console copy is pinned by SHA-256 (see ``tez_idtoken.sha256`` and ``check_copy.py``).

What it does
------------
* Fetches the provider's public keys (JWKS) over HTTPS, keeps them on disk, refreshes them when
  ``Cache-Control: max-age`` runs out and on an unknown ``kid`` (at most once per 5 minutes).
* If a refresh fails, keys that ran out are still used for up to 48 hours (grace), then
  ``keys_unavailable`` is raised so the caller can offer the password instead.
* Checks the signature (only RS256 for Google, RS256/ES256 for Apple; never ``none`` or HMAC),
  ``iss``, ``aud``, ``exp``, ``iat`` (at most 10 min old, 2 min clock skew) and the server-issued
  ``nonce`` (Apple carries the SHA-256 hex of the raw nonce).
* Returns the stable account id (``sub``) and the email hint. Callers match people on
  ``(provider, sub)`` only; the email is for the first link and only when ``email_verified``.

It never talks to Google or Apple other than to fetch public keys: no code exchange, no access or
refresh tokens are kept.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import tempfile
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping

import jwt  # PyJWT >= 2.8
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

VERSION = "1.0.0"

CLOCK_SKEW = 120            # seconds allowed either way on exp / iat
MAX_TOKEN_AGE = 600         # iat must be at most 10 min old
MAX_TOKEN_BYTES = 8192      # longer input is refused before parsing
KID_REFRESH_INTERVAL = 300  # at most one refresh per 5 min for an unknown kid or a failing endpoint
KEY_GRACE = 48 * 3600       # use expired keys this long when the refresh fails
DEFAULT_MAX_AGE = 3600      # when the endpoint sends no usable max-age
MIN_MAX_AGE = 60
MAX_MAX_AGE = 7 * 24 * 3600
FETCH_TIMEOUT = 10


@dataclass(frozen=True)
class Provider:
    name: str
    jwks_url: str
    issuers: tuple[str, ...]
    algorithms: tuple[str, ...]
    nonce_hashed: bool  # Apple: token nonce = sha256(raw nonce) as lowercase hex


GOOGLE = Provider(
    name="google",
    jwks_url="https://www.googleapis.com/oauth2/v3/certs",
    issuers=("accounts.google.com", "https://accounts.google.com"),
    algorithms=("RS256",),
    nonce_hashed=False,
)
APPLE = Provider(
    name="apple",
    jwks_url="https://appleid.apple.com/auth/keys",
    issuers=("https://appleid.apple.com",),
    algorithms=("RS256", "ES256"),
    nonce_hashed=True,
)
PROVIDERS: dict[str, Provider] = {GOOGLE.name: GOOGLE, APPLE.name: APPLE}


class IdTokenError(Exception):
    """Refused token. ``code`` is one of ``ERROR_CODES``; safe to log, never contains the token."""

    def __init__(self, code: str, detail: str = "") -> None:
        if code not in ERROR_CODES:
            raise ValueError(f"unknown error code {code!r}")
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


ERROR_CODES = frozenset(
    {
        "malformed",          # not a JWS compact token, bad base64/JSON, too long
        "bad_algorithm",      # alg not allowed for the provider (none, HS*, ...)
        "unknown_key",        # kid missing or not in the key set after a refresh
        "bad_signature",
        "wrong_issuer",
        "wrong_audience",
        "expired",
        "bad_iat",            # iat missing, in the future or older than MAX_TOKEN_AGE
        "nonce_mismatch",
        "email_unverified",   # only when the caller asks for a verified email
        "keys_unavailable",   # no keys, or keys past the 48 h grace
        "unknown_provider",
    }
)


@dataclass(frozen=True)
class Identity:
    provider: str
    sub: str
    email: str | None            # set only when the provider marks it verified
    email_verified: bool
    is_private_email: bool       # Apple relay address
    issued_at: int
    expires_at: int
    claims: Mapping[str, object] = field(repr=False)


# --------------------------------------------------------------------------------------------- keys

FetchResult = tuple[int, Mapping[str, str], bytes]
Fetcher = Callable[[str, float], FetchResult]


def https_fetch(url: str, timeout: float = FETCH_TIMEOUT) -> FetchResult:
    """Default fetcher. HTTPS only, system CA store."""
    if not url.startswith("https://"):
        raise IdTokenError("keys_unavailable", "key URL must be https")
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": f"tez-idtoken/{VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (https checked above)
        body = resp.read(256 * 1024)
        return resp.status, {k.lower(): v for k, v in resp.headers.items()}, body


_MAX_AGE_RE = re.compile(r"(?:^|[,\s])max-age\s*=\s*(\d+)", re.IGNORECASE)


def parse_max_age(cache_control: str | None) -> int:
    if cache_control:
        m = _MAX_AGE_RE.search(cache_control)
        if m:
            return max(MIN_MAX_AGE, min(MAX_MAX_AGE, int(m.group(1))))
    return DEFAULT_MAX_AGE


class KeyCache:
    """JWKS for one provider, in memory and (optionally) on disk. Thread-safe."""

    def __init__(
        self,
        provider: Provider,
        cache_path: str | None = None,
        fetcher: Fetcher = https_fetch,
        clock: Callable[[], float] = time.time,
        jwks_url: str | None = None,
    ) -> None:
        self.provider = provider
        self.cache_path = cache_path
        self.jwks_url = jwks_url or provider.jwks_url
        self._fetch = fetcher
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: dict[str, dict] = {}
        self._fetched_at = 0.0
        self._expires_at = 0.0
        self._last_attempt: float | None = None
        self._last_error: str | None = None
        self._load_disk()

    # -- disk
    def _load_disk(self) -> None:
        if not self.cache_path or not os.path.exists(self.cache_path):
            return
        try:
            with open(self.cache_path, encoding="utf-8") as f:
                data = json.load(f)
            keys = _index_jwks(data["jwks"])
            self._keys, self._fetched_at, self._expires_at = keys, float(data["fetched_at"]), float(data["expires_at"])
        except Exception:  # a broken cache file is ignored, the next refresh rewrites it
            self._keys, self._fetched_at, self._expires_at = {}, 0.0, 0.0

    def _save_disk(self, jwks: dict) -> None:
        if not self.cache_path:
            return
        d = os.path.dirname(self.cache_path) or "."
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".jwks-", dir=d)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"provider": self.provider.name, "fetched_at": self._fetched_at,
                           "expires_at": self._expires_at, "jwks": jwks}, f)
            os.replace(tmp, self.cache_path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    # -- refresh
    def _refresh_locked(self, now: float) -> bool:
        self._last_attempt = now
        try:
            status, headers, body = self._fetch(self.jwks_url, FETCH_TIMEOUT)
            if status != 200:
                raise ValueError(f"HTTP {status}")
            jwks = json.loads(body)
            keys = _index_jwks(jwks)
            if not keys:
                raise ValueError("empty key set")
        except Exception as e:  # network, HTTP, JSON: keep the old keys
            self._last_error = type(e).__name__ if not isinstance(e, ValueError) else str(e)
            return False
        self._keys = keys
        self._fetched_at = now
        self._expires_at = now + parse_max_age(headers.get("cache-control"))
        self._last_error = None
        self._save_disk(jwks)
        return True

    def _may_retry(self, now: float) -> bool:
        return self._last_attempt is None or now - self._last_attempt >= KID_REFRESH_INTERVAL

    def get(self, kid: str | None) -> dict:
        now = self._clock()
        with self._lock:
            if now >= self._expires_at and self._may_retry(now):
                self._refresh_locked(now)
            if kid and kid not in self._keys and self._expires_at > 0 and self._may_retry(now):
                self._refresh_locked(now)
            if not self._keys or now >= self._expires_at + KEY_GRACE:
                raise IdTokenError("keys_unavailable", self._last_error or "no keys")
            if not kid or kid not in self._keys:
                raise IdTokenError("unknown_key")
            return self._keys[kid]

    def status(self) -> dict:
        """For the hub warning: ``fresh``, ``stale`` (inside the 48 h grace) or ``unavailable``."""
        now = self._clock()
        with self._lock:
            if not self._keys or now >= self._expires_at + KEY_GRACE:
                state = "unavailable"
            elif now >= self._expires_at:
                state = "stale"
            else:
                state = "fresh"
            return {"provider": self.provider.name, "state": state, "keys": len(self._keys),
                    "fetched_at": int(self._fetched_at), "expires_at": int(self._expires_at),
                    "grace_until": int(self._expires_at + KEY_GRACE) if self._keys else 0,
                    "last_error": self._last_error}


def _index_jwks(jwks: object) -> dict[str, dict]:
    if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        raise ValueError("not a JWKS")
    out: dict[str, dict] = {}
    for k in jwks["keys"]:
        if isinstance(k, dict) and isinstance(k.get("kid"), str) and k.get("kty") in ("RSA", "EC"):
            if k.get("use", "sig") == "sig":
                out[k["kid"]] = k
    return out


# ------------------------------------------------------------------------------------------- verify

def _b64json(part: str) -> dict:
    pad = "=" * (-len(part) % 4)
    try:
        val = json.loads(base64.urlsafe_b64decode(part + pad))
    except Exception as e:
        raise IdTokenError("malformed", "bad segment") from e
    if not isinstance(val, dict):
        raise IdTokenError("malformed", "segment is not an object")
    return val


def nonce_hash(raw_nonce: str) -> str:
    """What the client passes to Apple (and what Apple puts in the token)."""
    return hashlib.sha256(raw_nonce.encode("utf-8")).hexdigest()


def _key_object(jwk: dict, alg: str):
    if alg == "RS256":
        if jwk.get("kty") != "RSA":
            raise IdTokenError("bad_algorithm", "key type does not match alg")
        return RSAAlgorithm.from_jwk(jwk)
    if alg == "ES256":
        if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
            raise IdTokenError("bad_algorithm", "key type does not match alg")
        return ECAlgorithm.from_jwk(jwk)
    raise IdTokenError("bad_algorithm", alg)


def _truthy(v: object) -> bool:
    return v is True or (isinstance(v, str) and v.lower() == "true")


def verify(
    provider: str,
    token: str,
    audiences: Iterable[str],
    nonce: str,
    keys: KeyCache,
    *,
    require_verified_email: bool = False,
    now: float | None = None,
) -> Identity:
    """Check ``token`` and return the identity, or raise ``IdTokenError``.

    ``audiences``: the client ids (Google) or bundle ids (Apple) this server accepts.
    ``nonce``: the raw nonce this server issued for this sign-in (already looked up by ``nonce_id``).
    ``require_verified_email``: set for the first link by email (plan 4.1).
    """
    p = PROVIDERS.get(provider)
    if p is None:
        raise IdTokenError("unknown_provider", str(provider)[:20])
    if keys.provider is not p:
        raise ValueError("key cache is for another provider")
    auds = {a for a in audiences if a}
    if not auds:
        raise ValueError("no audiences configured")
    if not nonce:
        raise ValueError("no nonce")
    if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES or token.count(".") != 2:
        raise IdTokenError("malformed")

    header = _b64json(token.split(".", 1)[0])
    alg = header.get("alg")
    if alg not in p.algorithms:
        raise IdTokenError("bad_algorithm", str(alg)[:10])
    kid = header.get("kid")
    jwk = keys.get(kid if isinstance(kid, str) else None)
    if jwk.get("alg") not in (None, alg):
        raise IdTokenError("bad_algorithm", "alg differs from key")
    key = _key_object(jwk, alg)

    try:
        claims = jwt.decode(
            token, key, algorithms=[alg],
            options={"verify_signature": True, "verify_exp": False, "verify_iat": False,
                     "verify_nbf": False, "verify_aud": False, "verify_iss": False, "verify_sub": False,
                     "verify_jti": False},
        )
    except jwt.InvalidSignatureError as e:
        raise IdTokenError("bad_signature") from e
    except jwt.DecodeError as e:
        raise IdTokenError("malformed", "decode") from e
    except jwt.PyJWTError as e:
        raise IdTokenError("malformed", type(e).__name__) from e

    t = time.time() if now is None else now

    if claims.get("iss") not in p.issuers:
        raise IdTokenError("wrong_issuer")

    aud = claims.get("aud")
    tok_auds = [aud] if isinstance(aud, str) else (aud if isinstance(aud, list) else [])
    if not any(isinstance(a, str) and a in auds for a in tok_auds):
        raise IdTokenError("wrong_audience")

    exp, iat = claims.get("exp"), claims.get("iat")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        raise IdTokenError("expired", "no exp")
    if t > exp + CLOCK_SKEW:
        raise IdTokenError("expired")
    if not isinstance(iat, (int, float)) or isinstance(iat, bool):
        raise IdTokenError("bad_iat", "no iat")
    if iat > t + CLOCK_SKEW:
        raise IdTokenError("bad_iat", "in the future")
    if t - iat > MAX_TOKEN_AGE + CLOCK_SKEW:
        raise IdTokenError("bad_iat", "too old")

    want = nonce_hash(nonce) if p.nonce_hashed else nonce
    got = claims.get("nonce")
    if not isinstance(got, str) or not hmac.compare_digest(got.encode(), want.encode()):
        raise IdTokenError("nonce_mismatch")

    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub or len(sub) > 255:
        raise IdTokenError("malformed", "sub")

    email = claims.get("email") if isinstance(claims.get("email"), str) else None
    verified = bool(email) and _truthy(claims.get("email_verified"))
    if require_verified_email and not verified:
        raise IdTokenError("email_unverified")

    return Identity(
        provider=p.name, sub=sub, email=email.strip().lower() if verified and email else None,
        email_verified=verified, is_private_email=_truthy(claims.get("is_private_email")),
        issued_at=int(iat), expires_at=int(exp), claims=claims,
    )


def email_hint(email: str | None) -> str:
    """``alice@gmail.com`` -> ``a••••@gmail.com`` for screens and logs."""
    if not email or "@" not in email:
        return ""
    local, domain = email.rsplit("@", 1)
    return f"{local[:1]}••••@{domain}"
