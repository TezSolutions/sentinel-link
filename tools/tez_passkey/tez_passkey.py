"""Passkeys as the SECOND step of a sign-in: options for the browser and the check of its answer (TEZ-1018).

One file, no hub imports, shared by the hub and the client consoles.  The cryptography is Yubico's ``fido2`` (2.x); this file adds what
the library leaves to the caller:

* a challenge is random, belongs to one person, one purpose, one address and one sign-in (``bound``), and works once, for 5 minutes
* the address must be exactly ``https://<rp_id>``: no parent domain, no subdomain, no other port, not inside a page of somebody else
* the authenticator must have checked the person (fingerprint, face or PIN), not only their presence
* a signature counter that goes back means a copied key

The caller stores the records that ``finish_add`` returns, counts wrong tries, and decides who may add or use a passkey.
Without the library ``available()`` is False and nothing here is offered; the other second steps are not affected.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import time
from typing import Any

try:
    from fido2.server import Fido2Server
    from fido2.webauthn import AttestedCredentialData, AuthenticationResponse, RegistrationResponse
    _LIB = True
except Exception:  # noqa: BLE001 - not installed, or a version this file does not know
    _LIB = False

TTL = 300                       # seconds a challenge is valid
MAX_OPEN, MAX_OPEN_PER_USER = 2000, 20
MAX_FIELD = 6000                # characters of one base64url field
# ES256, EdDSA, RS256: every phone, computer and security key has one of them.  Not the library's full list: the post-quantum signatures are
# larger than what the sign-in addresses accept.
ALGORITHMS = (-7, -8, -257)
TRANSPORTS = ("internal", "hybrid", "usb", "nfc", "ble", "smart-card")


class PasskeyError(Exception):
    """``code``: expired (late, used or somebody else's challenge) | refused (wrong address, signature, key ...) | copied | exists."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.code = code


def available() -> bool:
    return _LIB


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _raw(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def user_handle(user_id: str) -> str:
    """What the authenticator stores for the person: says nothing about them."""
    return _b64(hashlib.sha256(b"tez-passkey\0" + user_id.encode()).digest())


def _fields(answer: Any, *names: str) -> dict[str, str]:
    """The browser's answer, reduced to the text fields that are needed."""
    inner = answer.get("response") if isinstance(answer, dict) else None
    out = {"id": answer.get("id")} if isinstance(inner, dict) else {}
    out.update({n: inner.get(n) for n in names} if out else {})
    if not out or any(not isinstance(v, str) or not v or len(v) > MAX_FIELD for v in out.values()):
        raise PasskeyError("refused", "incomplete answer")
    return out


class Passkeys:
    """Open challenges live in memory only: after a restart a sign-in starts again."""

    def __init__(self, clock=time.time) -> None:
        self._clock = clock
        self._open: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------ challenges
    def _new(self, purpose: str, user_id: str, rp_id: str, bound: str) -> bytes:
        now = self._clock()
        for k in [k for k, v in self._open.items() if v["exp"] <= now]:
            del self._open[k]
        mine = [k for k, v in self._open.items() if v["user_id"] == user_id]
        for k in mine[:max(0, len(mine) - MAX_OPEN_PER_USER + 1)]:
            del self._open[k]
        while len(self._open) >= MAX_OPEN:
            del self._open[next(iter(self._open))]
        raw = secrets.token_bytes(32)
        self._open[_b64(raw)] = {"purpose": purpose, "user_id": user_id, "rp_id": rp_id, "bound": bound, "exp": now + TTL}
        return raw

    def _take(self, challenge: bytes, purpose: str, user_id: str, rp_id: str, bound: str) -> dict[str, Any]:
        """The state the library wants.  Whatever comes of it, this challenge is used up."""
        rec = self._open.pop(_b64(challenge), None)
        if rec is None or rec["exp"] <= self._clock():
            raise PasskeyError("expired", "unknown, used or late challenge")
        if (rec["purpose"], rec["user_id"], rec["rp_id"], rec["bound"]) != (purpose, user_id, rp_id, bound):
            raise PasskeyError("expired", "challenge of another sign-in")
        return {"challenge": _b64(challenge), "user_verification": "required"}

    def forget(self, user_id: str) -> None:
        for k in [k for k, v in self._open.items() if v["user_id"] == user_id]:
            del self._open[k]

    # ------------------------------------------------------------------ library
    @staticmethod
    def _server(rp_id: str, rp_name: str = ""):
        if not _LIB:
            raise PasskeyError("refused", "library missing")
        origin = "https://" + rp_id
        srv = Fido2Server({"id": rp_id, "name": rp_name or rp_id}, attestation="none", verify_origin=lambda o: o == origin)
        srv.allowed_algorithms = [p for p in srv.allowed_algorithms if p.alg in ALGORITHMS]
        return srv

    @staticmethod
    def _own_page(client_data) -> None:
        """Not from a frame inside another site's page."""
        if client_data.cross_origin or "topOrigin" in client_data._data:  # noqa: SLF001
            raise PasskeyError("refused", "used inside another page")

    @staticmethod
    def _descriptors(keys: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{"type": "public-key", "id": _raw(k["id"]), **({"transports": k["transports"]} if k.get("transports") else {})} for k in keys]

    # ------------------------------------------------------------------ add
    def begin_add(self, *, user_id: str, name: str, display: str, rp_id: str, rp_name: str, keys: list[dict[str, Any]], bound: str = "") -> dict[str, Any]:
        """Options for ``navigator.credentials.create``.  ``keys``: what the person has at this address, so one device is not added twice."""
        opts, _ = self._server(rp_id, rp_name).register_begin(
            {"id": _raw(user_handle(user_id)), "name": name, "displayName": display or name}, credentials=self._descriptors(keys),
            resident_key_requirement="preferred", user_verification="required", challenge=self._new("add", user_id, rp_id, bound))
        return {**dict(opts.public_key), "timeout": TTL * 1000}

    def finish_add(self, answer: Any, *, user_id: str, rp_id: str, taken: set[str], bound: str = "") -> dict[str, Any]:
        """The record to store.  ``taken``: the ids of every passkey of every person."""
        f = _fields(answer, "clientDataJSON", "attestationObject")
        try:
            reg = RegistrationResponse.from_dict({"id": f["id"], "rawId": f["id"], "type": "public-key",
                                                  "response": {k: f[k] for k in ("clientDataJSON", "attestationObject")}})
            state = self._take(reg.response.client_data.challenge, "add", user_id, rp_id, bound)
            self._own_page(reg.response.client_data)
            data = self._server(rp_id).register_complete(state, reg)
            cred = data.credential_data
            if cred.public_key.get(3) not in ALGORITHMS or reg.raw_id != cred.credential_id:
                raise PasskeyError("refused", "unknown kind of key")
        except PasskeyError:
            raise
        except Exception as e:  # noqa: BLE001 - anything the library cannot read or does not accept
            raise PasskeyError("refused", type(e).__name__ + ": " + str(e)[:80]) from None
        kid = _b64(cred.credential_id)
        if kid in taken:
            raise PasskeyError("exists")
        tr = answer["response"].get("transports")
        return {"id": kid, "key": _b64(bytes(cred)), "rp_id": rp_id, "count": data.counter, "synced": data.is_backed_up(),
                "transports": [t for t in TRANSPORTS if t in tr] if isinstance(tr, list) else []}

    # ------------------------------------------------------------------ use
    def begin_use(self, purpose: str, *, user_id: str, rp_id: str, keys: list[dict[str, Any]], bound: str = "") -> dict[str, Any] | None:
        """Options for ``navigator.credentials.get``, or None when the person has no passkey at this address."""
        keys = [k for k in keys if k["rp_id"] == rp_id]
        if not keys or not _LIB:
            return None
        opts, _ = self._server(rp_id).authenticate_begin(credentials=self._descriptors(keys), user_verification="required",
                                                         challenge=self._new(purpose, user_id, rp_id, bound))
        return {**dict(opts.public_key), "timeout": TTL * 1000}

    def finish_use(self, answer: Any, purpose: str, *, user_id: str, rp_id: str, keys: list[dict[str, Any]], bound: str = "") -> dict[str, Any]:
        """{"id", "count", "synced"} of the passkey that was used, to be stored by the caller."""
        f = _fields(answer, "clientDataJSON", "authenticatorData", "signature")
        handle = answer["response"].get("userHandle")
        keys = [k for k in keys if k["rp_id"] == rp_id]
        try:
            res = AuthenticationResponse.from_dict({"id": f["id"], "rawId": f["id"], "type": "public-key",
                                                    "response": {k: f[k] for k in ("clientDataJSON", "authenticatorData", "signature")}})
            state = self._take(res.response.client_data.challenge, purpose, user_id, rp_id, bound)
            self._own_page(res.response.client_data)
            if handle and handle != user_handle(user_id):
                raise PasskeyError("refused", "passkey of another person")
            used = self._server(rp_id).authenticate_complete(state, [AttestedCredentialData(_raw(k["key"])) for k in keys], res)
        except PasskeyError:
            raise
        except Exception as e:  # noqa: BLE001
            raise PasskeyError("refused", type(e).__name__ + ": " + str(e)[:80]) from None
        kid, data = _b64(used.credential_id), res.response.authenticator_data
        old = next(k["count"] for k in keys if k["id"] == kid)
        if (old or data.counter) and data.counter <= old:          # synced passkeys always say 0
            raise PasskeyError("copied", "the counter went back")
        return {"id": kid, "count": data.counter, "synced": data.is_backed_up()}
