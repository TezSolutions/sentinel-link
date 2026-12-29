"""A passkey in software, for tests only: answers like a browser with an authenticator, and can be told to cheat."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from fido2 import cbor


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def raw(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class SoftKey:
    """``count`` None: a synced passkey, whose counter always says 0."""

    def __init__(self, alg: int = -7, count: int | None = None) -> None:
        self.alg, self.count, self.id, self.handle = alg, count, secrets.token_bytes(32), None
        self.key = {-7: lambda: ec.generate_private_key(ec.SECP256R1()), -8: ed25519.Ed25519PrivateKey.generate,
                    -257: lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048), -36: lambda: ec.generate_private_key(ec.SECP521R1())}[alg]()

    def _cose(self) -> bytes:
        pub = self.key.public_key()
        if self.alg in (-7, -36):
            n, size = pub.public_numbers(), 32 if self.alg == -7 else 66
            return cbor.encode({1: 2, 3: self.alg, -1: 1 if self.alg == -7 else 3, -2: n.x.to_bytes(size, "big"), -3: n.y.to_bytes(size, "big")})
        if self.alg == -8:
            return cbor.encode({1: 1, 3: -8, -1: 6, -2: pub.public_bytes_raw()})
        n = pub.public_numbers()
        return cbor.encode({1: 3, 3: -257, -1: n.n.to_bytes(256, "big"), -2: n.e.to_bytes(3, "big")})

    def _sign(self, data: bytes) -> bytes:
        if self.alg in (-7, -36):
            return self.key.sign(data, ec.ECDSA(hashes.SHA256() if self.alg == -7 else hashes.SHA512()))
        return self.key.sign(data) if self.alg == -8 else self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())

    def _data(self, rp_id: str, flags: int) -> bytes:
        if self.count is not None:
            self.count += 1
        return hashlib.sha256(rp_id.encode()).digest() + struct.pack(">BI", flags, self.count or 0)

    @staticmethod
    def _client(kind: str, challenge: str, origin: str, extra: dict) -> bytes:
        return json.dumps({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": False, **extra}, separators=(",", ":")).encode()

    def create(self, o: dict, *, origin: str | None = None, rp_id: str | None = None, flags: int = 0x5D, kind: str = "webauthn.create", **extra) -> dict:
        """flags 0x5D: present, checked, synced, with a new key.  0x59: not checked."""
        rp = rp_id or o["rp"]["id"]
        self.handle = o["user"]["id"]
        auth = self._data(rp, flags) + bytes(16) + struct.pack(">H", len(self.id)) + self.id + self._cose()
        client = self._client(kind, o["challenge"], origin or "https://" + rp, extra)
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key", "response": {
            "clientDataJSON": b64(client), "attestationObject": b64(cbor.encode({"fmt": "none", "attStmt": {}, "authData": auth})), "transports": ["internal", "hybrid", "x"]}}

    def get(self, o: dict, *, origin: str | None = None, rp_id: str | None = None, flags: int = 0x1D, kind: str = "webauthn.get", challenge: str | None = None,
            handle: str | None = None, **extra) -> dict:
        rp = rp_id or o["rpId"]
        auth, client = self._data(rp, flags), self._client(kind, challenge or o["challenge"], origin or "https://" + rp, extra)
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key", "response": {
            "clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(self._sign(auth + hashlib.sha256(client).digest())),
            "userHandle": handle or self.handle}}
