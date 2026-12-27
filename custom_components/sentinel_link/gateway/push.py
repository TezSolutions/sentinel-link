"""Notify path to the Tez push relay (TEZ-640 P1-3; S4 findings 2, 5, 15, 16, 17; G1 decision 7).

HA's mobile_app posts each remote notification to the device's registered push_url and waits up to 10 s for the
answer (S4 finding 5). At registration the gateway rewrites push_url to a loopback hook on this node, so:
  * HA gets its answer at once (the hook queues, then forwards): HA never waits on the relay;
  * the payload {message, title, data} is sealed on the node by default (AES-256-GCM, per-device key, AAD = the
    webhook id, the S4 envelope that the Home Sentinel app opens): the relay and FCM see ciphertext only;
  * the node's relay credential (`Bearer <node id>.<secret>`, S4 finding 16) is added to each push.
Pure Python apart from `cryptography` (shipped with HA).
"""
from __future__ import annotations

import base64
import json
import os
import secrets
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32
NONCE_BYTES = 12
FCM_DATA_LIMIT = 4096
#: Relay hosts the node may post to. A push_url anywhere else is refused at registration (no SSRF through HA).
DEFAULT_RELAY_HOSTS = ("push.tezsolutions.in",)
#: Default before the relay was deployed (TEZ-671). No relay ever ran there, but a hub that saved its settings kept it.
RETIRED_RELAY_HOSTS = ("api.tezsolutions.in",)
_PLAIN_KEYS = ("message", "title", "data")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def new_key() -> bytes:
    return secrets.token_bytes(KEY_BYTES)


def new_hook_id() -> str:
    return secrets.token_urlsafe(24)


def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def open_sealed(key: bytes, sealed: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(sealed[:NONCE_BYTES], sealed[NONCE_BYTES:], aad)


def current_relay_hosts(hosts: list[str] | tuple[str, ...]) -> list[str]:
    """Saved relay hosts with each retired default replaced by the current one. Other hosts stay as they are."""
    if not any(h.lower() in RETIRED_RELAY_HOSTS for h in hosts):
        return list(hosts)
    kept = [h for h in hosts if h.lower() not in RETIRED_RELAY_HOSTS]
    return kept + [h for h in DEFAULT_RELAY_HOSTS if h not in kept]


def relay_url_ok(url: Any, hosts: tuple[str, ...] | list[str]) -> str | None:
    """None if the node may post pushes to this URL, else the reason."""
    if not isinstance(url, str) or len(url) > 500:
        return "push_url missing or too long"
    try:
        u = urlparse(url)
    except ValueError:
        return "push_url is not a URL"
    if u.scheme != "https":
        return "push_url must be https"
    if (u.hostname or "").lower() not in {h.lower() for h in hosts}:
        return "push_url host is not an approved Tez relay"
    if u.username or u.password:
        return "push_url must not carry credentials"
    return None


def build_relay_body(ha_body: dict[str, Any], webhook_id: str, key: bytes | None, seal_on: bool) -> tuple[bytes, bool]:
    """The body the relay gets: HA's push body with {message,title,data} replaced by `enc` when sealing.
    `push_token` and `registration_info` stay in clear: the relay needs them to route. Returns (body, sealed)."""
    out = {k: v for k, v in ha_body.items() if k not in _PLAIN_KEYS}
    plain = {k: ha_body[k] for k in _PLAIN_KEYS if k in ha_body and ha_body[k] is not None}
    sealed = False
    if seal_on and key is not None:
        pt = json.dumps(plain, separators=(",", ":"), ensure_ascii=False).encode()
        out["enc"] = b64u(seal(key, pt, webhook_id.encode()))
        sealed = True
    else:
        out.update(plain)
    # the relay must always see the device's webhook id, never another one
    ri = dict(out.get("registration_info") or {})
    ri["webhook_id"] = webhook_id
    out["registration_info"] = ri
    return json.dumps(out, separators=(",", ":"), ensure_ascii=False).encode(), sealed


def relay_headers(credential: str | None) -> dict[str, str]:
    h = {"Content-Type": "application/json"}
    if credential:
        h["Authorization"] = f"Bearer {credential}"
    return h


def credential_ok(value: Any) -> bool:
    """`<node id>.<secret>`: the full header value (S4 finding 16), one line, no spaces."""
    return (isinstance(value, str) and 8 <= len(value) <= 512 and "." in value
            and not any(c.isspace() for c in value))
