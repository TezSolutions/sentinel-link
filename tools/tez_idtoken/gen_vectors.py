#!/usr/bin/env python3
"""Write vectors.json: test keys, signed good/bad tokens and key-cache scenarios (TEZ-790 test T1).

The Python verifier and the Kotlin port (Sentinel Z Panel API) both run these. The private keys
in the file are TEST KEYS ONLY, made here, never used anywhere else.

    python3 gen_vectors.py            # rewrite vectors.json next to this file
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sys

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

NOW = 1_798_086_400  # 24 Dec 2026, 05:30 IST
G_AUD = ["test-web.apps.googleusercontent.com", "test-android.apps.googleusercontent.com"]
A_AUD = ["in.tezsolutions.homesentinel"]
NONCE = "n-3f8c1d2e9b7a4c60a1d2e3f4a5b6c7d8"
OTHER_NONCE = "n-0000000000000000000000000000000"


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def pem(k) -> str:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode()


def jwk_pub(k, kid: str, alg: str) -> dict:
    a = RSAAlgorithm if alg == "RS256" else ECAlgorithm
    d = json.loads(a.to_jwk(k.public_key()))
    d.update({"kid": kid, "alg": alg, "use": "sig"})
    return d


def main() -> None:
    g1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    g2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    a1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    a2 = ec.generate_private_key(ec.SECP256R1())
    evil = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    gevil_ec = ec.generate_private_key(ec.SECP256R1())

    google_jwks = {"keys": [jwk_pub(g1, "g1", "RS256"), jwk_pub(g2, "g2", "RS256")]}
    apple_jwks = {"keys": [jwk_pub(a1, "a1", "RS256"), jwk_pub(a2, "a2", "ES256")]}

    def gclaims(**kw):
        c = {"iss": "https://accounts.google.com", "aud": G_AUD[0], "azp": G_AUD[1], "sub": "110248495921238986420",
             "email": "alice.tez@gmail.com", "email_verified": True, "iat": NOW - 30, "exp": NOW + 3570,
             "nonce": NONCE}
        c.update(kw)
        return {k: v for k, v in c.items() if v is not None}

    def aclaims(**kw):
        c = {"iss": "https://appleid.apple.com", "aud": A_AUD[0], "sub": "001234.abcdef0123456789.0420",
             "email": "x7k2p9q4mz@privaterelay.appleid.com", "email_verified": "true", "is_private_email": "true",
             "iat": NOW - 30, "exp": NOW + 570, "nonce": hashlib.sha256(NONCE.encode()).hexdigest(),
             "nonce_supported": True}
        c.update(kw)
        return {k: v for k, v in c.items() if v is not None}

    def sign(claims, key, alg, kid):
        h = {"kid": kid} if kid is not None else {}
        return jwt.encode(claims, key, algorithm=alg, headers=h)

    def raw(header: dict, claims: dict, sig: bytes = b"") -> str:
        return ".".join([b64(json.dumps(header).encode()), b64(json.dumps(claims).encode()), b64(sig)])

    good_g = sign(gclaims(), g1, "RS256", "g1")
    h, p, s = good_g.split(".")
    tampered = ".".join([h, b64(json.dumps(gclaims(sub="999")).encode()), s])

    # HS256 signed with the public key PEM as the HMAC secret (classic alg-confusion attack)
    g1_pub_pem = g1.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
    hs_h = b64(json.dumps({"alg": "HS256", "kid": "g1", "typ": "JWT"}).encode())
    hs_p = b64(json.dumps(gclaims()).encode())
    hs_sig = hmac.new(g1_pub_pem, f"{hs_h}.{hs_p}".encode(), hashlib.sha256).digest()
    hs_token = f"{hs_h}.{hs_p}.{b64(hs_sig)}"

    G, A = "google", "apple"
    cases = [
        ("google_good", G, good_g, {"ok": True, "sub": "110248495921238986420", "email": "alice.tez@gmail.com"}),
        ("google_good_bare_issuer", G, sign(gclaims(iss="accounts.google.com"), g1, "RS256", "g1"), {"ok": True}),
        ("google_good_second_key", G, sign(gclaims(), g2, "RS256", "g2"), {"ok": True}),
        ("google_aud_as_list", G, sign(gclaims(aud=["someone-else", G_AUD[1]]), g1, "RS256", "g1"), {"ok": True}),
        ("google_exp_inside_skew", G, sign(gclaims(iat=NOW - 500, exp=NOW - 60), g1, "RS256", "g1"), {"ok": True}),
        ("google_expired", G, sign(gclaims(iat=NOW - 500, exp=NOW - 200), g1, "RS256", "g1"), {"error": "expired"}),
        ("google_no_exp", G, sign(gclaims(exp=None), g1, "RS256", "g1"), {"error": "expired"}),
        ("google_iat_future", G, sign(gclaims(iat=NOW + 300, exp=NOW + 3900), g1, "RS256", "g1"), {"error": "bad_iat"}),
        ("google_iat_too_old", G, sign(gclaims(iat=NOW - 1000, exp=NOW + 2600), g1, "RS256", "g1"), {"error": "bad_iat"}),
        ("google_no_iat", G, sign(gclaims(iat=None), g1, "RS256", "g1"), {"error": "bad_iat"}),
        ("google_wrong_issuer", G, sign(gclaims(iss="https://evil.example"), g1, "RS256", "g1"), {"error": "wrong_issuer"}),
        ("google_apple_issuer", G, sign(gclaims(iss="https://appleid.apple.com"), g1, "RS256", "g1"), {"error": "wrong_issuer"}),
        ("google_wrong_audience", G, sign(gclaims(aud="other.apps.googleusercontent.com"), g1, "RS256", "g1"), {"error": "wrong_audience"}),
        ("google_wrong_nonce", G, sign(gclaims(nonce=OTHER_NONCE), g1, "RS256", "g1"), {"error": "nonce_mismatch"}),
        ("google_no_nonce", G, sign(gclaims(nonce=None), g1, "RS256", "g1"), {"error": "nonce_mismatch"}),
        ("google_hashed_nonce", G, sign(gclaims(nonce=hashlib.sha256(NONCE.encode()).hexdigest()), g1, "RS256", "g1"), {"error": "nonce_mismatch"}),
        ("google_unknown_kid", G, sign(gclaims(), g1, "RS256", "g9"), {"error": "unknown_key"}),
        ("google_no_kid", G, sign(gclaims(), g1, "RS256", None), {"error": "unknown_key"}),
        ("google_tampered_payload", G, tampered, {"error": "bad_signature"}),
        ("google_signed_by_other_key_same_kid", G, sign(gclaims(), evil, "RS256", "g1"), {"error": "bad_signature"}),
        ("google_alg_none", G, raw({"alg": "none", "kid": "g1"}, gclaims()), {"error": "bad_algorithm"}),
        ("google_hs256_with_public_key", G, hs_token, {"error": "bad_algorithm"}),
        ("google_es256_not_allowed", G, sign(gclaims(), gevil_ec, "ES256", "g1"), {"error": "bad_algorithm"}),
        ("google_rs384_not_allowed", G, sign(gclaims(), g1, "RS384", "g1"), {"error": "bad_algorithm"}),
        ("google_unverified_email_required", G, sign(gclaims(email_verified=False), g1, "RS256", "g1"),
         {"error": "email_unverified"}, {"require_verified_email": True}),
        ("google_unverified_email_not_required", G, sign(gclaims(email_verified=False), g1, "RS256", "g1"),
         {"ok": True, "email": None}),
        ("google_two_segments", G, ".".join(good_g.split(".")[:2]), {"error": "malformed"}),
        ("google_too_long", G, good_g + "A" * 9000, {"error": "malformed"}),
        ("google_garbage_header", G, "!!!." + good_g.split(".", 1)[1], {"error": "malformed"}),
        ("apple_good_rs256", A, sign(aclaims(), a1, "RS256", "a1"),
         {"ok": True, "sub": "001234.abcdef0123456789.0420", "email": "x7k2p9q4mz@privaterelay.appleid.com",
          "is_private_email": True}),
        ("apple_good_es256", A, sign(aclaims(), a2, "ES256", "a2"), {"ok": True}),
        ("apple_raw_nonce_refused", A, sign(aclaims(nonce=NONCE), a1, "RS256", "a1"), {"error": "nonce_mismatch"}),
        ("apple_rs256_header_on_ec_key", A, sign(aclaims(), a1, "RS256", "a2"), {"error": "bad_algorithm"}),
        ("apple_google_issuer", A, sign(aclaims(iss="https://accounts.google.com"), a1, "RS256", "a1"), {"error": "wrong_issuer"}),
        ("apple_wrong_bundle", A, sign(aclaims(aud="in.tezsolutions.other"), a1, "RS256", "a1"), {"error": "wrong_audience"}),
        ("apple_google_kid", A, sign(aclaims(), g1, "RS256", "g1"), {"error": "unknown_key"}),
    ]

    out_cases = []
    for c in cases:
        name, prov, tok, expect = c[:4]
        opts = c[4] if len(c) > 4 else {}
        out_cases.append({"name": name, "provider": prov, "token": tok,
                          "audiences": G_AUD if prov == G else A_AUD, "nonce": NONCE, "now": NOW,
                          "require_verified_email": bool(opts.get("require_verified_email")), "expect": expect})

    ok = {"status": 200, "cache_control": "public, max-age=3600, must-revalidate", "kids": ["g1"]}
    H48 = 48 * 3600
    scenarios = [
        {"name": "grace_48h_then_unavailable", "provider": "google", "steps": [
            {"t": 0, "respond": ok, "get": "g1", "expect": "ok", "fetches": 1, "state": "fresh"},
            {"t": 3610, "respond": {"fail": True}, "get": "g1", "expect": "ok", "fetches": 2, "state": "stale"},
            {"t": 3620, "respond": {"fail": True}, "get": "g1", "expect": "ok", "fetches": 2, "state": "stale"},
            {"t": 3600 + H48 - 1, "respond": {"fail": True}, "get": "g1", "expect": "ok", "fetches": 3},
            {"t": 3600 + H48 + 400, "respond": {"fail": True}, "get": "g1", "expect": "keys_unavailable", "fetches": 4,
             "state": "unavailable"},
            {"t": 3600 + H48 + 800, "respond": ok, "get": "g1", "expect": "ok", "fetches": 5, "state": "fresh"},
        ]},
        {"name": "unknown_kid_refresh_at_most_every_5_min", "provider": "google", "steps": [
            {"t": 0, "respond": ok, "get": "g1", "expect": "ok", "fetches": 1},
            {"t": 10, "respond": ok, "get": "g2", "expect": "unknown_key", "fetches": 1},
            {"t": 400, "respond": ok, "get": "g2", "expect": "unknown_key", "fetches": 2},
            {"t": 450, "respond": {"status": 200, "cache_control": "max-age=3600", "kids": ["g1", "g2"]},
             "get": "g2", "expect": "unknown_key", "fetches": 2},
            {"t": 701, "respond": {"status": 200, "cache_control": "max-age=3600", "kids": ["g1", "g2"]},
             "get": "g2", "expect": "ok", "fetches": 3},
        ]},
        {"name": "no_keys_ever", "provider": "google", "steps": [
            {"t": 0, "respond": {"fail": True}, "get": "g1", "expect": "keys_unavailable", "fetches": 1, "state": "unavailable"},
            {"t": 60, "respond": ok, "get": "g1", "expect": "keys_unavailable", "fetches": 1},
            {"t": 301, "respond": ok, "get": "g1", "expect": "ok", "fetches": 2},
        ]},
        {"name": "max_age_honoured", "provider": "google", "steps": [
            {"t": 0, "respond": {"status": 200, "cache_control": "public, max-age=600", "kids": ["g1"]},
             "get": "g1", "expect": "ok", "fetches": 1},
            {"t": 599, "respond": ok, "get": "g1", "expect": "ok", "fetches": 1},
            {"t": 601, "respond": ok, "get": "g1", "expect": "ok", "fetches": 2},
        ]},
        {"name": "http_500_and_bad_json_keep_old_keys", "provider": "google", "steps": [
            {"t": 0, "respond": ok, "get": "g1", "expect": "ok", "fetches": 1},
            {"t": 3601, "respond": {"status": 500, "kids": ["g1"]}, "get": "g1", "expect": "ok", "fetches": 2,
             "state": "stale"},
            {"t": 3901, "respond": {"status": 200, "body": "not json"}, "get": "g1", "expect": "ok", "fetches": 3},
            {"t": 4201, "respond": {"status": 200, "kids": []}, "get": "g1", "expect": "ok", "fetches": 4},
        ]},
        {"name": "no_max_age_defaults_to_1h", "provider": "apple", "steps": [
            {"t": 0, "respond": {"status": 200, "kids": ["a1", "a2"]}, "get": "a2", "expect": "ok", "fetches": 1},
            {"t": 3599, "respond": {"status": 200, "kids": ["a1"]}, "get": "a2", "expect": "ok", "fetches": 1},
        ]},
    ]

    doc = {
        "schema": "tez-idtoken-vectors/1",
        "note": "TEST KEYS ONLY. Made by gen_vectors.py for TEZ-790. Never use these keys anywhere else.",
        "constants": {"clock_skew": 120, "max_token_age": 600, "max_token_bytes": 8192,
                      "kid_refresh_interval": 300, "key_grace": H48, "default_max_age": 3600},
        "jwks": {"google": google_jwks, "apple": apple_jwks},
        "private_keys_pem": {"g1": pem(g1), "g2": pem(g2), "a1": pem(a1), "a2": pem(a2)},
        "cases": out_cases,
        "keycache_scenarios": scenarios,
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print(f"wrote {path}: {len(out_cases)} token cases, {len(scenarios)} key-cache scenarios", file=sys.stderr)


if __name__ == "__main__":
    main()
