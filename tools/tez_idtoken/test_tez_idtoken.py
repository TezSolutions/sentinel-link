"""TEZ-790 T1: the verifier against vectors.json, plus disk cache and a real HTTP key endpoint.

    cd tools/tez_idtoken && python3 -m pytest -q test_tez_idtoken.py
"""

from __future__ import annotations

import http.server
import json
import os
import ssl
import threading

import pytest

import tez_idtoken as t

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "vectors.json"), encoding="utf-8") as _f:
    V = json.load(_f)


def test_constants_match_vectors():
    c = V["constants"]
    assert (c["clock_skew"], c["max_token_age"], c["max_token_bytes"]) == (t.CLOCK_SKEW, t.MAX_TOKEN_AGE, t.MAX_TOKEN_BYTES)
    assert (c["kid_refresh_interval"], c["key_grace"], c["default_max_age"]) == (t.KID_REFRESH_INTERVAL, t.KEY_GRACE, t.DEFAULT_MAX_AGE)


def _static_cache(provider: str, now: float) -> t.KeyCache:
    body = json.dumps(V["jwks"][provider]).encode()
    return t.KeyCache(t.PROVIDERS[provider], fetcher=lambda url, to: (200, {"cache-control": "max-age=3600"}, body),
                      clock=lambda: now)


@pytest.mark.parametrize("case", V["cases"], ids=[c["name"] for c in V["cases"]])
def test_vector(case):
    keys = _static_cache(case["provider"], case["now"])
    exp = case["expect"]
    if "error" in exp:
        with pytest.raises(t.IdTokenError) as ei:
            t.verify(case["provider"], case["token"], case["audiences"], case["nonce"], keys,
                     require_verified_email=case["require_verified_email"], now=case["now"])
        assert ei.value.code == exp["error"], str(ei.value)
        assert case["token"][:40] not in str(ei.value)  # errors never echo the token
    else:
        ident = t.verify(case["provider"], case["token"], case["audiences"], case["nonce"], keys,
                         require_verified_email=case["require_verified_email"], now=case["now"])
        assert ident.provider == case["provider"]
        for k in ("sub", "email", "is_private_email"):
            if k in exp:
                assert getattr(ident, k) == exp[k], k


def _scenario_fetcher(provider: str, state: dict):
    keys = {k["kid"]: k for k in V["jwks"][provider]["keys"]}

    def fetch(url, timeout):
        state["fetches"] += 1
        r = state["respond"]
        if r.get("fail"):
            raise OSError("network down")
        body = r["body"].encode() if "body" in r else json.dumps({"keys": [keys[k] for k in r.get("kids", [])]}).encode()
        headers = {"cache-control": r["cache_control"]} if "cache_control" in r else {}
        return r.get("status", 200), headers, body
    return fetch


@pytest.mark.parametrize("sc", V["keycache_scenarios"], ids=[s["name"] for s in V["keycache_scenarios"]])
def test_keycache_scenario(sc):
    st = {"fetches": 0, "respond": None, "now": 0}
    kc = t.KeyCache(t.PROVIDERS[sc["provider"]], fetcher=_scenario_fetcher(sc["provider"], st), clock=lambda: st["now"])
    for i, step in enumerate(sc["steps"]):
        st["now"], st["respond"] = step["t"], step["respond"]
        if step["expect"] == "ok":
            assert kc.get(step["get"])["kid"] == step["get"], f"step {i}"
        else:
            with pytest.raises(t.IdTokenError) as ei:
                kc.get(step["get"])
            assert ei.value.code == step["expect"], f"step {i}"
        assert st["fetches"] == step["fetches"], f"step {i}: fetches"
        if "state" in step:
            assert kc.status()["state"] == step["state"], f"step {i}: state"


def test_disk_cache_survives_restart_and_offline(tmp_path):
    path = str(tmp_path / "google.jwks.json")
    body = json.dumps(V["jwks"]["google"]).encode()
    now = {"t": 1000}
    kc = t.KeyCache(t.GOOGLE, cache_path=path, fetcher=lambda u, to: (200, {"cache-control": "max-age=3600"}, body),
                    clock=lambda: now["t"])
    assert kc.get("g1")
    assert os.path.exists(path)

    def offline(u, to):
        raise OSError("offline")
    # restart with no network: the disk copy is used, no fetch needed while fresh
    calls = []
    kc2 = t.KeyCache(t.GOOGLE, cache_path=path, fetcher=lambda u, to: calls.append(1) or offline(u, to),
                     clock=lambda: now["t"] + 100)
    assert kc2.get("g2") and kc2.status()["state"] == "fresh" and calls == []
    # broken cache file is ignored
    with open(path, "w") as f:
        f.write("{broken")
    kc3 = t.KeyCache(t.GOOGLE, cache_path=path, fetcher=offline, clock=lambda: now["t"])
    with pytest.raises(t.IdTokenError) as ei:
        kc3.get("g1")
    assert ei.value.code == "keys_unavailable"


def test_end_to_end_with_disk_cache(tmp_path):
    case = next(c for c in V["cases"] if c["name"] == "apple_good_es256")
    body = json.dumps(V["jwks"]["apple"]).encode()
    kc = t.KeyCache(t.APPLE, cache_path=str(tmp_path / "a.json"), fetcher=lambda u, to: (200, {}, body),
                    clock=lambda: case["now"])
    ident = t.verify("apple", case["token"], case["audiences"], case["nonce"], kc, now=case["now"])
    assert ident.sub == "001234.abcdef0123456789.0420"


def test_https_only():
    with pytest.raises(t.IdTokenError) as ei:
        t.https_fetch("http://www.googleapis.com/oauth2/v3/certs")
    assert ei.value.code == "keys_unavailable"


class _Handler(http.server.BaseHTTPRequestHandler):
    body = b""
    hits = 0

    def do_GET(self):  # noqa: N802
        type(self).hits += 1
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "public, max-age=21600, must-revalidate, no-transform")
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *a):
        pass


def test_fake_key_endpoint_over_tls(tmp_path):
    """The default fetcher against a local HTTPS key endpoint (self-signed, trusted only for this test)."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import ipaddress
    import urllib.request

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    cert_pem, key_pem = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))

    _Handler.body, _Handler.hits = json.dumps(V["jwks"]["google"]).encode(), 0
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(str(cert_pem), str(key_pem))
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        cctx = ssl.create_default_context(cafile=str(cert_pem))
        orig = urllib.request.urlopen
        urllib.request.urlopen = lambda req, timeout=None: orig(req, timeout=timeout, context=cctx)
        try:
            url = f"https://127.0.0.1:{srv.server_address[1]}/certs"
            case = V["cases"][0]
            kc = t.KeyCache(t.GOOGLE, jwks_url=url, clock=lambda: case["now"])
            ident = t.verify("google", case["token"], case["audiences"], case["nonce"], kc, now=case["now"])
            assert ident.email == "alice.tez@gmail.com"
            st = kc.status()
            assert st["expires_at"] - st["fetched_at"] == 21600 and _Handler.hits == 1
        finally:
            urllib.request.urlopen = orig
    finally:
        srv.shutdown()


def test_misuse_is_a_programming_error():
    case = V["cases"][0]
    kc = _static_cache("google", case["now"])
    with pytest.raises(ValueError):
        t.verify("google", case["token"], [], case["nonce"], kc, now=case["now"])
    with pytest.raises(ValueError):
        t.verify("google", case["token"], case["audiences"], "", kc, now=case["now"])
    with pytest.raises(ValueError):
        t.verify("apple", case["token"], case["audiences"], case["nonce"], kc, now=case["now"])
    with pytest.raises(t.IdTokenError) as ei:
        t.verify("facebook", case["token"], case["audiences"], case["nonce"], kc, now=case["now"])
    assert ei.value.code == "unknown_provider"


@pytest.mark.parametrize("raw,max_age", [("public, max-age=21600, must-revalidate", 21600), ("max-age=5", 60),
                                         ("no-cache", 3600), (None, 3600), ("max-age=99999999", 7 * 86400)])
def test_parse_max_age(raw, max_age):
    assert t.parse_max_age(raw) == max_age


def test_email_hint():
    assert t.email_hint("alice.tez@gmail.com") == "a••••@gmail.com"
    assert t.email_hint(None) == "" and t.email_hint("nope") == ""
