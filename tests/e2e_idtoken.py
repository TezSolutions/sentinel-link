"""Google / Apple sign-in on the hub, against a real hub core (TEZ-790 H1, plan tests T2 and T3).

Throwaway test node only.  Runs where the core is reachable on HUB_URL (default http://127.0.0.1:8123), e.g. inside the
pinned HA image with host networking, after ``e2e_gateway.py setup`` (owner, Link tokens, household members).

A fake Google and Apple key endpoint runs inside this process on https://127.0.0.1:9443 (TLS cert from the lab's throwaway
CA, which the core trusts).  The hub reads it from <config>/tez/signin.json, written by the lab script.  The signing keys
are test keys kept in $GW_STATE/idp.json so a second run (after a hub restart) signs with the same keys.

  python3 tests/e2e_idtoken.py all          T2 + T3 + a known phone after a new sign-in (TEZ-898)
  python3 tests/e2e_idtoken.py restart      after `docker restart`: links survive, sign-in still works

Exit status: number of failed checks (capped at 100).  Nothing prints a password, token or key.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import ssl
import sys
import time
from typing import Any

import aiohttp
import jwt
from aiohttp import web
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e_gateway as g  # noqa: E402  (helpers: state files, native WS, owner token)

BASE = g.BASE
API = f"{BASE}/api/sentinel_link/v1"
AUTH = f"{API}/auth"
CERTS = os.environ.get("GW_CERTS", "/gw/certs")
GOOGLE_AUD = "lab-web.apps.googleusercontent.com"
APPLE_AUD = "in.tezsolutions.homesentinel"
CLIENT = "lab.homesentinel"
REDIRECT = "in.tezsolutions.homesentinel:/oauth"
FAILS = g.FAILS
check = g.check


# ------------------------------------------------------------------ fake providers
def _keys() -> dict[str, Any]:
    st = g._load("idp.json")
    if st is None:
        rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ek = ec.generate_private_key(ec.SECP256R1())
        pem = lambda k: k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,  # noqa: E731
                                        serialization.NoEncryption()).decode()
        st = {"google": pem(rk), "apple": pem(ek), "kid_g": "lab-g-" + secrets.token_hex(4), "kid_a": "lab-a-" + secrets.token_hex(4)}
        g._save("idp.json", st)
    return {"google": serialization.load_pem_private_key(st["google"].encode(), None),
            "apple": serialization.load_pem_private_key(st["apple"].encode(), None),
            "kid_g": st["kid_g"], "kid_a": st["kid_a"]}


K = _keys()
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)     # someone else's key, never published


def _jwk(priv, kid: str, alg: str) -> dict:
    d = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()) if alg == "RS256"
                   else jwt.algorithms.ECAlgorithm.to_jwk(priv.public_key()))
    d.update(kid=kid, alg=alg, use="sig")
    return d


FETCHES = {"google": 0, "apple": 0}


async def start_idp() -> web.AppRunner:
    async def jwks(request: web.Request) -> web.Response:
        p = request.match_info["p"]
        FETCHES[p] = FETCHES.get(p, 0) + 1
        keys = [_jwk(K["google"], K["kid_g"], "RS256")] if p == "google" else [_jwk(K["apple"], K["kid_a"], "ES256")]
        return web.json_response({"keys": keys}, headers={"Cache-Control": "public, max-age=3600"})
    app = web.Application()
    app.router.add_get("/{p}", jwks)
    run = web.AppRunner(app)
    await run.setup()
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(os.path.join(CERTS, "idp.pem"), os.path.join(CERTS, "idp.key"))
    await web.TCPSite(run, "127.0.0.1", 9443, ssl_context=ctx).start()
    return run


def mint(provider: str, sub: str, nonce: str, *, email: str | None = None, verified: bool = True, aud: str | None = None,
         iat_off: int = 0, exp_off: int = 600, key=None, kid: str | None = None, alg: str | None = None, iss: str | None = None,
         hash_nonce: bool | None = None) -> str:
    now = int(time.time()) + iat_off
    apple = provider == "apple"
    claims: dict[str, Any] = {"iss": iss or ("https://appleid.apple.com" if apple else "https://accounts.google.com"),
                              "aud": aud or (APPLE_AUD if apple else GOOGLE_AUD), "sub": sub, "iat": now, "exp": now + exp_off,
                              "nonce": hashlib.sha256(nonce.encode()).hexdigest() if (apple if hash_nonce is None else hash_nonce) else nonce}
    if email:
        claims.update(email=email, email_verified=verified)
    if alg == "none":
        h = base64.urlsafe_b64encode(json.dumps({"alg": "none", "kid": kid or K["kid_g"]}).encode()).rstrip(b"=").decode()
        b = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        return f"{h}.{b}."
    return jwt.encode(claims, key or (K["apple"] if apple else K["google"]), algorithm=alg or ("ES256" if apple else "RS256"),
                      headers={"kid": kid or (K["kid_a"] if apple else K["kid_g"])})


# ------------------------------------------------------------------ hub calls
def pkce() -> tuple[str, str]:
    v = secrets.token_urlsafe(48)
    return v, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


class Hub:
    def __init__(self, s: aiohttp.ClientSession) -> None:
        self.s = s
        self.ip = "203.0.113.10"

    def h(self, token: str | None = None) -> dict[str, str]:
        out = {"X-Sentinel-Client-IP": self.ip}        # the core honours it from loopback: one address per test block
        if token:
            out["Authorization"] = f"Bearer {token}"
        return out

    async def call(self, method: str, url: str, token: str | None = None, body: Any = None, form: Any = None) -> tuple[int, Any]:
        async with self.s.request(method, url, json=body, data=form, headers=self.h(token)) as r:
            try:
                return r.status, await r.json(content_type=None)
            except ValueError:
                return r.status, None

    async def nonce(self, challenge: str) -> tuple[int, Any]:
        return await self.call("POST", f"{AUTH}/idtoken/nonce", body={"client_id": CLIENT, "redirect_uri": REDIRECT,
                                                                       "code_challenge": challenge})

    async def signin(self, provider: str, token: str, nonce_id: str, challenge: str, **extra: Any) -> tuple[int, Any]:
        return await self.call("POST", f"{AUTH}/idtoken", body={"client_id": CLIENT, "redirect_uri": REDIRECT, "code_challenge": challenge,
                                                                 "provider": provider, "id_token": token, "nonce_id": nonce_id,
                                                                 "state": "st-1", **extra})

    async def redeem(self, code: str, verifier: str) -> tuple[int, Any]:
        return await self.call("POST", f"{AUTH}/token", form={"grant_type": "authorization_code", "code": code, "client_id": CLIENT,
                                                               "redirect_uri": REDIRECT, "code_verifier": verifier})

    async def full(self, provider: str, sub: str, **mk: Any) -> tuple[int, Any, dict | None]:
        """Nonce -> provider token -> hub code -> PKCE redeem.  Returns (status of /idtoken, its body, token response or None)."""
        v, ch = pkce()
        st, n = await self.nonce(ch)
        if st != 200:
            return st, n, None
        st, out = await self.signin(provider, mint(provider, sub, n["nonce"], **mk), n["nonce_id"], ch)
        if st != 200:
            return st, out, None
        st2, tokres = await self.redeem(out["code"], v)
        return st, out, (tokres if st2 == 200 else {"_status": st2, **(tokres or {})})

    async def ident(self, token: str, **body: Any) -> tuple[int, Any]:
        return await self.call("POST", f"{AUTH}/identities", token, body=body)


def err(d: Any) -> Any:
    if not isinstance(d, dict):
        return d
    e = d.get("error")
    return e.get("code") if isinstance(e, dict) else e


# ------------------------------------------------------------------ fixtures
async def fixtures(s: aiohttp.ClientSession) -> dict[str, Any]:
    """Own throwaway people (known passwords for the step-up), their household roles and Link tokens."""
    fx = g._load("idt_users.json", {})
    lt = g._load("link_tokens.json")
    tok = await g.owner_ha(s)
    if "owner" not in fx:
        (me,) = await g.native_cmds(s, tok, [{"type": "auth/current_user"}])
        (t,) = await g.native_cmds(s, tok, [{"type": "sentinel_link/token_create", "user_id": me["result"]["id"],
                                             "name": "e2eid owner admin", "scopes": ["users:write"]}])
        fx["owner"] = {"user_id": me["result"]["id"], "password": g._load("owner.json")["password"], "link": t["result"]["token"]}
        (t,) = await g.native_cmds(s, tok, [{"type": "sentinel_link/token_create", "user_id": me["result"]["id"],
                                             "name": "e2eid owner no scope"}])
        fx["owner"]["link_noscope"] = t["result"]["token"]
    for name, member in (("adult", {"role": "adult"}), ("adult2", {"role": "adult"}), ("child", g.MEMBERS["child"]),
                         ("guest", g.MEMBERS["guest"])):
        if name in fx:
            continue
        pw = secrets.token_urlsafe(18)
        (u,) = await g.native_cmds(s, tok, [{"type": "config/auth/create", "name": f"E2EID {name}", "group_ids": ["system-users"],
                                             "local_only": False}])
        uid = u["result"]["user"]["id"]
        (c,) = await g.native_cmds(s, tok, [{"type": "config/auth_provider/homeassistant/create", "user_id": uid,
                                             "username": f"e2eid{name}", "password": pw}])
        assert c.get("success"), c
        st, _ = await g.rest(s, "PUT", f"/members/{uid}", lt["owner"], member)
        (t,) = await g.native_cmds(s, tok, [{"type": "sentinel_link/token_create", "user_id": uid, "name": f"e2eid {name}"}])
        fx[name] = {"user_id": uid, "password": pw, "link": t["result"]["token"], "member_http": st}
        g._save("idt_users.json", fx)
    async with s.put(f"{AUTH}/clients", json={"client_id": CLIENT, "name": "Lab Home Sentinel", "redirect_uris": [REDIRECT]},
                     headers={"Authorization": f"Bearer {lt['owner']}"}) as r:
        check("lab app registered", r.status == 200, r.status)
    g._save("idt_users.json", fx)
    return fx


async def login_log(hub: Hub, fx: dict, **q: Any) -> dict:
    qs = "&".join(f"{k}={v}" for k, v in q.items())
    st, d = await hub.call("GET", f"{API}/logins?limit=200&{qs}", fx["owner"]["link"])
    return d if st == 200 else {"_status": st, "logins": [], "integrity": {}}


# ------------------------------------------------------------------ T2: linking, sign-in, unlink, roles
async def t2(s: aiohttp.ClientSession, fx: dict) -> None:
    hub = Hub(s)
    O, A, A2, C, G = fx["owner"], fx["adult"], fx["adult2"], fx["child"], fx["guest"]
    print("T2 linking and sign-in")
    st, m = await hub.call("GET", f"{AUTH}/methods")
    check("methods: google and apple offered, password always", st == 200 and m.get("google") and m.get("apple") and m.get("password"), m)

    sub_a = "g-adult-" + secrets.token_hex(4)
    hub.ip = "203.0.113.21"
    st, out, _ = await hub.full("google", sub_a, email="e2eid.adult@lab.test")
    check("unlinked Google account is refused (not_linked)", st == 401 and err(out) == "not_linked", (st, out))

    st, out = await hub.ident(O["link"], action="link_email", user_id=A["user_id"], provider="google", email="E2EID.Adult@lab.test")
    check("owner link by e-mail without password -> step-up refused", st == 401 and err(out) == "step_up_failed", (st, out))
    st, out = await hub.ident(O["link_noscope"], action="link_email", user_id=A["user_id"], provider="google",
                              email="e2eid.adult@lab.test", password=O["password"])
    check("owner token without users:write cannot link others", st == 403, (st, out))
    st, out = await hub.ident(A["link"], action="link_email", user_id=A2["user_id"], provider="google",
                              email="x@lab.test", password=A["password"])
    check("an adult cannot link another person", st == 403, (st, out))
    st, out = await hub.ident(O["link"], action="link_email", user_id=A["user_id"], provider="google",
                              email="E2EID.Adult@lab.test", password=O["password"])
    check("owner links adult by e-mail -> pending", st == 200 and out["links"][0]["status"] == "pending"
          and out["links"][0]["email_hint"] == "e••••@lab.test", (st, out))
    st, out = await hub.ident(O["link"], action="link_email", user_id=A2["user_id"], provider="google",
                              email="e2eid.adult@lab.test", password=O["password"])
    check("same e-mail cannot wait for a second person", st == 409 and err(out) == "email_pending_for_other", (st, out))

    st, out, _ = await hub.full("google", sub_a, email="e2eid.adult@lab.test", verified=False)
    check("unverified e-mail does not bind the pending link", st == 401 and err(out) == "not_linked", (st, out))
    st, out, tr = await hub.full("google", sub_a, email="e2eid.adult@lab.test")
    check("first verified Google sign-in binds and returns a code + state", st == 200 and out.get("state") == "st-1", (st, out))
    check("code redeems with the PKCE verifier into a session", bool(tr) and tr.get("access_token") and tr.get("user", {}).get("id") == A["user_id"], tr)
    g_sess = tr or {}
    st, out, tr = await hub.full("google", sub_a, email="changed.address@lab.test")
    check("after binding, the Google account id counts, not the e-mail", st == 200 and bool(tr) and tr.get("access_token"), (st, out))
    st, out = await hub.call("GET", f"{AUTH}/tokens?all=1", O["link"])
    meths = {t.get("method") for t in (out or {}).get("tokens", []) if t.get("user_id") == A["user_id"]}
    check("session records method google", st == 200 and "google" in meths, (st, meths))

    # one Google account -> one person
    st, n = await hub.ident(A2["link"], action="nonce")
    st, out = await hub.ident(A2["link"], action="link_self", provider="google", nonce_id=n["nonce_id"],
                              id_token=mint("google", sub_a, n["nonce"], email="e2eid.adult@lab.test"), password=A2["password"])
    check("a second person cannot link the same Google account", st == 409 and err(out) == "used_by_other", (st, out))
    st, n = await hub.ident(A2["link"], action="nonce")
    st, out = await hub.ident(A2["link"], action="link_self", provider="google", nonce_id=n["nonce_id"],
                              id_token=mint("google", "g-other", n["nonce"]), password="wrong")
    check("self-link with a wrong password is refused", st == 401 and err(out) == "step_up_failed", (st, out))

    # Apple: self-link only
    st, out = await hub.ident(O["link"], action="link_email", user_id=A["user_id"], provider="apple", email="a@lab.test",
                              password=O["password"])
    check("Apple cannot be linked by e-mail", st == 400 and err(out) == "email_link_google_only", (st, out))
    sub_aa = "001234." + secrets.token_hex(8)
    st, n = await hub.ident(A["link"], action="nonce")
    st, out = await hub.ident(A["link"], action="link_self", provider="apple", nonce_id=n["nonce_id"],
                              id_token=mint("apple", sub_aa, n["nonce"], email="abc123@privaterelay.appleid.com"), password=A["password"])
    check("adult self-links Apple (hidden e-mail)", st == 200 and any(l["provider"] == "apple" and l["status"] == "active"
                                                                      for l in out.get("links", [])), (st, out))
    st, out, tr = await hub.full("apple", sub_aa)
    check("Apple sign-in (ES256, hashed nonce) works", st == 200 and bool(tr) and tr.get("access_token"), (st, out))

    # Children and Guests need the owner switch
    sub_c = "g-child-" + secrets.token_hex(4)
    st, n = await hub.ident(C["link"], action="nonce")
    st, out = await hub.ident(C["link"], action="link_self", provider="google", nonce_id=n["nonce_id"],
                              id_token=mint("google", sub_c, n["nonce"]), password=C["password"])
    check("child self-link is stored", st == 200, (st, out))
    check("child is not allowed by default", out.get("allowed") is False, out)
    hub.ip = "203.0.113.22"
    st, out, _ = await hub.full("google", sub_c)
    check("child Google sign-in refused until the owner allows it", st == 403 and err(out) == "not_allowed", (st, out))
    st, out = await hub.ident(C["link"], action="allow", user_id=C["user_id"], allowed=True, password=C["password"])
    check("a child cannot turn it on for themselves", st == 403, (st, out))
    st, out = await hub.ident(O["link"], action="allow", user_id=C["user_id"], allowed=True, password=O["password"])
    check("owner turns provider sign-in on for the child", st == 200 and out.get("allowed") is True, (st, out))
    st, out, tr = await hub.full("google", sub_c)
    check("child Google sign-in works after the owner allows it", st == 200 and bool(tr) and tr.get("access_token"), (st, out))
    sub_gu = "g-guest-" + secrets.token_hex(4)
    st, n = await hub.ident(G["link"], action="nonce")
    await hub.ident(G["link"], action="link_self", provider="google", nonce_id=n["nonce_id"], id_token=mint("google", sub_gu, n["nonce"]),
                    password=G["password"])
    st, out, _ = await hub.full("google", sub_gu)
    check("guest Google sign-in refused by default", st == 403 and err(out) == "not_allowed", (st, out))

    # disabled person
    tok = await g.owner_ha(s)
    (r,) = await g.native_cmds(s, tok, [{"type": "config/auth/update", "user_id": A["user_id"], "is_active": False}])
    st, out, _ = await hub.full("google", sub_a)
    check("disabled person is refused", st == 403 and err(out) == "inactive", (st, out))
    await g.native_cmds(s, tok, [{"type": "config/auth/update", "user_id": A["user_id"], "is_active": True}])

    # a password session to compare with after unlink
    hub.ip = "203.0.113.23"
    v, ch = pkce()
    async with s.post(f"{AUTH}/authorize", data={"client_id": CLIENT, "redirect_uri": REDIRECT, "state": "p", "code_challenge": ch,
                                                 "code_challenge_method": "S256", "response_type": "code", "username": "e2eidadult",
                                                 "password": A["password"]}, allow_redirects=False, headers=hub.h()) as r:
        loc = r.headers.get("Location", "")
    code = dict(x.split("=", 1) for x in loc.split("?", 1)[-1].split("&") if "=" in x).get("code", "")
    st, pw_sess = await hub.redeem(code, v)
    check("password sign-in still works for a linked person", st == 200 and pw_sess.get("access_token"), (st, loc[:40]))

    # unlink ends Google sessions only; the password stays
    st, out = await hub.ident(A["link"], action="unlink", provider="google", password=A["password"])
    check("adult unlinks Google (with password)", st == 200 and not any(l["provider"] == "google" for l in out.get("links", [])), (st, out))
    st, out = await hub.call("POST", f"{AUTH}/token", form={"grant_type": "refresh_token", "refresh_token": g_sess.get("refresh_token", ""),
                                                             "client_id": CLIENT})
    check("the Google session's refresh token no longer works", st == 400, (st, out))
    st, out = await hub.call("POST", f"{AUTH}/token", form={"grant_type": "refresh_token", "refresh_token": pw_sess.get("refresh_token", ""),
                                                             "client_id": CLIENT})
    check("the password session survives the unlink", st == 200, (st, out))
    st, out, _ = await hub.full("google", sub_a)
    check("after unlink the Google account is refused", st == 401 and err(out) == "not_linked", (st, out))
    st, out = await hub.ident(A["link"], action="unlink", provider="google", password=A["password"])
    check("unlinking twice -> not_linked", st == 404, (st, out))
    st, out = await hub.call("GET", f"{AUTH}/identities?user_id={A['user_id']}", A2["link"])
    check("another adult cannot read someone's links", st == 403, (st, out))
    st, out = await hub.call("GET", f"{AUTH}/identities?user_id={A['user_id']}", O["link"])
    check("owner reads the adult's links (apple stays)", st == 200 and [l["provider"] for l in out["links"]] == ["apple"], (st, out))

    # login log: method recorded, chain still verifies
    d = await login_log(hub, fx, method="google")
    outs = {e["outcome"] for e in d["logins"]}
    check("login log has Google entries with method", {"success", "not_linked", "blocked"} <= outs, outs)
    check("login log records link/unlink events", {"link", "unlink"} <= {e["outcome"] for e in (await login_log(hub, fx))["logins"]}, "")
    check("login log hash chain verifies", d.get("integrity", {}).get("ok") is True, d.get("integrity"))
    a = await login_log(hub, fx, method="apple")
    check("Apple sign-in in the login log", any(e["outcome"] == "success" for e in a["logins"]), "")
    check("no token or e-mail address in the log", "e2eid.adult@lab.test" not in json.dumps(d) and "eyJ" not in json.dumps(d), "")
    g._save("idt_state.json", {"sub_aa": sub_aa, "sub_c": sub_c})


# ------------------------------------------------------------------ T3: replay and forgery
async def t3(s: aiohttp.ClientSession, fx: dict) -> None:
    hub = Hub(s)
    hub.ip = "203.0.113.31"
    sub = g._load("idt_state.json")["sub_aa"]           # adult's Apple link from T2
    print("T3 replay and forgery")
    v, ch = pkce()
    _, n = await hub.nonce(ch)
    t = mint("apple", sub, n["nonce"])
    st, out = await hub.signin("apple", t, n["nonce_id"], ch)
    check("good token -> code", st == 200, (st, out))
    st2, out2 = await hub.signin("apple", t, n["nonce_id"], ch)
    check("same token and nonce again -> refused (nonce used)", st2 == 400 and err(out2) == "invalid_nonce", (st2, out2))
    st3, out3 = await hub.redeem(out.get("code", ""), "x" * 50)
    check("code with the wrong PKCE verifier -> invalid_grant", st3 == 400 and err(out3) == "invalid_grant", (st3, out3))
    st4, _ = await hub.redeem(out.get("code", ""), v)
    check("code is dead after a wrong-verifier try", st4 == 400, st4)

    v2, ch2 = pkce()
    _, n2 = await hub.nonce(ch2)                       # another client's sign-in
    v3, ch3 = pkce()
    st, out = await hub.signin("apple", mint("apple", sub, n2["nonce"]), n2["nonce_id"], ch3)
    check("token for another sign-in's nonce (other PKCE challenge) -> refused", st == 400 and err(out) == "invalid_nonce", (st, out))

    async def one(label: str, **mk: Any) -> None:
        vx, chx = pkce()
        _, nx = await hub.nonce(chx)
        nonce = mk.pop("nonce", nx["nonce"])
        stx, outx = await hub.signin(mk.pop("provider", "apple"), mint(mk.pop("as_provider", "apple"), sub, nonce, **mk), nx["nonce_id"], chx)
        check(label, stx == 401 and err(outx) == "invalid_token", (stx, outx))

    hub.ip = "203.0.113.32"
    await one("nonce in the token differs from the issued one", nonce="not-the-issued-nonce")
    await one("wrong audience", aud="com.example.other")
    await one("wrong issuer", iss="https://evil.example")
    await one("expired token", iat_off=-1200, exp_off=300)
    hub.ip = "203.0.113.33"
    await one("issued in the future", iat_off=900)
    await one("signed by someone else's key under our kid", key=OTHER, alg="RS256", kid=K["kid_a"])
    await one("alg none", alg="none", kid=K["kid_a"])
    await one("unhashed nonce for Apple", hash_nonce=False)
    hub.ip = "203.0.113.34"
    pub = K["google"].public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    vx, chx = pkce()
    _, nx = await hub.nonce(chx)
    hs = jwt.encode({"iss": "https://accounts.google.com", "aud": GOOGLE_AUD, "sub": "x", "iat": int(time.time()), "exp": int(time.time()) + 600,
                     "nonce": nx["nonce"]}, hashlib.sha256(pub).digest(), algorithm="HS256", headers={"kid": K["kid_g"]})
    stx, outx = await hub.signin("google", hs, nx["nonce_id"], chx)
    check("HS256 signed with key material -> refused", stx == 401 and err(outx) == "invalid_token", (stx, outx))

    # a self-link nonce cannot be used at the app sign-in, and the reverse
    A = fx["adult"]
    _, ln = await hub.ident(A["link"], action="nonce")
    vx, chx = pkce()
    stx, outx = await hub.signin("apple", mint("apple", sub, ln["nonce"]), ln["nonce_id"], chx)
    check("self-link nonce refused at app sign-in", stx == 400 and err(outx) == "invalid_nonce", (stx, outx))
    _, an = await hub.nonce(chx)
    stx, outx = await hub.ident(A["link"], action="link_self", provider="apple", nonce_id=an["nonce_id"],
                                id_token=mint("apple", sub, an["nonce"]), password=A["password"])
    check("app sign-in nonce refused for a self-link", stx == 400 and err(outx) == "invalid_nonce", (stx, outx))
    st, out = await hub.call("POST", f"{AUTH}/idtoken/nonce", body={"client_id": "not.registered", "redirect_uri": REDIRECT,
                                                                     "code_challenge": chx})
    check("nonce for an unknown app -> refused", st == 401, (st, out))

    # throttle: repeated bad tokens lock the address (8 failures), then even a good token waits
    hub.ip = "203.0.113.35"
    for _ in range(8):
        vx, chx = pkce()
        _, nx = await hub.nonce(chx)
        await hub.signin("apple", mint("apple", sub, nx["nonce"], key=OTHER, alg="RS256", kid=K["kid_a"]), nx["nonce_id"], chx)
    st, out, _ = await hub.full("apple", sub)
    check("address locked after repeated bad tokens", st == 429, (st, out))
    hub.ip = "203.0.113.36"
    st, out, tr = await hub.full("apple", sub)
    check("another address still signs in", st == 200 and bool(tr) and tr.get("access_token"), (st, out))
    check("keys fetched over HTTPS from the (fake) provider endpoints", FETCHES["apple"] >= 1 and FETCHES["google"] >= 1, FETCHES)


# ------------------------------------------------------------------ TEZ-898: a known phone after a new sign-in
def proof(key: str, token: str) -> str:
    raw = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
    return base64.urlsafe_b64encode(hmac.new(raw, token.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()


async def phone(s: aiohttp.ClientSession, fx: dict) -> None:
    hub = Hub(s)
    hub.ip = "203.0.113.51"
    sub, A, A2 = g._load("idt_state.json")["sub_aa"], fx["adult"], fx["adult2"]      # adult's Apple link from T2
    print("phone: new sign-in on a phone the hub knows")
    reg = {"app_id": "in.tezsolutions.homesentinel", "app_name": "Home Sentinel", "app_version": "0.1", "device_name": "E2EID Phone",
           "manufacturer": "Tez", "model": "Test", "os_name": "iOS", "os_version": "18", "device_id": "e2eid-" + secrets.token_hex(4),
           "app_data": {"push_websocket_channel": False, "sentinel_push_e2e": True}}

    async def pw_session(who: dict, name: str) -> dict:
        v, ch = pkce()
        async with s.post(f"{AUTH}/authorize", data={"client_id": CLIENT, "redirect_uri": REDIRECT, "code_challenge": ch, "username": name,
                                                     "code_challenge_method": "S256", "response_type": "code", "password": who["password"]},
                          allow_redirects=False, headers=hub.h()) as r:
            loc = r.headers.get("Location", "")
        code = dict(x.split("=", 1) for x in loc.split("?", 1)[-1].split("&") if "=" in x).get("code", "")
        return (await hub.redeem(code, v))[1]

    first = await pw_session(A, "e2eidadult")
    st, dev = await hub.call("POST", f"{g.GW}/mobile_app/registrations", first["access_token"], body=reg)
    check("phone registers under a password session", st == 201 and dev.get("sentinel_push_key"), st)
    wid, key = dev["webhook_id"], dev["sentinel_push_key"]
    wh, sess = f"{g.GW}/mobile_app/webhook/{wid}", f"{g.GW}/devices/{wid}/session"
    cfg = {"type": "get_config"}

    st, _, new = await hub.full("apple", sub)
    at = new["access_token"]
    st, out = await hub.call("POST", f"{g.GW}/mobile_app/registrations", at, body={**reg, "device_id": "e2eid-new"})
    check("an Apple session cannot add a new phone", st == 403 and err(out) == "setup_code_required", (st, out))
    st, _ = await hub.call("POST", wh, at, body=cfg)
    check("new session: the phone's webhook is refused before it is tied", st == 404, st)
    st, out = await hub.call("POST", sess, at, body={"proof": proof(key, first["access_token"])})
    check("proof made for another session is refused", st == 403 and err(out) == "proof_failed", (st, out))
    st, out = await hub.call("POST", sess, at, body={})
    check("no proof is refused", st == 403 and err(out) == "proof_failed", (st, out))
    other = await pw_session(A2, "e2eidadult2")
    st, out = await hub.call("POST", sess, other["access_token"], body={"proof": proof(key, other["access_token"])})
    check("another person is refused, also with the phone's key", st == 409 and err(out) == "other_person", (st, out))
    st, out = await hub.call("POST", f"{g.GW}/devices/{'0' * 64}/session", at, body={"proof": proof(key, at)})
    check("unknown phone -> not_found", st == 404 and err(out) == "not_found", (st, out))
    st, _ = await hub.call("POST", wh, first["access_token"], body=cfg)
    check("refused tries leave the first session working", st == 200, st)

    st, out = await hub.call("POST", sess, at, body={"proof": proof(key, at)})
    check("same person + the phone's key: tied to the new session", st == 200 and out.get("ok") is True, (st, out))
    st, _ = await hub.call("POST", wh, at, body=cfg)
    check("webhook works in the new session", st == 200, st)
    st, _ = await hub.call("POST", wh, first["access_token"], body=cfg)
    check("the old session is ended", st == 401, st)
    st, out = await hub.call("POST", sess, at, body={"proof": proof(key, at)})
    check("sending it twice is harmless", st == 200, (st, out))
    st, _ = await hub.call("POST", wh, at, body=cfg)
    check("...and the session stays alive", st == 200, st)

    st, out = await hub.call("GET", f"{AUTH}/identities", at)
    check("own sign-in methods say if two-step sign-in is on", st == 200 and out.get("two_step") is False, (st, out))
    st, _ = await hub.call("DELETE", f"{g.GW}/devices/{wid}", at)
    check("phone removed", st == 200, st)


async def restart_check(s: aiohttp.ClientSession, fx: dict) -> None:
    hub = Hub(s)
    hub.ip = "203.0.113.41"
    stt = g._load("idt_state.json")
    print("after hub restart")
    st, out, tr = await hub.full("apple", stt["sub_aa"])
    check("Apple link survives a hub restart", st == 200 and bool(tr) and tr.get("access_token"), (st, out))
    st, out, tr = await hub.full("google", stt["sub_c"])
    check("child allow switch survives a hub restart", st == 200, (st, out))
    st, out = await hub.call("GET", f"{AUTH}/methods")
    check("methods still offered after restart", st == 200 and out.get("apple"), out)


async def main() -> int:
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    run = await start_idp()
    try:
        async with aiohttp.ClientSession() as s:
            await g.wait_api(s)
            fx = await fixtures(s)
            if what in ("all", "t2"):
                await t2(s, fx)
            if what in ("all", "t3"):
                await t3(s, fx)
            if what in ("all", "phone"):
                await phone(s, fx)
            if what == "restart":
                await restart_check(s, fx)
    finally:
        await run.cleanup()
    print(f"\n{'ALL PASS' if not FAILS else f'{len(FAILS)} FAILED: ' + ', '.join(FAILS)}  (key fetches: {FETCHES})")
    return min(len(FAILS), 100)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
