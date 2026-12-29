#!/usr/bin/env python3
"""Second step for sign-ins from the internet, on a live node (TEZ-975): every password door, from outside and from the site.
usage: e2e_second_step.py <node tailnet or LAN address> <admin_user>            (HA_UI_PASS = that admin's password)
  PORTAL_URL, TOWER_URL   the node's public addresses, e.g. https://<node>.portal.<domain>  -> the "internet" half really goes through the gateway.
                          This machine must reach them over the internet, not over the tailnet.
  without them            the internet half is played by sending X-Forwarded-For over the tailnet, as the gateway does (portal and Link only;
                          run it from a tailnet machine). It fails when nginx does not trust the gateway's range: the silent way this can break.
Creates two throwaway people ('e2e2sa', and 'e2e2sb' with an authenticator app) and removes them in `finally`.
Never changes a real person. The sign-in history is append-only, so the entries stay. Prints no password, code or token."""
import asyncio, base64, hashlib, json, os, re, sys, time, uuid
from urllib.parse import parse_qs, urlparse
import aiohttp, pyotp

HOST, ADMIN = sys.argv[1], sys.argv[2]
P = os.environ["HA_UI_PASS"]
PW = "Tmp-" + uuid.uuid4().hex[:14] + "-Aa1"
LOCAL = f"https://{HOST}"
PORTAL, TOWER = os.environ.get("PORTAL_URL", "").rstrip("/"), os.environ.get("TOWER_URL", "").rstrip("/")
PUBLIC = PORTAL or LOCAL
VIA = {} if PORTAL else {"X-Forwarded-For": "8.8.4.4"}
PH = {"X-Requested-With": "portal"}
AUTH = "/api/sentinel_link/v1/auth"
APP, REDIR, VERIFIER = "https://e2e2s.example/app", "https://e2e2s.example/app/cb", "v" * 60      # any registered app but the phone app: a phone's token does not open the Link API (TEZ-1016)
OAUTH = {"response_type": "code", "client_id": APP, "redirect_uri": REDIR, "state": "s", "code_challenge_method": "S256",
         "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()}
NEEDS = "Two-step sign-in is needed from outside the site"
SPOOF = {"X-Tez-Client-IP": "192.168.0.50", "X-Sentinel-Client-IP": "192.168.0.50", "X-Real-IP": "192.168.0.50", "Forwarded": "for=192.168.0.50"}
if PORTAL:
    SPOOF["X-Forwarded-For"] = "192.168.0.50"
R = []


def ok(n, c, x=""):
    R.append(bool(c)); print(("PASS " if c else "FAIL ") + n + (f"  [{str(x)[:220]}]" if x and not c else ""), flush=True)


def jar():
    return aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True), timeout=aiohttp.ClientTimeout(total=30))


async def req(s, method, url, **k):
    """One request; waits when nginx throttles sign-ins (429 without JSON)."""
    for _ in range(14):
        async with s.request(method, url, ssl=False, allow_redirects=False, **k) as r:
            text = await r.text()
            if r.status == 429 and r.content_type != "application/json" and "Too many attempts" not in text:
                await asyncio.sleep(5); continue
            try:
                return r.status, json.loads(text), r.headers
            except ValueError:
                return r.status, text, r.headers
    return r.status, text, r.headers


async def portal(s, base, user, pw, hdr=None, code=None):
    st, j, _ = await req(s, "POST", base + "/portal/login", json={"username": user, "password": pw}, headers={**PH, **(hdr or {})})
    if code is not None and st == 200 and j.get("mfa"):
        st, j, _ = await req(s, "POST", base + "/portal/login/mfa", json={"token": j["token"], "code": code}, headers={**PH, **(hdr or {})})
    return st, j


async def pws(s, **m):
    return (await req(s, "POST", LOCAL + "/portal/ws", json=m, headers=PH))[1]


async def hub(s, base, user, pw, hdr=None, code=None, cid=None):
    """The hub's own sign-in, as its page and the phone app do it."""
    cid = cid or base + "/"
    st, j, _ = await req(s, "POST", base + "/auth/login_flow", json={"client_id": cid, "handler": ["homeassistant", None], "redirect_uri": cid}, headers=hdr)
    if st != 200:
        return st, j
    url = f"{base}/auth/login_flow/{j['flow_id']}"
    st, j, _ = await req(s, "POST", url, json={"client_id": cid, "username": user, "password": pw}, headers=hdr)
    if code is not None and st == 200 and j.get("step_id") == "mfa":
        st, j, _ = await req(s, "POST", url, json={"client_id": cid, "code": code}, headers=hdr)
    return st, j


async def link_app(s, base, user, pw, hdr=None, code=None):
    """-> (status, page text or one-time code)"""
    st, t, h = await req(s, "POST", f"{base}{AUTH}/authorize", data={**OAUTH, "username": user, "password": pw}, headers=hdr)
    if code is not None and st == 200 and 'name="ticket"' in str(t):
        tk = re.search(r'name="ticket" value="([^"]+)"', t).group(1)
        st, t, h = await req(s, "POST", f"{base}{AUTH}/authorize", data={**OAUTH, "ticket": tk, "code": code}, headers=hdr)
    return st, (parse_qs(urlparse(h["Location"]).query).get("code", [""])[0] if st == 302 else t)


async def new_token(s, base, user, pw, hdr=None):
    st, t, _ = await req(s, "POST", f"{base}{AUTH}/new-token", data={"username": user, "password": pw, "name": "e2e second step", "max_role": "viewer", "expires_in_days": "1"}, headers=hdr)
    m = re.search(r'<div class="t">([^<]+)</div>', str(t))
    return st, t, m.group(1) if m else None


async def grant(s, base, hdr=None, **data):
    return (await req(s, "POST", f"{base}{AUTH}/token", data={"client_id": APP, **data}, headers=hdr))[:2]


async def api(s, base, token, hdr=None):
    return (await req(s, "GET", f"{base}/api/sentinel_link/v1/me", headers={"Authorization": f"Bearer {token}", **(hdr or {})}))[0]


async def main():
    t0, users, longtok = time.time(), {}, None
    async with jar() as adm, jar() as s, jar() as sb:
        st, j = await portal(adm, LOCAL, ADMIN, P)
        ok("admin signs in on the site side", st == 200 and j.get("role") in ("admin", "superadmin"), (st, j))
        if st != 200:
            return
        try:
            for u in (await pws(adm, type="hub_mgmt/users_list"))["result"]["users"]:
                if (u.get("username") or "").startswith("e2e2s"):
                    await pws(adm, type="hub_mgmt/user_remove", user_id=u["id"])
            d = await pws(adm, type="sentinel_link/client_save", client_id=APP, name="E2E second step", redirect_uris=[REDIR]); ok("register the app", d.get("ok"), d)
            for nm in ("e2e2sa", "e2e2sb"):
                d = await pws(adm, type="hub_mgmt/user_create", name=nm.upper(), username=nm, password=PW, role="homeowner")
                ok(f"create {nm}", d.get("ok"), d.get("error"))
                users[nm] = (d.get("result") or {}).get("id") or (d.get("result") or {}).get("user_id")

            print("-- site side, no two-step sign-in: as before")
            st, j = await portal(sb, LOCAL, "e2e2sb", PW); ok("portal", st == 200 and j.get("ok"), (st, j))
            st, c = await link_app(s, LOCAL, "e2e2sa", PW); ok("Link app sign-in", st == 302 and c, st)
            st, tk = await grant(s, LOCAL, grant_type="authorization_code", code=c, redirect_uri=REDIR, code_verifier=VERIFIER); ok("Link app gets its tokens", st == 200, st)
            st, _t, longtok = await new_token(s, LOCAL, "e2e2sa", PW); ok("new-token page makes a token", st == 200 and longtok, st)

            print("-- from the internet, no two-step sign-in: refused, with the message")
            st, j = await portal(s, PUBLIC, "e2e2sa", PW, VIA); ok("portal", st == 403 and NEEDS in str(j) and not s.cookie_jar.filter_cookies(PUBLIC).get("tez_session"), (st, j))
            st, t = await link_app(s, PUBLIC, "e2e2sa", PW, VIA); ok("Link app sign-in", st == 403 and NEEDS in str(t), st)
            st, t, tok = await new_token(s, PUBLIC, "e2e2sa", PW, VIA); ok("new-token page is not there", st == 404 and tok is None and NEEDS not in str(t), st)
            st, j = await portal(s, PUBLIC, "e2e2sa", PW, {**VIA, **SPOOF}); ok("portal, visitor claims a site address", st == 403 and NEEDS in str(j), (st, j))
            st, t, tok = await new_token(s, PUBLIC, "e2e2sa", PW, {**VIA, **SPOOF}); ok("new-token, visitor claims a site address", st == 404 and tok is None, st)
            if TOWER:
                st, j = await hub(s, TOWER, "e2e2sa", PW); ok("Control Tower", st == 403 and NEEDS in str(j) and "result" not in j, (st, j))
                st, j = await hub(s, TOWER, "e2e2sa", PW, SPOOF); ok("Control Tower, visitor claims a site address", st == 403 or st == 400, (st, j))
                st, j = await hub(s, TOWER, "e2e2sa", PW, SPOOF, cid="http://127.0.0.1:8123/"); ok("Control Tower, visitor poses as the portal", st in (400, 403), (st, j))
                st, t, tok = await new_token(s, TOWER, "e2e2sa", PW, SPOOF); ok("Link page through Control Tower", tok is None and st in (400, 403, 404), st)

            print("-- what is already signed in keeps working from the internet")
            ok("long-lived Link token", await api(s, PUBLIC, longtok, VIA) == 200)
            ok("Link access token", await api(s, PUBLIC, tk.get("access_token"), VIA) == 200)
            st, tk2 = await grant(s, PUBLIC, VIA, grant_type="refresh_token", refresh_token=tk.get("refresh_token", "")); ok("Link token refresh", st == 200 and tk2.get("access_token"), st)
            for path in ("/health", "/portal/info", "/api/sentinel_link/v1/info"):
                ok(f"public facts {path}", (await req(s, "GET", PUBLIC + path, headers=VIA))[0] == 200)

            print("-- two-step sign-in on (set up from the site side)")
            d = await pws(sb, type="hub_mgmt/mfa_start", current_password=PW); ok("start", d.get("ok"), d.get("error"))
            totp = pyotp.TOTP(d["result"]["secret"])
            d = await pws(sb, type="hub_mgmt/mfa_confirm", code=totp.now()); ok("confirm", d.get("ok"), d.get("error"))
            wrong = lambda: f"{(int(totp.now()) + 111111) % 1000000:06d}"  # noqa: E731
            for where, base, hdr in (("internet", PUBLIC, VIA), ("site", LOCAL, {})):
                st, j = await portal(s, base, "e2e2sb", PW, hdr); ok(f"{where}: portal asks for the code", st == 200 and j.get("mfa") is True, (st, j))
                if where == "internet":       # wrong codes count towards the lockouts, so once per door is enough
                    st, j = await portal(s, base, "e2e2sb", PW, hdr, wrong()); ok(f"{where}: portal, wrong code", st == 401, (st, j))
                st, j = await portal(s, base, "e2e2sb", PW, hdr, totp.now()); ok(f"{where}: portal, right code", st == 200 and j.get("ok"), (st, j))
                await req(s, "POST", base + "/portal/logout", json={}, headers={**PH, **hdr})
                if where == "internet":
                    st, t = await link_app(s, base, "e2e2sb", PW, hdr, wrong()); ok(f"{where}: Link app, wrong code", st == 401, st)
                st, c = await link_app(s, base, "e2e2sb", PW, hdr, totp.now()); ok(f"{where}: Link app, right code", st == 302 and c, st)
                st, t, tok = await new_token(s, base, "e2e2sb", PW, hdr); ok(f"{where}: new-token makes no token with the password only", st == (404 if where == "internet" else 400) and tok is None, st)
            if TOWER:
                st, j = await hub(s, TOWER, "e2e2sb", PW); ok("internet: Control Tower asks for the code", st == 200 and j.get("step_id") == "mfa", (st, j))
                st, j = await hub(s, TOWER, "e2e2sb", PW, code=wrong()); ok("internet: Control Tower, wrong code", st == 200 and j.get("type") == "form" and j.get("errors"), (st, j))
                st, j = await hub(s, TOWER, "e2e2sb", PW, code=totp.now()); ok("internet: Control Tower, right code", st == 200 and j.get("type") == "create_entry", (st, j.get("type")))
                st, a, _ = await req(s, "POST", TOWER + "/auth/token", data={"grant_type": "authorization_code", "code": j.get("result", ""), "client_id": TOWER + "/"})
                ok("internet: phone app gets its session", st == 200 and a.get("refresh_token"), st)
                st, b, _ = await req(s, "POST", TOWER + "/auth/token", data={"grant_type": "refresh_token", "refresh_token": a.get("refresh_token", ""), "client_id": TOWER + "/"})
                ok("internet: phone app session renews without a code", st == 200 and b.get("access_token"), st)

            print("-- history")
            await asyncio.sleep(1)
            d = await pws(adm, type="hub_mgmt/login_list", limit=300)
            rows = [e for e in d["result"]["logins"] if e["username"] in users and e["ts"] >= t0 - 5]
            seen = {(e["username"], e["door"], e["outcome"]) for e in rows}
            for door in ("portal", "link_app") + (("hub",) if TOWER else ()):
                ok(f"refusal recorded: {door}", ("e2e2sa", door, "needs_2fa") in seen, seen)
            ips = {e["ip"] for e in rows if e["outcome"] == "needs_2fa"}
            ok("refusals carry the visitor's public address", ips and not any(re.match(r"(10|127|192\.168|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.", i or "10.") for i in ips), ips)
            ok("history still verifies", d["result"]["integrity"]["ok"], d["result"]["integrity"])
        finally:
            for nm, uid in users.items():
                d = await pws(adm, type="hub_mgmt/user_remove", user_id=uid) if uid else {}
                ok(f"remove {nm}", d.get("ok"), d.get("error"))
            d = await pws(adm, type="sentinel_link/client_remove", client_id=APP); ok("remove the app", d.get("ok"), d)
            if longtok:
                ok("a removed person's token is dead", await api(s, LOCAL, longtok) == 401)
            await req(adm, "POST", LOCAL + "/portal/logout", json={}, headers=PH)


asyncio.run(main())
print(f"{sum(R)}/{len(R)} passed")
sys.exit(0 if R and all(R) else 1)
