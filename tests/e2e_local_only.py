#!/usr/bin/env python3
"""A "local only" account on a live node or add-on site, through its web server: everything on the site, nothing from the internet (TEZ-1054, TEZ-1050).
usage: e2e_local_only.py <node address> <admin_user>        (HA_UI_PASS = that admin's password; HUB_URL = the hub itself, default http://<node>:8123)
Both halves are played with X-Forwarded-For, as the gateway sends it, so run it from an address the web server trusts (100.64.0.0/10).
The site half needs a real site address: for the hub core an address of 100.64.0.0/10 is not on the site.
Creates one throwaway person ('e2elo') and removes it in `finally`. Prints no password, code or token. About 45 s: the portal asks the hub every 30 s."""
import asyncio, base64, hashlib, json, os, re, sys, time, uuid
from urllib.parse import parse_qs, urlparse
import aiohttp, pyotp

HOST, ADMIN = sys.argv[1], sys.argv[2]
P, PW = os.environ["HA_UI_PASS"], "Tmp-" + uuid.uuid4().hex[:14] + "-Aa1"
B, HUB = f"https://{HOST}", os.environ.get("HUB_URL", f"http://{HOST}:8123").rstrip("/")
NET, SITE, PH = {"X-Forwarded-For": "8.8.4.4"}, {"X-Forwarded-For": "192.168.0.50"}, {"X-Requested-With": "portal"}
V1, U = B + "/api/sentinel_link/v1", "e2elo"
APP, REDIR, VERIFIER = "https://e2elo.example/app", "https://e2elo.example/app/cb", "v" * 60      # any registered app but the phone app: a phone's token does not open the Link API (TEZ-1016)
OAUTH = {"response_type": "code", "client_id": APP, "redirect_uri": REDIR, "state": "s", "code_challenge_method": "S256",
         "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()}
SAY, R = "only on the site network", []


def ok(n, c, x=""):
    R.append(bool(c)); print(("PASS " if c else "FAIL ") + n + (f"  [{str(x)[:220]}]" if x and not c else ""), flush=True)


def jar():
    return aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True), timeout=aiohttp.ClientTimeout(total=30))


async def req(s, method, url, **k):
    for _ in range(14):
        async with s.request(method, url, ssl=False, allow_redirects=False, **k) as r:
            text = await r.text()
            if r.status == 429 and r.content_type != "application/json" and "Too many attempts" not in text:      # nginx throttles sign-ins
                await asyncio.sleep(5); continue
            try:
                return r.status, json.loads(text), r.headers
            except ValueError:
                return r.status, text, r.headers
    return r.status, text, r.headers


async def post(s, path, via, **body):
    return (await req(s, "POST", B + path, json=body, headers={**PH, **via}))[:2]


async def ws(s, via=SITE, **m):
    return await post(s, "/portal/ws", via, **m)


async def me(s, via):
    return (await ws(s, via, type="hub_mgmt/whoami"))[0]


async def portal(s, via, code=None, code_via=None):
    st, j = await post(s, "/portal/login", via, username=U, password=PW)
    if code and st == 200 and j.get("mfa"):
        st, j = await post(s, "/portal/login/mfa", via if code_via is None else code_via, token=j["token"], code=code)
    return st, j


async def set_local_only(s, uid, on):
    """The switch itself is the hub's own (Settings > People)."""
    cid = HUB + "/"
    _, f, _ = await req(s, "POST", HUB + "/auth/login_flow", json={"client_id": cid, "handler": ["homeassistant", None], "redirect_uri": cid})
    _, f, _ = await req(s, "POST", f"{HUB}/auth/login_flow/{f['flow_id']}", json={"client_id": cid, "username": ADMIN, "password": P})
    _, t, _ = await req(s, "POST", HUB + "/auth/token", data={"grant_type": "authorization_code", "code": f.get("result", ""), "client_id": cid})
    async with s.ws_connect(HUB + "/api/websocket") as w:
        await w.receive_json(); await w.send_json({"type": "auth", "access_token": t["access_token"]}); await w.receive_json()
        await w.send_json({"id": 1, "type": "config/auth/update", "user_id": uid, "local_only": on}); r = await w.receive_json()
    await req(s, "POST", HUB + "/auth/revoke", data={"token": t["refresh_token"]})
    ok(f"local only is {'on' if on else 'off'}", r.get("success") and r["result"]["user"]["local_only"] is on, r.get("error"))


async def app_code(s, via, code):
    """-> (status, text, one-time code) of the app's sign-in page"""
    st, t, h = await req(s, "POST", V1 + "/auth/authorize", data={**OAUTH, "username": U, "password": PW}, headers=via)
    if st == 200 and 'name="ticket"' in str(t):
        tk = re.search(r'name="ticket" value="([^"]+)"', t).group(1)
        st, t, h = await req(s, "POST", V1 + "/auth/authorize", data={**OAUTH, "ticket": tk, "code": code}, headers=via)
    return st, str(t), parse_qs(urlparse(h.get("Location", "")).query).get("code", [""])[0]


async def grant(s, via, **data):
    return (await req(s, "POST", V1 + "/auth/token", data={"client_id": APP, **data}, headers=via))[:2]


async def api(s, via, token):
    return (await req(s, "GET", V1 + "/me", headers={"Authorization": f"Bearer {token}", **via}))[0]


async def main():
    uid = None
    async with jar() as adm, jar() as s, jar() as early, jar() as here:
        st, j = await post(adm, "/portal/login", SITE, username=ADMIN, password=P)
        ok("admin signs in on the site", st == 200 and j.get("ok"), (st, j))
        if st != 200:
            return
        try:
            for u in (await ws(adm, type="hub_mgmt/users_list"))[1]["result"]["users"]:
                if u.get("username") == U:
                    await ws(adm, type="hub_mgmt/user_remove", user_id=u["id"])
            _, d = await ws(adm, type="sentinel_link/client_save", client_id=APP, name="E2E local only", redirect_uris=[REDIR]); ok("register the app", d.get("ok"), d)
            _, d = await ws(adm, type="hub_mgmt/user_create", name="E2E local only", username=U, password=PW, role="homeowner"); ok("create the person", d.get("ok"), d.get("error"))
            uid = (d.get("result") or {}).get("id") or (d.get("result") or {}).get("user_id")
            st, d = await portal(here, SITE); ok("site: signs in", st == 200, (st, d))
            _, d = await ws(here, type="hub_mgmt/mfa_start", current_password=PW); totp = pyotp.TOTP(d["result"]["secret"])
            _, d = await ws(here, type="hub_mgmt/mfa_confirm", code=totp.now()); ok("two-step sign-in is on", d.get("ok"), d.get("error"))

            print("-- before: the internet works with password and code")
            st, d = await portal(early, NET, totp.now()); ok("internet: portal signs in", st == 200 and await me(early, NET) == 200, (st, d))
            _, who = await ws(early, NET, type="hub_mgmt/whoami"); ok("the hub part reports the switch", (who.get("result") or {}).get("local_only") is False, sorted(who.get("result") or {}))
            st, _t, c = await app_code(s, NET, totp.now()); st, tk = await grant(s, NET, grant_type="authorization_code", code=c, redirect_uri=REDIR, code_verifier=VERIFIER)
            ok("internet: app session", st == 200 and await api(s, NET, tk.get("access_token")) == 200, st)
            st, d, _ = await req(s, "POST", V1 + "/auth/tokens", json={"name": "e2e local only", "expires_in_days": 1, "max_role": "viewer"}, headers={"Authorization": f"Bearer {tk.get('access_token')}", **SITE})
            svc = d.get("token", "") if isinstance(d, dict) else ""; ok("internet: service token", bool(svc) and await api(s, NET, svc) == 200, st)

            print("-- local only")
            await set_local_only(s, uid, True); t0 = time.time()
            while await me(early, NET) == 200 and time.time() - t0 < 40:
                await asyncio.sleep(2)
            ok("internet: the portal session that was open ends within about half a minute", await me(early, NET) == 401 and time.time() - t0 < 36, round(time.time() - t0))
            ok("internet: app session refused", await api(s, NET, tk["access_token"]) == 401); ok("internet: service token refused", await api(s, NET, svc) == 401)
            st, d = await grant(s, NET, grant_type="refresh_token", refresh_token=tk["refresh_token"]); ok("internet: app session not renewed", st == 403 and "access_token" not in d, st)
            async with jar() as x:
                st, d = await portal(x, NET, totp.now()); ok("internet: portal refuses the right password and code", st in (401, 403) and await me(x, NET) == 401, (st, d)); print("     its answer:", st, d.get("error"))
            async with jar() as x:
                st, d = await portal(x, {}, totp.now()); print("NOTE from this address without a site address (100.64.0.0/10), portal:", st, d.get("error", "signed in"))
            async with jar() as x:
                st, d = await portal(x, SITE, totp.now(), NET); ok("password on the site, code from the internet: refused, with the message", st == 403 and SAY in str(d) and await me(x, SITE) == 401, (st, d))
            st, t, c = await app_code(s, NET, totp.now()); ok("internet: app sign-in refused, with the message", st == 403 and SAY in t and not c, st)
            async with jar() as x:
                st, d = await portal(x, SITE, totp.now()); ok("site: portal signs in", st == 200 and await me(x, SITE) == 200, (st, d))
                ok("that session is worth nothing from the internet", await me(x, NET) == 401); ok("and still works on the site", await me(x, SITE) == 200)
            ok("site: app session works", await api(s, SITE, tk["access_token"]) == 200); ok("site: service token works", await api(s, SITE, svc) == 200)

            print("-- off again")
            await set_local_only(s, uid, False)
            ok("internet: app session works again", await api(s, NET, tk["access_token"]) == 200); ok("internet: service token works again", await api(s, NET, svc) == 200)
        finally:
            if uid:
                _, d = await ws(adm, type="hub_mgmt/user_remove", user_id=uid); ok("remove the person", d.get("ok"), d.get("error"))
            _, d = await ws(adm, type="sentinel_link/client_remove", client_id=APP); ok("remove the app", d.get("ok"), d)
            await post(adm, "/portal/logout", SITE)


asyncio.run(main())
print(f"{sum(R)}/{len(R)} passed")
sys.exit(0 if R and all(R) else 1)
