"""Phones, end to end (TEZ-1016): the real hub core, portal, nginx and remote route, with the phone on the internet.

Throwaway test node only (it creates users and phones). The client needs two addresses: one on the hub's home network and one that counts as
the internet, from which HOST reaches the hub through the tower.  After `e2e_gateway.py setup` (it makes the administrator, $GW_STATE/owner.json):

  python3 tests/e2e_phones.py main      add, limits, setup code, portal session, remove a lost phone, history; leaves a phone for `idle`
  python3 tests/e2e_phones.py last      add a phone with an open portal session and remove it; kill the hub in the next moment
  python3 tests/e2e_phones.py killed    after that kill and a new start
  python3 tests/e2e_phones.py idle      after the hub's stored "last used" of the phone left by `main` was set back 91 days

HOME_URL (https://<home address>), HOST (the public name, resolved to the tower).  Prints no password, token or code."""
import asyncio
import base64
import hashlib
import json
import os
import secrets
import sys
import time
from urllib.parse import parse_qs, urlparse

import aiohttp
import pyotp

HOME, HOST = os.environ["HOME_URL"].rstrip("/"), os.environ["HOST"]
AWAY = f"https://{HOST}"
STATE = os.environ.get("GW_STATE", "/gw/state")
L, APP, REDIR = "/api/sentinel_link/v1", "in.tezsolutions.homesentinel", "in.tezsolutions.homesentinel://oauth"
UA_APP, UA_WEB = "Mozilla/5.0 (Linux; Android 16; wv) Chrome/140.0 HomeSentinel/1.0.0", "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0"
H = {"X-Requested-With": "portal"}
FAILS = []


def check(name, cond, info=""):
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + (f"  [{info}]" if info != "" and not cond else ""), flush=True)
    if not cond:
        FAILS.append(name)
    return bool(cond)


def store(name, data=None):
    p = f"{STATE}/{name}"
    if data is None:
        return json.load(open(p))
    with open(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(data, f)


def mark(wid):
    return hashlib.sha256(b"sentinel-portal-phone:" + wid.encode()).hexdigest()[:32]


class Web:
    """A browser, or the app's web view: one cookie jar at one address."""

    def __init__(self, base, ua=UA_WEB):
        self.base, self.s = base, aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True), headers={"User-Agent": ua}, connector=aiohttp.TCPConnector(ssl=False))

    async def login(self, user, pw, totp=None):
        for _ in range(8):
            async with self.s.post(self.base + "/portal/login", json={"username": user, "password": pw}, headers=H) as r:
                st, b = r.status, await r.json(content_type=None) if r.content_type == "application/json" else {}
            if st != 429 or b:
                break
            await asyncio.sleep(5)                      # nginx: 12 sign-ins a minute per address
        if st == 200 and b.get("mfa"):
            for _ in range(8):
                async with self.s.post(self.base + "/portal/login/mfa", json={"token": b["token"], "code": pyotp.TOTP(totp).now()}, headers=H) as r:
                    st2, b2 = r.status, await r.json(content_type=None) if r.content_type == "application/json" else {}
                if st2 != 429 or b2:
                    return st2, b2
                await asyncio.sleep(5)
        return st, b

    async def cmd(self, t, **kw):
        async with self.s.post(self.base + "/portal/ws", json={"type": t, **kw}, headers=H) as r:
            return r.status, await r.json(content_type=None)

    async def ok(self, t, **kw):
        st, b = await self.cmd(t, **kw)
        if not b.get("ok"):
            raise RuntimeError(f"{t}: {st} {b.get('error')}")
        return b["result"]

    async def get(self, path):
        async with self.s.get(self.base + path) as r:
            return r.status

    async def close(self):
        await self.s.close()


async def link(s, base, method, path, token=None, **kw):
    async with s.request(method, base + L + path, headers={"Authorization": f"Bearer {token}"} if token else {}, allow_redirects=False, **kw) as r:
        t = await r.text()
        try:
            return r.status, json.loads(t), r.headers
        except ValueError:
            return r.status, t, r.headers


def authorize_form(invite, ver):
    ch = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
    return {"client_id": APP, "redirect_uri": REDIR, "state": "s", "code_challenge": ch, "code_challenge_method": "S256", "response_type": "code", "invite": invite}


async def connect(s, owner, user_id, name, home=HOME, reg=HOME, **kw):
    """What the app does: open the setup code, sign in, register. Returns the phone."""
    inv = await owner.ok("hub_mgmt/phone_invite", user_id=user_id, **kw)
    code, ver = parse_qs(urlparse(inv["link"]).query)["c"][0], secrets.token_urlsafe(48)
    st, _, h = await link(s, home, "POST", "/auth/authorize", data={**authorize_form(code, ver), "confirm": "1"})
    ac = parse_qs(urlparse(h.get("Location", "")).query).get("code", [""])[0]
    st, t, _ = await link(s, home, "POST", "/auth/token", data={"grant_type": "authorization_code", "code": ac, "client_id": APP, "redirect_uri": REDIR, "code_verifier": ver})
    if st != 200:
        raise RuntimeError(f"sign-in with the setup code: {st}")
    st, r, _ = await link(s, reg, "POST", "/gateway/mobile_app/registrations", t["access_token"], json={
        "app_id": APP, "app_name": "Sentinel", "app_version": "1", "device_name": name, "manufacturer": "T", "model": "T", "os_name": "Android",
        "os_version": "16", "device_id": secrets.token_hex(8), "supports_encryption": False, "app_data": {"push_websocket_channel": True}})
    if st != 201:
        raise RuntimeError(f"registration: {st} {r}")
    return {"name": name, "wid": r["webhook_id"], "access": t["access_token"], "refresh": t["refresh_token"]}


async def renew(s, base, ph):
    st, t, _ = await link(s, base, "POST", "/auth/token", data={"grant_type": "refresh_token", "refresh_token": ph["refresh"], "client_id": APP})
    if st == 200:
        ph.update(access=t["access_token"], refresh=t["refresh_token"])
    return st, t


async def config(s, base, ph):
    return (await link(s, base, "POST", f"/gateway/mobile_app/webhook/{ph['wid']}", ph["access"], json={"type": "get_config"}))[0]


T0 = time.time() - 5      # only what this run put there: an earlier suite on the same node leaves its own entries


async def history(web, n=60):
    return [(e["outcome"], e["item"]) for e in (await web.ok("hub_mgmt/login_list", limit=n))["logins"] if e["ts"] >= T0]


async def main():
    pw = {u: secrets.token_urlsafe(18) for u in ("olivia", "rohan", "ines", "omar")}
    s = aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False))
    admin = Web(HOME)
    st, me = await admin.login("gwowner", store("owner.json")["password"])
    check("administrator signs in to the portal at home", st == 200 and me.get("role") == "admin", (st, me))
    ids = {}
    for u, role in (("olivia", "homeowner"), ("rohan", "operator"), ("ines", "installer"), ("omar", "homeowner")):
        await admin.ok("hub_mgmt/user_create", name=u.title(), username=u, password=pw[u], role=role)
    for u in (await admin.ok("hub_mgmt/users_list"))["users"]:
        ids[u["username"]] = u["id"]
    owner, inst = Web(HOME), Web(HOME)
    check("home owner signs in at home", (await owner.login("olivia", pw["olivia"]))[0] == 200)
    sec = (await owner.ok("hub_mgmt/mfa_start", current_password=pw["olivia"]))["secret"]
    await owner.ok("hub_mgmt/mfa_confirm", code=pyotp.TOTP(sec).now())
    await inst.login("ines", pw["ines"])

    print("== 1 Phones page")
    who = await owner.ok("hub_mgmt/whoami")
    check("home owner has the page", "phones" in who["caps"] and "phones" in who["features"], who)
    st, b = await inst.cmd("hub_mgmt/phones_list")
    check("installer does not", not b.get("ok") and "phones" not in (await inst.ok("hub_mgmt/whoami"))["caps"], (st, b))
    await inst.close()
    d = await owner.ok("hub_mgmt/phones_list")
    ppl = {p["name"]: p for p in d["people"]}
    check("no phones yet; the page says which home role a person would get", d["phones"] == [] and ppl["Olivia"]["new_role"] == "owner" and ppl["Rohan"]["new_role"] == "adult", d)
    check("the page knows that the hub works away from home", d["away"] is True)
    st, b = await owner.cmd("hub_mgmt/phone_invite", user_id=ids["olivia"])
    check("no home role is given without the page saying so", (b.get("error") or {}).get("code") == "role_needed", b)
    st, b = await owner.cmd("hub_mgmt/phone_invite", user_id=ids["rohan"], set_role="owner")
    check("nor a higher one than the page said", (b.get("error") or {}).get("code") == "role_needed", b)
    inv = await owner.ok("hub_mgmt/phone_invite", user_id=ids["olivia"], set_role="owner")
    q = parse_qs(urlparse(inv["link"]).query)
    check("setup code: a picture and a link with the hub's key and public name", inv["qr_svg"].startswith("<svg") and q["r"] == [HOST] and q["fp"][0].startswith("sha256/") and inv["expires_in"] > 590, sorted(q))

    print("== 4 setup code only at home")
    form = authorize_form(q["c"][0], secrets.token_urlsafe(48))
    st, page, _ = await link(s, AWAY, "GET", "/auth/authorize", params=form)
    check("from the internet the code opens nothing", st == 403 and "only at home" in page, st)
    st, page, h = await link(s, AWAY, "POST", "/auth/authorize", data={**form, "confirm": "1"})
    check("nor when it is posted", st == 403 and "Location" not in h, st)
    st, page2, _ = await link(s, AWAY, "GET", "/auth/authorize", params={**form, "invite": "x" * 20})
    check("a wrong code gets the same page", (st, page2) == (403, page), st)
    st, page, _ = await link(s, HOME, "GET", "/auth/authorize", params=form)
    check("the same code still works at home", st == 200 and "Olivia" in page, st)
    phone = await connect(s, owner, ids["olivia"], "Olivia's phone", reg=AWAY)
    keep = await connect(s, owner, ids["rohan"], "Rohan's phone", set_role="adult")
    d = await owner.ok("hub_mgmt/phones_list")
    rows = {p["name"]: p for p in d["phones"]}
    check("both phones are in the list with person and last use", {n: (r["user"], r["state"]) for n, r in rows.items()} == {"Olivia's phone": ("Olivia", "active"), "Rohan's phone": ("Rohan", "active")}
          and all(time.time() - (r["last_used"] or 0) < 120 for r in rows.values()), d["phones"])
    check("the page never gets a webhook id or a token", not any(x in json.dumps(d) for x in (phone["wid"], keep["wid"], phone["refresh"], "sl_")))

    print("== 3 phone token limits")
    check("the phone's own path answers from the internet", await config(s, AWAY, phone) == 200)
    check("the phone renews its sign-in from the internet", (await renew(s, AWAY, phone))[0] == 200)
    for m, p, body in (("GET", "/devices", None), ("GET", "/entities", None), ("GET", "/areas", None), ("GET", "/events", None), ("GET", "/tokens", None), ("POST", "/tokens", {"name": "x"}),
                       ("GET", "/gateway/members", None), ("POST", "/gateway/phones/invites", {"user_id": ids["olivia"]}), ("GET", "/gateway/devices", None), ("GET", "/gateway/status", None),
                       ("GET", "/gateway/settings", None), ("GET", "/gateway/audit", None)):
        st, b, _ = await link(s, HOME, m, p, phone["access"], **({"json": body} if body else {}))
        check(f"at home: {m} {p} is closed to the phone", st in (403, 404, 405) and (st != 403 or b.get("error") == "phone_token" or "phone_token" in str(b)), (st, b))
        st, _, _ = await link(s, AWAY, m, p, phone["access"], **({"json": body} if body else {}))
        check(f"from the internet: {m} {p} does not exist", st == 404, st)
    async with s.ws_connect(HOME.replace("https", "wss") + L + "/ws") as ws:
        first = await ws.receive_json(timeout=5)
        await ws.send_json({"type": "auth", "token": phone["access"], "access_token": phone["access"]})
        r = await ws.receive_json(timeout=5)
        check("Link API socket is closed to the phone", r.get("type") == "auth_invalid", (first.get("type"), r))
    async with s.ws_connect(HOME.replace("https", "wss") + L + "/gateway/websocket") as ws:
        await ws.receive_json(timeout=5)
        await ws.send_json({"type": "auth", "access_token": phone["access"]})
        r = await ws.receive_json(timeout=5)
        await ws.send_json({"id": 1, "type": "get_states"})
        g = await ws.receive_json(timeout=5)
        await ws.send_json({"id": 2, "type": "call_service", "domain": "light", "service": "turn_on"})
        c = await ws.receive_json(timeout=5)
        await ws.send_json({"id": 3, "type": "mobile_app/push_notification_channel", "webhook_id": phone["wid"], "support_confirm": True})
        n = await ws.receive_json(timeout=5)
        check("direct alerts work at home, nothing else on that socket", r["type"] == "auth_ok" and not g.get("success") and not c.get("success") and n.get("success") is True, (r["type"], g, c, n))
    st, _, _ = await link(s, HOME, "DELETE", f"/gateway/devices/{keep['wid']}", phone["access"])
    check("a phone cannot remove another phone, even an owner's", st == 404 and await config(s, HOME, keep) == 200, st)

    print("== 2 portal in the app, 5 open paths")
    app = Web(AWAY, f"{UA_APP} SentinelPhone/{mark(phone['wid'])}")
    st, b = await Web(AWAY, UA_APP).login("omar", pw["omar"])
    check("password alone from the internet: refused", st == 403 and b.get("code") == "needs_2fa", (st, b))
    st, b = await app.login("olivia", pw["olivia"], sec)
    check("the app signs in to the portal from the internet with the second step", st == 200, (st, b))
    check("portal page and calls work there", await app.get("/") == 200 and await app.get("/portal/me") == 200 and (await app.ok("hub_mgmt/whoami"))["role"] == "homeowner")
    for p in ("/portal/fullbackup/x", "/portal/backup/x", "/portal/debug/bundle", "/portal/auth?need=any", "/portal/agent/admin", "/data/current.json", "/ainvr/", "/api/net/status", "/api/backup/list", "/maps/region.json"):
        check(f"signed in from the internet, {p} does not exist", await app.get(p) == 404)
    browser, old = Web(AWAY), Web(HOME, UA_APP)
    check("a browser signs in too", (await browser.login("olivia", pw["olivia"], sec))[0] == 200)
    check("an app without the phone's mark signs in too", (await old.login("olivia", pw["olivia"], sec))[0] == 200)

    st, b = await browser.cmd("hub_mgmt/phone_invite", user_id=ids["olivia"])
    check("a setup code asked for from the internet needs the authenticator code again", st == 403 and b.get("code") == "step_up", (st, b))
    check("the list of phones does not", (await browser.cmd("hub_mgmt/phones_list"))[0] == 200)

    print("== lost phone: removed at home while it is on the internet")
    row = next(p for p in (await owner.ok("hub_mgmt/phones_list"))["phones"] if p["name"] == "Olivia's phone")
    gws = await s.ws_connect(HOME.replace("https", "wss") + L + "/gateway/websocket")
    await gws.receive_json(timeout=5)
    await gws.send_json({"type": "auth", "access_token": phone["access"]})
    await gws.receive_json(timeout=5)
    spare = Web(AWAY, f"{UA_APP} SentinelPhone/{mark(phone['wid'])}")
    t0 = time.monotonic()
    r = await owner.ok("hub_mgmt/phone_remove", phone=row["id"])
    took = time.monotonic() - t0
    t1 = time.monotonic()
    codes = await asyncio.gather(app.get("/portal/me"), config(s, AWAY, phone))
    check("removal ended the app's portal sessions", r["portal_sessions"] == 2, r)
    check("the phone's token is refused at once", codes[1] == 401, codes)
    while await app.get("/portal/me") != 401 and time.monotonic() - t1 < 10:
        await asyncio.sleep(0.02)
    gone = time.monotonic() - t1
    check("the portal session in the app is over within a second", gone < 1, f"{gone:.2f} s")
    print(f"       removal {took * 1000:.0f} ms, portal session over {gone * 1000:.0f} ms later")
    st, b = await app.cmd("hub_mgmt/whoami")
    check("a portal call answers 401", st == 401, st)
    check("the open alert channel is closed", (await gws.receive(timeout=5)).type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.CLOSING))
    st, b = await renew(s, AWAY, phone)
    check("it cannot renew, and hears why", st == 400 and b.get("reason") == "phone_removed", (st, b))
    st, b = await spare.login("olivia", pw["olivia"], sec)
    check("the right password and code in that app: refused", st == 403 and b.get("code") == "phone_removed", (st, b))
    check("the app without a mark is signed out as well", await old.get("/portal/me") == 401)
    check("the owner at home, a browser and the other phone are not touched", await owner.get("/portal/me") == 200 and await browser.get("/portal/me") == 200 and await config(s, AWAY, keep) == 200)
    st, b = await owner.cmd("hub_mgmt/phone_remove", phone=row["id"])
    check("removing it again: not connected any more", (b.get("error") or {}).get("code") == "not_found", b)

    print("== 6 records")
    hist = await history(owner)
    for want in (("phone_added", "Olivia's phone"), ("phone_added", "Rohan's phone"), ("phone_removed", "Olivia's phone"), ("phone_refused", "Olivia's phone")):
        check("history: " + " ".join(want), want in hist, hist)
    full = (await owner.ok("hub_mgmt/login_list", limit=60))["logins"]
    check("history keeps phones apart from sign-ins and says who removed one", all(e["kind"] == "access" for e in full if e["outcome"].startswith("phone_"))
          and next(e for e in full if e["outcome"] == "phone_removed").get("by") is None, [e for e in full if e["outcome"] == "phone_removed"])
    check("setup code from the internet: one entry", sum(o == "setup_code_outside" for o, _ in hist) == 1, hist)
    check("refusals: one entry an hour per phone, plus the refused app sign-in", sum(o == "phone_refused" for o, _ in hist) == 2, hist)
    seen = json.dumps(await owner.ok("hub_mgmt/activity", start=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600)), limit=100, kinds=["sign_in"]))
    check("the same events are in Activity", '"phone_removed"' in seen and '"phone_added"' in seen and '"setup_code_outside"' in seen)

    store("phones.json", {"keep": keep, "omar": pw["omar"], "olivia": pw["olivia"], "sec": sec, "rohan_id": ids["rohan"]})
    for w in (admin, owner, app, browser, old, spare):
        await w.close()
    await s.close()


async def last():
    p = store("phones.json")
    s, owner = aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)), Web(HOME)
    await owner.login("olivia", p["olivia"], p["sec"])
    last = await connect(s, owner, p["rohan_id"], "Last phone")
    web = Web(HOME, f"{UA_APP} SentinelPhone/{mark(last['wid'])}")
    st, _ = await web.login("omar", p["omar"])
    check("a phone with an open portal session is there to remove", st == 200 and await web.get("/portal/me") == 200, st)
    cookie = next(c.value for c in web.s.cookie_jar if c.key == "tez_session")
    store("phones.json", {**p, "last": last, "cookie": cookie})
    await owner.ok("hub_mgmt/phone_remove", phone=mark(last["wid"]))
    os._exit(bool(FAILS))                             # no tidy closing: the hub is killed now


async def killed():
    p = store("phones.json")
    s = aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False))
    st, b = await renew(s, AWAY, p["last"])
    check("hub killed right after a removal: the phone is still removed", st == 400 and b.get("reason") == "phone_removed", (st, b))
    async with s.get(HOME + "/portal/me", headers={"Cookie": f"tez_session={p['cookie']}"}) as r:
        check("its portal session is still over", r.status == 401, r.status)
    web = Web(HOME)
    await web.login("omar", p["omar"])
    mine = (await web.ok("hub_mgmt/my_sessions"))["sessions"]
    check("the hub itself has forgotten that session too", len(mine) == 1 and mine[0]["current"], mine)
    await web.close()
    check("the other phone still works", (await renew(s, AWAY, p["keep"]))[0] == 200 and await config(s, AWAY, p["keep"]) == 200)
    store("phones.json", p)
    await s.close()


async def idle():
    p = store("phones.json")
    s = aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False))
    st, b = await renew(s, AWAY, p["keep"])
    check("91 days without use: the phone cannot renew", st == 400, (st, b))
    owner = Web(HOME)
    st, _ = await owner.login("olivia", p["olivia"], p["sec"])
    check("home owner signs in", st == 200, st)
    for _ in range(40):
        hist = await history(owner)
        if any(o == "phone_expired" for o, _ in hist):
            break
        await asyncio.sleep(2)
    check("history: phone signed out after 90 days", ("phone_expired", "Rohan's phone") in hist, hist[:5])
    row = next((x for x in (await owner.ok("hub_mgmt/phones_list"))["phones"] if x["name"] == "Rohan's phone"), None)
    check("it stays in the list as signed out, until somebody removes it", row is not None and row["state"] == "signed_out", row)
    await owner.close()
    await s.close()


if __name__ == "__main__":
    ph = sys.argv[1] if len(sys.argv) > 1 else "main"
    asyncio.run({"main": main, "last": last, "killed": killed, "idle": idle}[ph]())
    print(f"\n{ph}: {len(FAILS)} failed check(s)" + (": " + "; ".join(FAILS) if FAILS else ""))
    sys.exit(bool(FAILS))
