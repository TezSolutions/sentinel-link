#!/usr/bin/env python3
"""People with household limits, through the portal and the Link API: they cannot manage users (TEZ-1039), see only their own sign-ins and
not the alert settings, cannot move a device that is only partly in their rooms (TEZ-1040), and cannot see, add or remove phones (TEZ-1066).
usage: e2e_limited_users.py <host> <admin_user>      (HA_UI_PASS from env/~/.bashrc; HUB_URL for the hub core, see run_all.sh)
Uses only throwaway users and rooms prefixed 'e2elu' and one throwaway Link app; all are removed in `finally`. Never touches real users. One real
device is moved between rooms (as in e2e_areas.py, it is not switched or reconfigured) and put back; the alert settings are put back too."""
import asyncio, base64, hashlib, json, os, re, secrets, sys, time
from urllib.parse import parse_qs, urlparse
import aiohttp

HOST, ADMIN = sys.argv[1], sys.argv[2]
P = os.environ.get("HA_UI_PASS") or re.search(r'^\s*export\s+HA_UI_PASS=(["\']?)(.*?)\1\s*$', open(os.path.expanduser("~/.bashrc")).read(), re.M).group(2)
B, HUB = f"https://{HOST}", os.environ.get("HUB_URL") or f"http://{HOST}:8123"
API = B + "/api/sentinel_link/v1"
PH = {"X-Requested-With": "portal"}
CID, REDIR = "https://e2elu.example/app", "https://e2elu.example/app/cb"
PW, PW2 = ("Tmp-" + secrets.token_hex(8) + x for x in ("-Aa1", "-Bb2"))
SCOPES = ["users:write", "users:password"]
R = []


def ok(n, c, x=""):
    R.append(bool(c)); print(("PASS " if c else "FAIL ") + n + (f"  [{str(x)[:200]}]" if x and not c else ""))


def new():
    return aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True), connector=aiohttp.TCPConnector(ssl=False), timeout=aiohttp.ClientTimeout(total=20))


async def paced(call):
    """The sign-in doors answer 429 above their per-address limit: wait and try again."""
    for _ in range(14):
        r = await call()
        if r.status != 429:
            break
        await asyncio.sleep(5)
    return r


async def login(u, p):
    s = new(); r = await paced(lambda: s.post(B + "/portal/login", json={"username": u, "password": p}, headers=PH))
    return s, r.status


async def ws(s, type, **m):
    r = await s.post(B + "/portal/ws", json={"type": type, **m}, headers=PH)
    return await r.json()


def err(d):
    e = d.get("error")
    return e.get("code") if isinstance(e, dict) else e


async def link_token(s, u, p):
    """Sign in on the Link API as an app does; None when it is refused."""
    v = secrets.token_urlsafe(48); ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    r = await paced(lambda: s.post(API + "/auth/authorize", allow_redirects=False, data={
        "client_id": CID, "redirect_uri": REDIR, "state": "s", "code_challenge": ch, "code_challenge_method": "S256", "response_type": "code",
        "username": u, "password": p}))
    c = parse_qs(urlparse(r.headers.get("Location", "")).query).get("code")
    if not c:
        return None
    r = await s.post(API + "/auth/token", data={"grant_type": "authorization_code", "code": c[0], "client_id": CID, "redirect_uri": REDIR, "code_verifier": v})
    return (await r.json()).get("access_token")


async def rest(s, token, method, path, body=None):
    r = await s.request(method, API + path, json=body, headers={"Authorization": f"Bearer {token}"})
    try:
        return r.status, await r.json(content_type=None)
    except ValueError:
        return r.status, None


async def core(s, *msgs):
    """The hub core's own commands, as the administrator: a second administrator can be made only there."""
    cid = HUB + "/"
    r = await s.post(HUB + "/auth/login_flow", json={"client_id": cid, "handler": ["homeassistant", None], "redirect_uri": cid + "?auth_callback=1"})
    r = await s.post(f"{HUB}/auth/login_flow/{(await r.json())['flow_id']}", json={"username": ADMIN, "password": P, "client_id": cid})
    r = await s.post(HUB + "/auth/token", data={"grant_type": "authorization_code", "code": (await r.json())["result"], "client_id": cid})
    t = await r.json(); out = []
    async with s.ws_connect(HUB + "/api/websocket") as w:
        await w.receive_json(); await w.send_json({"type": "auth", "access_token": t["access_token"]}); await w.receive_json()
        for i, m in enumerate(msgs, 1):
            await w.send_json({"id": i, **(m(out) if callable(m) else m)}); out.append(await w.receive_json())
    await s.post(HUB + "/auth/token", data={"action": "revoke", "token": t["refresh_token"]})
    return out


async def stream(s, token, action):
    """What the Link API's live stream sends to this token while `action` runs."""
    seen = []
    async with s.ws_connect(API.replace("https", "wss") + "/ws") as w:
        await w.receive_json(); await w.send_json({"type": "auth", "access_token": token}); await w.receive_json()
        await w.send_json({"type": "subscribe", "initial": False}); await w.receive_json()

        async def read():
            while True:
                seen.append(await w.receive_json())
        t = asyncio.create_task(read()); await action(); await asyncio.sleep(1.5); t.cancel()
    return [m for m in seen if m.get("type") in ("login", "login_alert")]


async def history(who, uid, s, tk, free, other):
    """Sign-in history and its alert settings at every door. tk: this person's token with the settings scope. free: may see and change all."""
    http = new(); d = await ws(s, "hub_mgmt/login_list", limit=1000); r = d.get("result") or {}; e = r.get("logins") or []
    others = lambda rows: [x for x in rows if x.get("user_id") != uid]  # noqa: E731
    ok(f"{who}: portal history shows {'everybody' if free else 'only their own sign-ins'}", e and r.get("scope") == ("all" if free else "own") and bool(others(e)) == free, (r.get("scope"), len(e), len(others(e))))
    d = await ws(s, "hub_mgmt/login_list", limit=5, user=ADMIN); ok(f"{who}: portal history of the administrator {'found' if free else 'empty'}", bool((d.get("result") or {}).get("logins")) == free, d)
    d = await ws(s, "hub_mgmt/login_summary"); ok(f"{who}: portal summary", (d.get("result") or {}).get("scope") == ("all" if free else "own"), d)
    t = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() - 7200))
    d = await ws(s, "hub_mgmt/activity", start=t, kinds=["sign_in"], limit=100); e = (d.get("result") or {}).get("items") or []
    ok(f"{who}: activity shows {'everybody' if free else 'only their own sign-ins'}", d.get("ok") and e and any(x["subject"]["id"] != uid for x in e) == free, d)
    st, d = await rest(http, tk, "GET", "/logins?limit=1000"); e = (d or {}).get("logins") or []
    ok(f"{who}: Link API history shows {'everybody' if free else 'only their own sign-ins'}", st == 200 and e and d["scope"] == ("all" if free else "own") and bool(others(e)) == free, (st, len(e), len(others(e))))
    st, d = await rest(http, tk, "GET", "/logins/summary"); ok(f"{who}: Link API summary", st == 200 and d["scope"] == ("all" if free else "own"), (st, d))
    ev = await stream(http, tk, other)
    ok(f"{who}: live stream {'tells' if free else 'does not tell'} of another person's sign-in", bool(others([m["entry"] for m in ev])) == free and (free or not [m for m in ev if m["type"] == "login_alert"]), ev)
    # reading and changing the settings: the same values go back in, so nothing changes where it is allowed
    d = await ws(s, "hub_mgmt/login_settings"); ok(f"{who}: portal settings {'read' if free else 'refused'}", bool(d.get("ok")) == free and (free or err(d) == "unauthorized"), d)
    v = {"alerts": d["result"]["alerts"]} if free else {"alerts": {"failed": False, "new_ip": False, "support": False}}
    d = await ws(s, "hub_mgmt/login_settings_save", values=v); ok(f"{who}: portal settings change {'works' if free else 'refused'}", bool(d.get("ok")) == free and (free or err(d) == "unauthorized"), d)
    st, d = await rest(http, tk, "GET", "/logins/settings"); ok(f"{who}: Link API settings {'read' if free else 'refused'}", st == (200 if free else 403), (st, d))
    st, d = await rest(http, tk, "PUT", "/logins/settings", v); ok(f"{who}: Link API settings change {'works' if free else 'refused'}", st == (200 if free else 403), (st, d)); await http.close()


async def main():
    adm, st = await login(ADMIN, P); http = new(); tokens = []
    ok("admin portal login", st == 200, st)

    async def users():
        return {u["username"]: u for u in (await ws(adm, "hub_mgmt/users_list"))["result"]["users"]}

    async def clean():
        for n, u in (await users()).items():
            if (n or "").startswith("e2elu"):
                await rest(http, at, "DELETE", f"/gateway/members/{u['id']}")
                if u["role"] == "admin":
                    await core(http, {"type": "config/auth_provider/homeassistant/delete", "username": n}, {"type": "config/auth/delete", "user_id": u["id"]})
                else:
                    await ws(adm, "hub_mgmt/user_remove", user_id=u["id"])
        return [n for n in await users() if (n or "").startswith("e2elu")]

    async def move(s, dev, area):
        return await ws(s, "hub_mgmt/bulk_assign", device_ids=[dev], area_id=area)

    at = alerts = spot = None; rooms = {}
    try:
        d = await ws(adm, "sentinel_link/client_save", client_id=CID, name="e2elu app", redirect_uris=[REDIR]); ok("test app registered", d.get("ok"), d)
        at = await link_token(http, ADMIN, P); ok("admin signs in on the Link API", at)
        await clean()
        for u, role in (("adult", "homeowner"), ("child", "homeowner"), ("free", "homeowner"), ("mgr", "manager"), ("view", "viewer")):
            d = await ws(adm, "hub_mgmt/user_create", name="E2ELU " + u, username="e2elu" + u, password=PW, role=role); ok("create " + u, d.get("ok"), d)
        a = await core(http, {"type": "config/auth/create", "name": "E2ELU Admin", "group_ids": ["system-admin"]},
                       lambda o: {"type": "config/auth_provider/homeassistant/create", "user_id": o[0]["result"]["user"]["id"], "username": "e2eluadm", "password": PW})
        ok("create a second administrator", all(x.get("success") for x in a), a)
        now = await users(); ids = {n[5:]: u["id"] for n, u in now.items() if (n or "").startswith("e2elu")}; boss = now[ADMIN]["id"]
        d = await ws(adm, "sentinel_link/token_create", user_id=ids["view"], name="e2elu key", max_role="viewer", expires_in_days=1)
        key = (d.get("result") or {}).get("id"); ok("a service token to protect", key, d); tokens.append(key)
        d = await ws(adm, "sentinel_link/token_create", user_id=ids["adm"], name="e2elu adm", max_role="admin", scopes=SCOPES, expires_in_days=1)
        ok("no key for another administrator (TEZ-1085)", err(d) == "forbidden", d)
        a2, _ = await login("e2eluadm", PW)
        d = await ws(a2, "sentinel_link/token_create", user_id=ids["adm"], name="e2elu adm", max_role="admin", scopes=SCOPES, expires_in_days=1); await a2.close()
        at2 = (d.get("result") or {}).get("token"); ok("a users token for the second administrator", at2, d); tokens.append((d.get("result") or {}).get("id"))

        async def limit(who, body):
            st, d = await rest(http, at, "PUT", f"/gateway/members/{ids[who]}", body); ok(f"{who}: assignment set", st == 200, (st, d))

        t = {"user_id": ids["view"]}
        portal = {
            "users_list": {}, "user_detail": t, "user_rename": {**t, "name": "Hacked"}, "user_set_active": {**t, "active": False},
            "user_mfa_reset": t, "user_signout": t, "user_session_revoke": {**t, "session_id": "x"}, "user_set_role": {**t, "role": "manager"},
            "user_password": {"user_id": ids["mgr"], "password": PW2}, "user_remove": t, "service_tokens": {}, "service_token_remove": {"token_id": key},
            "signin_methods": t, "signin_link_email": {**t, "email": "e2elu@example.com", "current_password": PW},
            "signin_allow": {**t, "allowed": True, "current_password": PW}, "signin_unlink": {**t, "provider": "google", "current_password": PW}}

        async def nothing_changed(who):
            now = await users()
            ok(f"{who}: no account made, changed or removed", {n for n in now if (n or '').startswith("e2elu")} == {"e2elu" + x for x in ids}
               and all(now["e2elu" + x]["role"] == r and now["e2elu" + x]["active"] and now["e2elu" + x]["name"] == "E2ELU " + x for x, r in (("mgr", "manager"), ("view", "viewer"))), now)

        for who, body in (("adult", {"role": "adult", "deny_entities": ["camera.e2elu_hidden"]}), ("child", {"role": "child", "areas": []})):
            await limit(who, body)
            s, st = await login("e2elu" + who, PW); ok(f"{who}: portal sign-in still works", st == 200, st)
            w = (await ws(s, "hub_mgmt/whoami")).get("result") or {}
            ok(f"{who}: the portal is told: no users page", "users" not in w.get("caps", ["users"]) and not w.get("manager") and w.get("assignable") == [], w)
            for role in ("user", "manager", "operator", "viewer"):
                d = await ws(s, "hub_mgmt/user_create", name="E2ELU X", username=f"e2elux{role}", password=PW, role=role)
                ok(f"{who}: cannot make a '{role}' account", not d.get("ok") and err(d) == "unauthorized", d)
            for c, a in portal.items():
                d = await ws(s, "hub_mgmt/" + c, **a); ok(f"{who}: {c} refused", not d.get("ok") and err(d) == "unauthorized", d)
            ok(f"{who}: the portal is told: no phones page", "phones" not in w.get("caps", ["phones"]), w)
            for what, c, a in (("the list of phones", "phones_list", {}), ("a setup code for the administrator", "phone_invite", {"user_id": boss}),
                               ("a setup code for another person", "phone_invite", {"user_id": ids["mgr"], "set_role": "adult"}),
                               ("a setup code for themselves", "phone_invite", {"user_id": ids[who]}), ("remove a phone", "phone_remove", {"phone": "0" * 32})):
                d = await ws(s, "hub_mgmt/" + c, **a); ok(f"{who}: {what} refused", not d.get("ok") and err(d) == "unauthorized", {**d, "result": bool(d.get("result"))})
            d = await ws(s, "hub_mgmt/profile"); ok(f"{who}: own profile still works", d.get("ok"), d)
            d = await ws(s, "hub_mgmt/signin_methods"); ok(f"{who}: own sign-in methods still work", d.get("ok"), d)
            tk = await link_token(http, "e2elu" + who, PW)
            for m, p, b in (("GET", "/users", None), ("POST", "/users", {"name": "E2ELU X", "username": "e2elux", "password": PW, "role": "viewer"}),
                            ("DELETE", "/users/" + ids["view"], None), ("POST", f"/users/{ids['mgr']}/password", {"password": PW2})):
                st, d = await rest(http, tk, m, p, b); ok(f"{who}: Link API {m} {p.split('/')[1]} refused", st == 403, (st, d))
            for m, p, b in (("POST", "/gateway/phones/invites", {"user_id": boss}), ("GET", "/gateway/members", None)):
                st, d = await rest(http, tk, m, p, b); ok(f"{who}: Link API {m} {p} refused", st == 403, st)
            await nothing_changed(who); await s.close()

        # ---- sign-in history and rooms (TEZ-1040)
        alerts = (await ws(adm, "hub_mgmt/login_settings"))["result"]["alerts"]
        for n in ("Mine", "Far"):
            d = await ws(adm, "hub_mgmt/area_create", name="E2ELU " + n); ok("test room " + n, d.get("ok"), d); rooms[n] = d["result"]["id"]
        for dev in reversed((await ws(adm, "hub_mgmt/device_list"))["result"]):
            det = (await ws(adm, "hub_mgmt/device_detail", device_id=dev["id"])).get("result") or {}
            vals = [x["entity_id"] for x in det.get("entity_list", []) if not x["disabled"] and x["domain"] in ("sensor", "binary_sensor", "light", "switch")]
            if dev["id"] != "_none" and len(vals) >= 2:
                break
        else:
            dev = vals = None
        ok("a device with two or more values", vals)
        if vals:
            reg = (await core(http, {"type": "config/entity_registry/get", "entity_id": vals[0]}))[0]["result"]
            spot = (dev["id"], dev["area_id"], vals[0], reg["area_id"])

        async def other():
            x = new(); await link_token(x, "e2elumgr", PW); await x.close()      # a good sign-in: wrong ones would lock this address out

        for who, body in (("adult", {"role": "adult", "areas": [rooms["Mine"]]}), ("child", {"role": "child", "areas": [rooms["Mine"]]}), ("free", {"role": "adult"})):
            free = who == "free"; await limit(who, body); s, st = await login("e2elu" + who, PW); ok(f"{who}: portal sign-in", st == 200, st)
            d = await ws(adm, "sentinel_link/token_create", user_id=ids[who], name="e2elu hist", max_role="manager", scopes=["logins:settings"], expires_in_days=1)
            tk = (d.get("result") or {}).get("token"); ok(f"{who}: token with the settings scope", tk, d); tokens.append((d.get("result") or {}).get("id"))
            await history(who, ids[who], s, tk, free, other)
            ok(f"{who}: the alert settings are as before", (await ws(adm, "hub_mgmt/login_settings"))["result"]["alerts"] == alerts)
            if not vals:
                await s.close(); continue

            async def seen():
                d = await ws(s, "hub_mgmt/device_detail", device_id=dev["id"]); return {x["entity_id"] for x in (d.get("result") or {}).get("entity_list", [])}

            async def where():
                return (await ws(adm, "hub_mgmt/device_detail", device_id=dev["id"]))["result"]["area_id"]
            await ws(adm, "hub_mgmt/entity_update", entity_id=vals[0], area_id=rooms["Mine"])
            for place, area in (("in another room", rooms["Far"]), ("in no room", None)):
                await move(adm, dev["id"], area); before = await seen()
                ok(f"{who}: device {place}: sees {'all' if free else 'one value'}", len(before) >= 2 if free else before == {vals[0]}, before)
                d = await move(s, dev["id"], rooms["Mine"])
                ok(f"{who}: device {place}: {'can' if free else 'cannot'} move it to the own room", bool(d.get("ok")) == free and (free or err(d) == "forbidden"), d)
                ok(f"{who}: device {place}: {'is moved' if free else 'stays, and shows no more than before'}", await where() == (rooms["Mine"] if free else area) and (free or await seen() == before))
            await move(adm, dev["id"], rooms["Far"])
            for dry in (True, False):
                d = await ws(s, "hub_mgmt/area_delete", area_id=rooms["Far"], move_to=rooms["Mine"], dry_run=dry)
                ok(f"{who}: delete the other room and take its device{', dry run' if dry else ''}: {'works' if free else 'refused'}", bool(d.get("ok")) == free and (free or err(d) == "forbidden"), d)
            ok(f"{who}: the device is {'moved' if free else 'still in the other room'}", await where() == rooms["Mine" if free else "Far"])
            if free:
                rooms["Far"] = (await ws(adm, "hub_mgmt/area_create", name="E2ELU Far"))["result"]["id"]
            await move(adm, dev["id"], rooms["Mine"]); ok(f"{who}: sees a device that is in the own room", len(await seen()) >= 2)
            d = await move(s, dev["id"], rooms["Far"]); ok(f"{who}: can move a device out of the own room", d.get("ok") and await where() == rooms["Far"], d)
            await s.close()
        if vals:
            d = await move(adm, dev["id"], rooms["Mine"]); ok("owner: moves the device", d.get("ok"), d)

        # an administrator with limits: the only one of them the Link API lets as far as /users
        for name, body in (("limited adult", {"role": "adult", "areas": []}), ("child", {"role": "child", "areas": []})):
            await limit("adm", body); v, g = "/users/" + ids["view"], "/users/" + ids["mgr"]
            for what, m, p, b in (("create", "POST", "/users", {"name": "E2ELU X", "username": "e2elux", "password": PW, "role": "manager"}),
                                  ("rename", "PATCH", v, {"name": "Hacked"}), ("role", "PATCH", v, {"role": "manager"}), ("disable", "PATCH", v, {"active": False}),
                                  ("password", "POST", g + "/password", {"password": PW2}), ("remove", "DELETE", v, None)):
                st, d = await rest(http, at2, m, p, b); ok(f"administrator as {name}: Link API {what} refused", st == 403, (st, d))
            st, d = await rest(http, at2, "GET", f"/auth/identities?user_id={ids['view']}"); ok(f"administrator as {name}: Link API sign-in links of others refused", st == 403, (st, d))
            st, d = await rest(http, at2, "POST", "/auth/identities", {"action": "link_email", "user_id": ids["view"], "provider": "google", "email": "e2elu@example.com", "password": PW})
            ok(f"administrator as {name}: Link API link for others refused", st == 403, (st, d))
            st, d = await rest(http, at2, "DELETE", "/auth/tokens/" + key); ok(f"administrator as {name}: Link API token of others refused", st == 404, (st, d))
            st, d = await rest(http, at2, "GET", "/auth/tokens?all=1"); ok(f"administrator as {name}: sees own tokens only", st == 200 and {x["user_id"] for x in d["tokens"]} <= {ids["adm"]}, (st, d))
        s, st = await login("e2eluadm", PW); ok("administrator as child: portal sign-in", st == 200, st)
        d = await ws(s, "hub_mgmt/user_create", name="E2ELU X", username="e2elux", password=PW, role="viewer"); ok("administrator as child: portal create refused", err(d) == "unauthorized", d)
        d = await ws(s, "hub_mgmt/phone_invite", user_id=boss); ok("administrator as child: no setup code for others", err(d) == "unauthorized", {**d, "result": bool(d.get("result"))})
        d = await ws(s, "sentinel_link/token_create", user_id=ids["mgr"], name="e2elu x", max_role="manager", expires_in_days=1); ok("administrator as child: no token for others", err(d) == "forbidden", d)
        d = await ws(s, "sentinel_link/token_revoke", token_id=key); ok("administrator as child: cannot revoke for others", err(d) == "forbidden", d)
        await s.close(); await nothing_changed("administrator")
        ok("the manager's password is still the old one", await link_token(http, "e2elumgr", PW) and not await link_token(http, "e2elumgr", PW2))

        # people without limits still manage: a home owner without an assignment, then as adult; an administrator as adult
        s, st = await login("e2elufree", PW); ok("free: portal sign-in", st == 200, st)
        for name, body in (("no assignment", None), ("adult", {"role": "adult"})):
            if body:
                await limit("free", body)
            w = (await ws(s, "hub_mgmt/whoami")).get("result") or {}; ok(f"free, {name}: has the users page", "users" in w.get("caps", []) and w.get("assignable") == ["manager", "operator", "viewer"], w)
            d = await ws(s, "hub_mgmt/phones_list"); ok(f"free, {name}: sees the phones", d.get("ok"), d)
            ok(f"free, {name}: the administrator is not offered for a phone", boss not in [p["id"] for p in (d.get("result") or {}).get("people", [])])
            d = await ws(s, "hub_mgmt/phone_invite", user_id=boss); ok(f"free, {name}: no setup code for the administrator", err(d) == "not_allowed", {**d, "result": bool(d.get("result"))})
            d = await ws(s, "hub_mgmt/user_create", name="E2ELU New", username="e2elunew", password=PW, role="viewer"); ok(f"free, {name}: creates", d.get("ok"), d)
            n = {"user_id": (d.get("result") or {}).get("id", "")}
            for c, a in (("user_password", {**n, "password": PW2}), ("user_set_role", {**n, "role": "manager"}), ("user_rename", {**n, "name": "E2ELU Newer"}),
                         ("user_set_active", {**n, "active": False}), ("service_tokens", {}), ("signin_methods", n), ("user_remove", n)):
                d = await ws(s, "hub_mgmt/" + c, **a); ok(f"free, {name}: {c} works", d.get("ok"), d)
        await s.close(); await limit("adm", {"role": "adult"})
        st, d = await rest(http, at2, "POST", "/users", {"name": "E2ELU New", "username": "e2elunew", "password": PW, "role": "viewer"}); ok("administrator as adult: Link API create works", st == 201, (st, d))
        n = "/users/" + str((d or {}).get("id"))
        st, d = await rest(http, at2, "POST", n + "/password", {"password": PW2}); ok("administrator as adult: Link API password works", st == 200, (st, d))
        st, d = await rest(http, at2, "DELETE", n); ok("administrator as adult: Link API remove works", st == 204, (st, d))
        st, d = await rest(http, at2, "GET", "/auth/tokens?all=1"); ok("administrator as adult: sees all tokens", st == 200 and key in {x["id"] for x in d["tokens"]}, (st, d))
        # a limit counts at once, for a session and a token that are already open
        await limit("adm", {"role": "adult", "deny_entities": ["camera.e2elu_hidden"]})
        st, d = await rest(http, at2, "PATCH", "/users/" + ids["view"], {"name": "Hacked"}); ok("a new limit counts at once", st == 403, (st, d))
        st, d = await rest(http, at2, "GET", "/logins?limit=1000"); ok("administrator with limits: Link API history shows only their own sign-ins", st == 200 and d["scope"] == "own" and all(x["user_id"] == ids["adm"] for x in d["logins"]), (st, d))
        st, d = await rest(http, at2, "GET", "/logins/settings"); ok("administrator with limits: Link API settings refused", st == 403, (st, d))
    finally:
        if alerts:
            d = await ws(adm, "hub_mgmt/login_settings_save", values={"alerts": alerts}); ok("alert settings put back", d.get("ok"), d)
        if spot:
            await ws(adm, "hub_mgmt/entity_update", entity_id=spot[2], area_id=spot[3]); await move(adm, spot[0], spot[1])
            d = (await ws(adm, "hub_mgmt/device_detail", device_id=spot[0]))["result"]; ok("the device is back where it was", d["area_id"] == spot[1], d["area_id"])
        for a in rooms.values():
            d = await ws(adm, "hub_mgmt/area_delete", area_id=a); ok("test room removed", d.get("ok"), d)
        for k in tokens:
            if k:
                await ws(adm, "sentinel_link/token_revoke", token_id=k)
        left = await clean(); ok("test users removed", not left, left)
        d = await ws(adm, "sentinel_link/client_remove", client_id=CID); ok("test app removed", d.get("ok"), d)
        await adm.post(B + "/portal/logout", headers=PH); await adm.close(); await http.close()
    print(f"{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)


asyncio.run(main())
