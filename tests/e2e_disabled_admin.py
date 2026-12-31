#!/usr/bin/env python3
"""What a home owner can do with a disabled administrator and a disabled Tez support account (TEZ-1083), and what an administrator can do
with the support account's sign-in through the Link API (TEZ-1085), on a real hub core. What the later support account opened before its first start
as such must have ended.

Run by lab_disabled_admin.sh, in two parts, because the support account is named in the hub's configuration, which is read at start:
  seed    owner, administrator `boss`, support account `tezsup`, home owner `home`, viewer `kid`; Sentinel Link on; $GW_STATE/vendor_id
  check   both accounts are disabled the way the hub core does it, then every door is tried as the home owner
Throwaway container only. Prints no password or token. Exit status: number of failed checks (capped at 100)."""
import asyncio
import base64
import hashlib
import json
import os
import secrets
import sys
from urllib.parse import parse_qs, urlparse

import aiohttp

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e_gateway as G  # noqa: E402  (helpers: state files, sign-in, native WS, gateway REST)

SECRET_NAME = "Ravi Lab Support"
V1 = f"{G.BASE}/api/sentinel_link/v1"
ck = G.check


async def broker() -> None:
    """Just enough MQTT for Sentinel Link's set-up, which connects before it saves (as in e2e_second_step_idp.py, which cannot be imported)."""
    async def client(r, w):
        v5 = False
        try:
            while True:
                kind, n, shift = (await r.readexactly(1))[0] >> 4, 0, 0
                while True:
                    b = (await r.readexactly(1))[0]
                    n |= (b & 127) << shift
                    shift += 7
                    if not b & 128:
                        break
                body = await r.readexactly(n)
                if kind == 1:
                    v5 = body[6] == 5
                    w.write(b"\x20\x03\x00\x00\x00" if v5 else b"\x20\x02\x00\x00")
                elif kind == 8:
                    w.write(b"\x90\x04" + body[:2] + b"\x00\x00" if v5 else b"\x90\x03" + body[:2] + b"\x00")
                elif kind == 12:
                    w.write(b"\xd0\x00")
                elif kind == 14:
                    break
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        w.close()
    await asyncio.start_server(client, "127.0.0.1", 1883)


async def app_tokens(s, username: str, password: str) -> dict:
    """The lab app signs in with a password -> its whole answer, refresh token included (G.app_session gives the access token only)."""
    v = secrets.token_urlsafe(48)
    f = {"client_id": G.ADMIN_APP[0], "redirect_uri": G.ADMIN_APP[1], "state": "s", "code_challenge_method": "S256", "response_type": "code",
         "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode(), "username": username, "password": password}
    async with s.post(f"{V1}/auth/authorize", data=f, allow_redirects=False) as r:
        code = parse_qs(urlparse(r.headers.get("Location", "")).query).get("code", [""])[0]
    async with s.post(f"{V1}/auth/token", data={"grant_type": "authorization_code", "code": code, "code_verifier": v, "client_id": f["client_id"],
                                                "redirect_uri": f["redirect_uri"]}) as r:
        return await r.json(content_type=None)


async def still_works(s, old: dict) -> dict:
    """Which of the things from before the restart still open something."""
    out = {}
    async with s.post(f"{G.BASE}/auth/token", data={"grant_type": "refresh_token", "refresh_token": old["portal"], "client_id": G.CLIENT_ID}) as r:
        out["portal"] = r.status == 200
    async with s.post(f"{V1}/auth/token", data={"grant_type": "refresh_token", "refresh_token": old["app"], "client_id": G.ADMIN_APP[0]}) as r:
        out["app"] = r.status == 200
    out["key"] = (await G.rest(s, "GET", f"{V1}/entities", old["key"]))[0] == 200
    out["core"] = (await G.rest(s, "GET", f"{G.BASE}/api/config", old["core"]))[0] == 200
    async with s.post(f"{G.BASE}/api/webhook/{old['hook']}", json={"type": "get_config", "data": {}}) as r:
        out["hook"] = "version" in await r.text()          # an unknown webhook answers 200 with nothing
    return out


async def seed() -> None:
    await broker()
    async with aiohttp.ClientSession() as s:
        await G.wait_api(s, 120)
        pw = {k: "Tmp-" + secrets.token_urlsafe(18) for k in ("owner", "boss", "tezsup", "home", "kid")}
        async with s.post(f"{G.BASE}/api/onboarding/users", json={"client_id": G.CLIENT_ID, "name": "Owner", "username": "owner", "password": pw["owner"], "language": "en"}) as r:
            if r.status != 200:
                sys.exit(f"onboarding failed: HTTP {r.status}")
        G._save("owner.json", {"refresh_token": await G.ha_login(s, "owner", pw["owner"])})
        tok = await G.owner_ha(s)
        for step, body in (("core_config", {}), ("analytics", {}), ("integration", {"client_id": G.CLIENT_ID, "redirect_uri": f"{G.BASE}/?auth_callback=1"})):
            await (await s.post(f"{G.BASE}/api/onboarding/{step}", json=body, headers={"Authorization": f"Bearer {tok}"})).read()
        ids = {}
        for name, shown in (("boss", "Boss"), ("tezsup", SECRET_NAME)):
            (u,) = await G.native_cmds(s, tok, [{"type": "config/auth/create", "name": shown, "group_ids": ["system-admin"], "local_only": False}])
            ids[name] = u["result"]["user"]["id"]
            (c,) = await G.native_cmds(s, tok, [{"type": "config/auth_provider/homeassistant/create", "user_id": ids[name], "username": name, "password": pw[name]}])
            ck(f"{name} is made, in the administrator group", c.get("success"), c)
        for name, role in (("home", "homeowner"), ("kid", "viewer")):
            (r,) = await G.native_cmds(s, tok, [{"type": "hub_mgmt/user_create", "name": name.title(), "username": name, "password": pw[name], "role": role}])
            ids[name] = (r.get("result") or {}).get("id")
            ck(f"{name} is made, {role}", ids[name], r)
        b = lambda p: {f"{p}_host": "127.0.0.1", f"{p}_port": 1883, f"{p}_username": "", f"{p}_password": "", f"{p}_tls": False}  # noqa: E731
        res = await G.flow(s, tok, "sentinel_link", {"local_broker": b("local"), "cloud_broker": {**b("cloud"), "node_id": "lab"}, "features": {}})
        ck("Sentinel Link is set up", res.get("type") == "create_entry", res.get("type"))
        await asyncio.sleep(4)
        r = await G.native_cmds(s, tok, [{"type": "sentinel_link/set_enabled", "enabled": True},
                                         {"type": "sentinel_link/client_save", "client_id": G.ADMIN_APP[0], "name": "Lab app", "redirect_uris": [G.ADMIN_APP[1]]}])
        ck("its API is on", all(x.get("success") for x in r), r)
        # opened as the later support account before the hub knows it as such: all of it must end at the next start, boss's must not (TEZ-1085)
        old = {}
        for name in ("tezsup", "boss"):
            rt = await G.ha_login(s, name, pw[name])
            t = await G.ha_refresh(s, rt)
            key, core = await G.native_cmds(s, t, [{"type": "sentinel_link/token_create", "user_id": ids[name], "name": "Before", "max_role": "manager"},
                                                   {"type": "auth/long_lived_access_token", "client_name": "Service", "lifespan": 1}])
            app = await app_tokens(s, name, pw[name])
            async with s.post(f"{G.BASE}/api/mobile_app/registrations", headers={"Authorization": f"Bearer {t}"}, json={
                    "device_id": name, "app_id": "lab", "app_name": "Lab", "app_version": "1", "device_name": name, "manufacturer": "x", "model": "x",
                    "os_name": "x", "os_version": "1", "supports_encryption": False}) as resp:
                hook = (await resp.json()).get("webhook_id") if resp.status == 201 else None
            old[name] = {"portal": rt, "key": (key.get("result") or {}).get("token"), "core": core.get("result"), "app": app.get("refresh_token"), "hook": hook}
            ck(f"{name} has a session, a key, a hub token, an app session and a phone registration", all(old[name].values()), {k: bool(v) for k, v in old[name].items()})
        r = await G.native_cmds(s, tok, [{"type": "person/create", "name": SECRET_NAME if n == "tezsup" else n, "user_id": ids[n], "device_trackers": []} for n in ("tezsup", "boss")])
        ck("both have a person entry", all(x.get("success") for x in r), [G.code(x) for x in r])
        G._save("people.json", {"ids": ids, "pw": pw, "old": old})
        with open(os.path.join(G.STATE, "vendor_id"), "w") as f:
            f.write(ids["tezsup"])
        await asyncio.sleep(12)          # the core writes its accounts with a delay


async def check() -> None:
    await broker()
    async with aiohttp.ClientSession() as s:
        await G.wait_api(s, 120)
        await asyncio.sleep(4)
        d = G._load("people.json")
        ids, pw = d["ids"], d["pw"]
        tok = await G.owner_ha(s)

        print("-- the first start with this support account (TEZ-1085)")
        for name, ended in (("tezsup", {"portal", "app", "key", "hook"}), ("boss", set())):
            w = await still_works(s, d["old"][name])
            ck(f"{name}: ended are {sorted(ended) or 'none'}, the rest works", {k for k, v in w.items() if not v} == ended, w)

        async def cmd(token, **m):
            return (await G.native_cmds(s, token, [m]))[0]

        log = {e["action"]: e["data"] for e in (await cmd(tok, type="sentinel_link/audit", limit=200))["result"]["entries"] if e["action"].startswith("support_reset")}
        found, n = log.get("support_reset_found") or {}, log.get("support_reset") or {}
        ck("the log says who made the key that ended", found.get("links") == [] and [(k["name"], k["made_by"]) for k in found.get("keys") or []] == [("Before", "support")], found)
        ck("...and that one token of the hub core stays", n.get("hub_tokens_left") == 1, n)

        async def signs_in(user, password) -> bool:
            async with s.post(f"{G.BASE}/auth/login_flow", json={"client_id": G.CLIENT_ID, "handler": ["homeassistant", None], "redirect_uri": f"{G.BASE}/"}) as r:
                fid = (await r.json())["flow_id"]
            async with s.post(f"{G.BASE}/auth/login_flow/{fid}", json={"client_id": G.CLIENT_ID, "username": user, "password": password}) as r:
                return r.status == 200 and (await r.json()).get("type") == "create_entry"

        async def core(uid) -> dict:
            return next((u for u in (await cmd(tok, type="config/auth/list"))["result"] if u["id"] == uid), {})

        sup = await G.ha_refresh(s, await G.ha_login(s, "tezsup", pw["tezsup"]))
        ck("the support account is known as such", (await cmd(sup, type="hub_mgmt/profile"))["result"]["role"] == "superadmin")
        home = await G.ha_refresh(s, await G.ha_login(s, "home", pw["home"]))
        lt_owner = await G.app_session(s, "owner", pw["owner"], G.ADMIN_APP)
        st, _ = await G.rest(s, "PUT", f"/members/{ids['home']}", lt_owner, {"role": "owner"})
        ck("the home owner has the home role owner", st == 200, st)
        lt_home = await G.app_session(s, "home", pw["home"], G.ADMIN_APP)

        print("-- Link API: an administrator and the sign-in of others (TEZ-1085)")
        key = await cmd(tok, type="sentinel_link/token_create", user_id=(await cmd(tok, type="auth/current_user"))["result"]["id"], name="Lab admin",
                        max_role="admin", scopes=["users:write"], expires_in_days=1)
        adm = (key.get("result") or {}).get("token")
        ck("the administrator makes a key for their own account", adm, G.code(key))
        for name, status, told in (("tezsup", 404, "not_found"), ("boss", 403, "forbidden")):
            for action, more in (("link_email", {"provider": "google", "email": "me@lab.test"}), ("allow", {"allowed": True}), ("unlink", {"provider": "google"})):
                st, body = await G.rest(s, "POST", f"{V1}/auth/identities", adm, {"action": action, "user_id": ids[name], "password": pw["owner"], **more})
                ck(f"{name}: administrator, {action}: {told}", st == status, (st, body))
            r = await cmd(tok, type="sentinel_link/token_create", user_id=ids[name], name="Stolen", max_role="manager")
            ck(f"{name}: administrator, access key: {told}", G.code(r) == told, G.code(r))
        st, _ = await G.rest(s, "GET", f"{V1}/auth/identities?user_id={ids['tezsup']}", adm)
        ck("the support account's links: not found", st == 404, st)
        st, body = await G.rest(s, "GET", f"{V1}/auth/identities", await G.app_session(s, "tezsup", pw["tezsup"], G.ADMIN_APP))
        ck("...and nothing was linked", st == 200 and body["links"] == [], (st, body))
        for action, more in (("link_email", {"provider": "google", "email": "kid@lab.test"}), ("unlink", {"provider": "google"})):
            st, body = await G.rest(s, "POST", f"{V1}/auth/identities", adm, {"action": action, "user_id": ids["kid"], "password": pw["owner"], **more})
            ck(f"kid: administrator, {action}: works", st == 200, (st, body))
        # support leaves traces everywhere: an own key, one for somebody else that is taken away again, and a gateway setting
        own = await cmd(sup, type="sentinel_link/token_create", user_id=ids["tezsup"], name="Support laptop", max_role="manager")
        kids = [await cmd(sup, type="sentinel_link/token_create", user_id=ids["kid"], name=f"Panel {i}", max_role="viewer") for i in (1, 2)]
        ck("support makes keys, for itself and for kid", all(x.get("success") for x in (own, *kids)), [G.code(x) for x in (own, *kids)])
        gone = [await cmd(sup, type=t, token_id=k["result"]["id"]) for t, k in zip(("sentinel_link/token_revoke", "hub_mgmt/service_token_remove"), kids)]
        ck("...and removes kid's", all(x.get("success") for x in gone), [G.code(x) for x in gone])
        lt_sup = await G.app_session(s, "tezsup", pw["tezsup"], G.ADMIN_APP)
        st, _ = await G.rest(s, "PATCH", "/settings", lt_sup, {"push_seal": True})
        ck("support changes a gateway setting", st == 200, st)
        await asyncio.sleep(1)
        shown = {"key list, portal": await cmd(tok, type="sentinel_link/tokens"), "log, portal": await cmd(tok, type="sentinel_link/audit", limit=200),
                 "sign-in history": await cmd(home, type="hub_mgmt/login_list", limit=200)}
        for label, url, tk in (("key list, Link API", f"{V1}/auth/tokens?all=1", adm), ("log, Link API", f"{V1}/admin/audit?limit=200", adm),
                               ("gateway log, administrator", "/audit", lt_owner), ("gateway log, home owner", "/audit", lt_home)):
            st, shown[label] = await G.rest(s, "GET", url, tk)
            ck(f"{label}: can be read", st == 200, st)
        for where, data in shown.items():
            text = json.dumps(data)
            ck(f"{where}: support is there as Tez Solutions support only", "Tez Solutions support" in text and SECRET_NAME not in text and ids["tezsup"] not in text)
        for who, tk, sees in (("administrator", lt_owner, False), ("support", lt_sup, True)):
            gw = await G.GwWs.open(s, tk)
            r = await gw.call({"type": "config/auth/list"})
            q = await gw.call({"type": "person/list"})
            for what, people in (("accounts", {u["id"] for u in r.get("result") or []}), ("persons", {x.get("user_id") for x in (q.get("result") or {}).get("storage") or []})):
                ck(f"the hub's list of {what} through the gateway, {who}: support is {'there' if sees else 'not there'}",
                   ids["boss"] in people and (ids["tezsup"] in people) is sees, (G.code(r), G.code(q)))
            await gw.close()
        ck("support itself still sees its own name", SECRET_NAME in json.dumps(await cmd(sup, type="sentinel_link/tokens")))

        for name in ("boss", "tezsup"):
            r = await cmd(tok, type="config/auth/update", user_id=ids[name], is_active=False)
            ck(f"{name} is disabled in the hub core", r.get("success") and not (await core(ids[name])).get("is_active"), r)

        for name, told in (("boss", "forbidden"), ("tezsup", "not_found")):
            uid, new = ids[name], "Tmp-" + secrets.token_urlsafe(18)
            before = await core(uid)
            for what, m in (("password", {"type": "hub_mgmt/user_password", "password": new}), ("enable", {"type": "hub_mgmt/user_set_active", "active": True}),
                            ("role", {"type": "hub_mgmt/user_set_role", "role": "viewer"}), ("rename", {"type": "hub_mgmt/user_rename", "name": "Taken"}),
                            ("remove", {"type": "hub_mgmt/user_remove"})):
                r = await cmd(home, user_id=uid, **m)
                ck(f"{name}: home owner, {what}: {told}", G.code(r) == told, G.code(r))
                if what == "enable":
                    ck(f"{name}: nobody signs in with the home owner's password", not await signs_in(name, new))
            for what in ("user_mfa_reset", "user_signout"):
                r = await cmd(home, type=f"hub_mgmt/{what}", user_id=uid)
                ck(f"{name}: home owner, {what}: refused", G.code(r) in ("forbidden", "not_found"), G.code(r))
            ck(f"{name}: unchanged in the hub core", before and await core(uid) == before)

        print("-- what they see")
        rows = {u["id"]: u for u in (await cmd(home, type="hub_mgmt/users_list"))["result"]["users"]}
        b = rows.get(ids["boss"], {})
        ck("the administrator is shown as one, nothing to change", (b.get("role"), b.get("active"), b.get("removable"), b.get("resettable")) == ("admin", False, False, False), b)
        ck("the support account is not in the list", ids["tezsup"] not in rows)
        ck("...nor behind its id", G.code(await cmd(home, type="hub_mgmt/user_detail", user_id=ids["tezsup"])) == "not_found")
        seen = {"the list": rows, "places": await cmd(home, type="hub_mgmt/places")}
        await signs_in("tezsup", pw["tezsup"])
        await signs_in("tezsup", "wrong")
        seen["sign-in history"] = await cmd(home, type="hub_mgmt/login_list", limit=50)
        ck("the history has the refused sign-ins, as Tez support", "Tez Solutions support" in json.dumps(seen["sign-in history"]), G.code(seen["sign-in history"]))
        for label, tk in (("home owner", lt_home), ("administrator", lt_owner)):
            st, body = await G.rest(s, "GET", "/members", tk)
            ck(f"gateway member list for the {label}", st == 200 and ids["home"] in json.dumps(body), st)
            seen[f"member list, {label}"] = body
        st, body = await G.rest(s, "GET", f"{V1}/users", lt_owner)
        ck("Link API users for the administrator", st == 200, st)
        seen["Link API users"] = body
        st, _ = await G.rest(s, "GET", f"{V1}/users/{ids['tezsup']}", lt_owner)
        ck("Link API, by its id: not found", st == 404, st)
        for where, data in seen.items():
            ck(f"no trace of the support account in {where}", SECRET_NAME not in json.dumps(data) and ids["tezsup"] not in json.dumps(data))

        print("-- what must still work")
        for active in (False, True):
            r = await cmd(home, type="hub_mgmt/user_set_active", user_id=ids["kid"], active=active)
            ck(f"home owner {'enables' if active else 'disables'} an ordinary account", r.get("success") and (await core(ids["kid"]))["is_active"] == active, G.code(r))
        new = "Tmp-" + secrets.token_urlsafe(18)
        r = await cmd(home, type="hub_mgmt/user_password", user_id=ids["kid"], password=new)
        ck("...and sets its password", r.get("success") and await signs_in("kid", new), G.code(r))
        for name in ("boss", "tezsup"):
            await cmd(tok, type="config/auth/update", user_id=ids[name], is_active=True)
            ck(f"{name}: enabled again in the hub core, signs in with the old password", await signs_in(name, pw[name]))
        ck("the support account sees itself", ids["tezsup"] in {u["id"] for u in (await cmd(
            await G.ha_refresh(s, await G.ha_login(s, "tezsup", pw["tezsup"])), type="hub_mgmt/users_list"))["result"]["users"]})


asyncio.run({"seed": seed, "check": check}[sys.argv[1]]())
print(f"{sys.argv[1]}: {len(G.FAILS)} failed")
sys.exit(min(len(G.FAILS), 100))
