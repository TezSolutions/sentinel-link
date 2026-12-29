#!/usr/bin/env python3
"""A person who is removed while their password is being checked must not come back (TEZ-1017), on a live node.

The hub core checks a password in about 0.2 s. When the person is removed in that time, the core finds the password right and no person for
it, and makes a NEW one, in the administrator group. This test removes a throwaway person at several moments of that check.
usage: e2e_removed_person.py <host> <admin_user>      (HA_UI_PASS = that admin's password; HUB_URL = the hub core, default http://127.0.0.1:8123)
Only throwaway people 'e2erace*', removed in `finally`. Prints no password, code or token."""
import asyncio, os, sys, uuid
import aiohttp

HOST, ADMIN = sys.argv[1], sys.argv[2]
P = os.environ["HA_UI_PASS"]
HUB = os.environ.get("HUB_URL", "http://127.0.0.1:8123").rstrip("/")
PW = "Tmp-" + uuid.uuid4().hex[:14] + "-Aa1"
PH, CID = {"X-Requested-With": "portal"}, HUB + "/"
DELAYS = [0.0, 0.01, 0.02, 0.04, 0.06, 0.08, 0.1, 0.13, 0.16, 0.2, 0.25, 0.3]
R = []


def ok(n, c, x=""):
    R.append(bool(c)); print(("PASS " if c else "FAIL ") + n + (f"  [{str(x)[:200]}]" if x and not c else ""), flush=True)


async def main():
    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as adm, aiohttp.ClientSession() as s:
        async def pws(**m):
            async with adm.post(f"https://{HOST}/portal/ws", json=m, headers=PH, ssl=False) as r:
                return await r.json()

        async def people():
            return [u for u in (await pws(type="hub_mgmt/users_list"))["result"]["users"]
                    if (u.get("username") or u.get("name") or "").lower().startswith("e2erace")]

        async def sign_in(user):
            """-> what the visitor holds at the end: None, or the status of the exchange and the new session"""
            async with s.post(f"{HUB}/auth/login_flow", json={"client_id": CID, "handler": ["homeassistant", None], "redirect_uri": CID}) as r:
                flow = (await r.json())["flow_id"]
            started.set()
            async with s.post(f"{HUB}/auth/login_flow/{flow}", json={"client_id": CID, "username": user, "password": PW}) as r:
                j = await r.json(content_type=None) if r.status == 200 else {}
            if j.get("type") != "create_entry":
                return None
            async with s.post(f"{HUB}/auth/token", data={"grant_type": "authorization_code", "code": j["result"], "client_id": CID}) as r:
                return r.status, (await r.json(content_type=None) if r.status == 200 else None)

        async with adm.post(f"https://{HOST}/portal/login", json={"username": ADMIN, "password": P}, headers=PH, ssl=False) as r:
            ok("admin signs in", r.status == 200, r.status)
        try:
            back = []
            for i, d in enumerate(DELAYS):
                nm, started = f"e2erace{i}", asyncio.Event()
                c = await pws(type="hub_mgmt/user_create", name=nm.upper(), username=nm, password=PW, role="homeowner")
                uid = (c.get("result") or {}).get("id")
                if not uid:
                    ok(f"create {nm}", False, c.get("error")); continue
                t = asyncio.create_task(sign_in(nm)); await started.wait(); await asyncio.sleep(d)
                await pws(type="hub_mgmt/user_remove", user_id=uid)
                await t; await asyncio.sleep(0.05)
                back += [(d, u.get("role")) for u in await people()]
                for u in await people():
                    await pws(type="hub_mgmt/user_remove", user_id=u["id"])
            ok(f"nobody comes back after being removed during the password check ({len(DELAYS)} tries)", not back, back)
        finally:
            for u in await people():
                await pws(type="hub_mgmt/user_remove", user_id=u["id"])
            ok("no throwaway people left", not await people())
            await adm.post(f"https://{HOST}/portal/logout", json={}, headers=PH, ssl=False)


asyncio.run(main())
print(f"{sum(R)}/{len(R)} passed")
sys.exit(0 if R and all(R) else 1)
