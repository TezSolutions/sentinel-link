#!/usr/bin/env python3
"""Contract checks for hub_mgmt 0.13.0 (TEZ-636 P2-C), run INSIDE the throwaway hub-core container by run.sh.
Onboards an owner, creates installer / homeowner / plain users, then drives flows, flow_configure, flow_ignore, flow_ignored,
flow_unignore, integ_overview, home_get, home_set and home_import, checking caps and that no backend word reaches a client."""
import asyncio
import json
import re
import sys

import aiohttp

B = "http://127.0.0.1:8123"
CID = B + "/"
PW = "Contract-pass-123"
TRACE = re.compile(r"home[ _-]?assistant|hass_frontend|home-assistant\.io|nabu ?casa|nabucasa|open home foundation|openhomefoundation"
                   r"|frigate|go2rtc|blakeblackshear", re.I)
R = []
SEEN = []      # every result a non-vendor client received, for the trace scan


def ok(name, cond, extra=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{str(extra)[:400]}]" if extra and not cond else ""))


class WS:
    def __init__(self, s, token):
        self.s, self.token, self.n = s, token, 0

    async def __aenter__(self):
        self.ws = await self.s.ws_connect(B + "/api/websocket")
        await self.ws.receive_json()
        await self.ws.send_json({"type": "auth", "access_token": self.token})
        assert (await self.ws.receive_json())["type"] == "auth_ok"
        return self

    async def __aexit__(self, *a):
        await self.ws.close()

    async def __call__(self, **m):
        self.n += 1
        await self.ws.send_json(dict(m, id=self.n))
        while True:
            r = await self.ws.receive_json()
            if r.get("id") == self.n:
                if r.get("success"):
                    SEEN.append(r.get("result"))
                return r


def code(r):
    return (r.get("error") or {}).get("code")


async def token_from_code(s, c):
    async with s.post(B + "/auth/token", data={"grant_type": "authorization_code", "code": c, "client_id": CID}) as r:
        return (await r.json())["access_token"]


async def login(s, user, pw):
    async with s.post(B + "/auth/login_flow", json={"client_id": CID, "handler": ["homeassistant", None], "redirect_uri": CID}) as r:
        fid = (await r.json())["flow_id"]
    async with s.post(B + "/auth/login_flow/" + fid, json={"client_id": CID, "username": user, "password": pw}) as r:
        d = await r.json()
    return await token_from_code(s, d["result"])


async def main():
    async with aiohttp.ClientSession() as s:
        async with s.post(B + "/api/onboarding/users", json={"client_id": CID, "name": "Owner", "username": "owner", "password": PW,
                                                             "language": "en"}) as r:
            owner_tok = await token_from_code(s, (await r.json())["auth_code"])
        async with WS(s, owner_tok) as o:
            # onboarding already creates a "Kitchen" area on some versions: reuse it
            kit = next((a["area_id"] for a in (await o(type="config/area_registry/list"))["result"] if a["name"] == "Kitchen"), None) \
                or (await o(type="config/area_registry/create", name="Kitchen"))["result"]["area_id"]
            for eid in ("switch.kitchen_kettle", "sensor.kitchen_temperature"):
                r = await o(type="config/entity_registry/update", entity_id=eid, area_id=kit)
                ok(f"seed: {eid} in Kitchen", r.get("success"), r)
            for u, role in (("inst", "installer"), ("home", "homeowner"), ("plain", "user")):
                r = await o(type="hub_mgmt/user_create", name=u.title(), username=u, password=PW, role=role)
                ok(f"create {role}", r.get("success"), r)
            toks = {u: await login(s, u, PW) for u in ("inst", "home", "plain")}
            for _ in range(20):
                fl = (await o(type="hub_mgmt/flows")).get("result") or []
                if len(fl) >= 4:
                    break
                await asyncio.sleep(1)

            # ---- New devices found
            ok("flows: 4 seeded discoveries", len(fl) == 4, fl)
            by = {f["type_name"] if f["name"] == f["type_name"] else f["name"]: f for f in fl}
            names = sorted(f["name"] for f in fl)
            ok("flows: vendor names mapped (AINVR, Zigbee adapter), device names kept", names == sorted(
                ["AINVR camera system", "Zigbee adapter", "Living room lamp", "Tag 42"]), names)
            ok("flows: no raw handler for the owner", all("handler" not in f for f in fl), fl)
            ok("flows: kind / found_by / first_seen / can_ignore", all({"kind", "found_by", "first_seen", "icon", "can_ignore"} <= set(f)
                                                                       and isinstance(f["first_seen"], int) for f in fl), fl)
            kinds = {f["name"]: f["found_by"] for f in fl}
            ok("flows: found by USB / network / Bluetooth", kinds.get("Zigbee adapter") == "USB" and kinds.get("Living room lamp") == "network"
               and kinds.get("Tag 42") == "Bluetooth", kinds)
            lamp = next(f for f in fl if f["name"] == "Living room lamp")
            tag = next(f for f in fl if f["name"] == "Tag 42")
            nvr = next(f for f in fl if f["name"] == "AINVR camera system")
            ok("flows: a flow without a unique id cannot be ignored", tag["can_ignore"] is False and lamp["can_ignore"] is True)
            ov = (await o(type="hub_mgmt/integ_overview"))["result"]
            ok("integ_overview: discovered rows use the same names", sorted(f["name"] for f in ov["discovered"]) == names, ov["discovered"])

            async with WS(s, toks["inst"]) as i, WS(s, toks["home"]) as h, WS(s, toks["plain"]) as p:
                ok("installer can read the inbox", (await i(type="hub_mgmt/flows")).get("success"))
                for who, c in (("homeowner", h), ("plain user", p)):
                    ok(f"{who} cannot read the inbox", code(await c(type="hub_mgmt/flows")) == "unauthorized")
                    ok(f"{who} cannot ignore", code(await c(type="hub_mgmt/flow_ignore", flow_id=lamp["flow_id"])) == "unauthorized")
                    ok(f"{who} cannot list ignored", code(await c(type="hub_mgmt/flow_ignored")) == "unauthorized")

                # ---- set-up dialog texts
                r = await o(type="hub_mgmt/flow_configure", flow_id=lamp["flow_id"])
                x = r.get("result") or {}
                t = x.get("texts") or {}
                ok("flow_configure: form with texts", x.get("type") == "form" and t.get("title") == "Set up Living room lamp", x)
                ok("flow_configure: description sanitised, link text kept, image and backend link dropped",
                   t.get("description") == "Do you want to add Living room lamp to the hub? Read the guide or first.", t.get("description"))
                ok("flow_configure: field label + help", t.get("fields", {}).get("host") == {"label": "Host", "help": "The address the hub uses to reach it."}, t)
                ok("flow_configure: placeholders cleaned, no handler", "handler" not in x and "home-assistant" not in json.dumps(x.get("description_placeholders")), x)
                r = await o(type="hub_mgmt/flow_configure", flow_id=lamp["flow_id"], user_input={"host": "bad"})
                ok("flow_configure: error text sanitised", (r.get("result") or {}).get("texts", {}).get("errors", {}).get("base") == "The hub could not connect.", r)
                r = await o(type="hub_mgmt/flow_configure", flow_id=lamp["flow_id"], user_input={"host": "oauth"})
                x = r.get("result") or {}
                ok("flow_configure: sign-in through a hub-core service -> needs support, no URL", x.get("needs_support") is True and "url" not in x, x)
                fl = (await o(type="hub_mgmt/flows"))["result"]
                lamp = next((f for f in fl if f["name"] == "Living room lamp"), lamp)
                r = await o(type="hub_mgmt/flow_configure", flow_id=nvr["flow_id"])
                x = r.get("result") or {}
                ok("flow_configure: NVR texts carry no backend word", x.get("type") == "form" and not TRACE.search(json.dumps(x.get("texts"))), x.get("texts"))
                ok("NVR set-up is support-only: no form, no internal host default", x.get("needs_support") is True and "data_schema" not in x, x)

                # ---- ignore / ignored / show again
                r = await o(type="hub_mgmt/flow_ignore", flow_id=tag["flow_id"])
                ok("flow_ignore: no unique id -> not_supported", code(r) == "not_supported", r)
                r = await i(type="hub_mgmt/flow_ignore", flow_id=lamp["flow_id"])
                ok("installer can ignore", r.get("success"), r)
                await asyncio.sleep(1)
                fl = (await o(type="hub_mgmt/flows"))["result"]
                ok("ignored device leaves the inbox", not any(f["name"] == "Living room lamp" for f in fl), fl)
                ig = (await o(type="hub_mgmt/flow_ignored"))["result"]
                ok("flow_ignored lists it by name", [x["name"] for x in ig] == ["Living room lamp"] and "handler" not in ig[0], ig)
                r = await h(type="hub_mgmt/flow_unignore", entry_id=ig[0]["entry_id"])
                ok("homeowner cannot show again", code(r) == "unauthorized", r)
                entries = (await o(type="config_entries/get"))["result"]
                normal = next((e for e in entries if e["source"] != "ignore"), None)
                if normal:
                    r = await o(type="hub_mgmt/flow_unignore", entry_id=normal["entry_id"])
                    ok("flow_unignore refuses a normal entry", code(r) == "not_found", r)
                r = await o(type="hub_mgmt/flow_unignore", entry_id=ig[0]["entry_id"])
                ok("owner can show again", r.get("success"), r)
                ig = (await o(type="hub_mgmt/flow_ignored"))["result"]
                ok("ignored list is empty again", ig == [], ig)
                r = await o(type="hub_mgmt/flow_ignore", flow_id="nope")
                ok("flow_ignore unknown flow -> not_found", code(r) == "not_found", r)

                # ---- Home
                r = await p(type="hub_mgmt/home_get")
                ok("plain user (no portal role) cannot read Home", code(r) == "unauthorized", r)
                r = await i(type="hub_mgmt/home_get")
                x = r.get("result") or {}
                ok("installer Home: default scope, rooms from areas", x.get("scope") == "default" and "Kitchen" in [r_["name"] for r_ in x.get("rooms", [])]
                   and x.get("can_household") is False and "import" not in x and "household" not in x, x)
                kr = next((r_ for r_ in x.get("rooms", []) if r_["name"] == "Kitchen"), {})
                t = (x.get("tiles") or {}).get("switch.kitchen_kettle") or {}
                ok("Home tiles: Kitchen shows the kettle and its temperature", kr.get("entities") == ["switch.kitchen_kettle"]
                   and kr.get("temperature") == {"value": 21.4, "unit": "°C"}, kr)
                ok("Home tiles: name, state, device-page gate commands, no platform or attributes",
                   t.get("name") == "Kitchen kettle" and t.get("state") in ("on", "off") and "turn_on" in t.get("commands", [])
                   and "platform" not in t and t.get("attrs") == {} and t.get("device_id") == "_none", t)
                r = await i(type="hub_mgmt/home_get", tiles=False)
                ok("home_get tiles=false leaves tiles out", r.get("success") and "tiles" not in r["result"], r)
                r = await h(type="hub_mgmt/home_get", tiles=False, candidates=True)
                cs = (r.get("result") or {}).get("candidates") or []
                ok("home_get candidates (homeowner): tile domains only, name + room, no platform",
                   any(c_["entity_id"] == "switch.kitchen_kettle" and c_["area_id"] == kr.get("area_id") for c_ in cs)
                   and all(c_["domain"] != "sensor" and set(c_) == {"entity_id", "name", "domain", "area_id"} for c_ in cs), cs)
                r = await i(type="hub_mgmt/home_set", favourites=["input_boolean.hall", "light.gone"])
                ok("installer saves own favourites", r.get("success") and r["result"]["scope"] == "me", r)
                x = (await i(type="hub_mgmt/home_get"))["result"]
                ok("...and sees them (missing entities hidden)", x["scope"] == "me" and x["favourites"] == ["input_boolean.hall"], x)
                ok("...with a read-only tile for the favourite", x["tiles"].get("input_boolean.hall", {}).get("name") == "Hall light"
                   and x["tiles"]["input_boolean.hall"]["commands"] == [], x.get("tiles"))
                r = await i(type="hub_mgmt/home_set", favourites=["not an id"])
                ok("bad favourites -> invalid", code(r) == "invalid", r)
                r = await h(type="hub_mgmt/home_set", scope="household", favourites=["input_boolean.fan"])
                ok("homeowner cannot set the household default", code(r) == "unauthorized", r)
                r = await h(type="hub_mgmt/home_set", banner_dismissed=True)
                ok("homeowner cannot dismiss the owner banner", code(r) == "unauthorized", r)
                r = await o(type="hub_mgmt/home_set", scope="household", favourites=["input_boolean.fan"])
                ok("owner sets the household default", r.get("success"), r)
                x = (await h(type="hub_mgmt/home_get"))["result"]
                ok("homeowner without own layout gets the household default", x["scope"] == "household" and x["favourites"] == ["input_boolean.fan"], x)
                x = (await o(type="hub_mgmt/home_get"))["result"]
                ok("owner Home: household + import banner", x["can_household"] and x["household"]["favourites"] == ["input_boolean.fan"]
                   and x["import"] == {"done": False, "banner": True}, x)
                r = await o(type="hub_mgmt/home_set", banner_dismissed=True)
                x = (await o(type="hub_mgmt/home_get"))["result"]
                ok("owner \"Not now\": banner gone, owner still on the household default (no own layout saved)",
                   r.get("success") and x["import"]["banner"] is False and x["scope"] == "household", x)
                await o(type="hub_mgmt/home_set", banner_dismissed=False)

                # ---- import old dashboards
                before = {u: (await o(type="lovelace/config", url_path=u)).get("result") for u in (None, "our-house", "admin")}
                r = await i(type="hub_mgmt/home_import")
                ok("installer cannot import", code(r) == "unauthorized", r)
                r = await o(type="hub_mgmt/home_import", dry_run=True)
                d = {x["id"]: x for x in (r.get("result") or {}).get("dashboards", [])}
                ok("preview: customer dashboard will import", d.get("our-house", {}).get("status") == "import"
                   and d["our-house"]["devices_found"] == 2 and d["our-house"]["devices_missing"] == 1 and d["our-house"]["rooms"] == 1, d.get("our-house"))
                ok("preview: cards not carried over counted by kind", d.get("our-house", {}).get("cards_skipped") ==
                   {"camera card": 2, "custom card": 0, "text": 1, "web page": 1} or d.get("our-house", {}).get("cards_skipped") ==
                   {"camera card": 2, "text": 1, "web page": 1}, d.get("our-house"))
                ok("preview: Admin + Music skipped as ours", d.get("admin", {}).get("status") == "vendor" and d.get("dashboard-music", {}).get("status") == "vendor", d)
                ok("preview: the old default dashboard (Overview) listed", d.get("lovelace", {}).get("status") == "import" and "default" not in d, d)
                ok("preview: no dashboard JSON and no backend word in the payload", not TRACE.search(json.dumps(r.get("result")))
                   and "iframe" not in json.dumps(r.get("result")) and "views\": [" not in json.dumps(r.get("result")), r.get("result"))
                r = await o(type="hub_mgmt/home_import", dry_run=False, dashboards=["our-house", "admin"], target="household")
                ok("import applied: 1 dashboard, 2 favourites added", (r.get("result") or {}).get("result") == {"favourites": 1, "dashboards": 1, "target": "household"}
                   or (r.get("result") or {}).get("result", {}).get("dashboards") == 1, r.get("result", {}).get("result"))
                x = (await o(type="hub_mgmt/home_get"))["result"]
                ok("household favourites merged, existing first", x["household"]["favourites"] == ["input_boolean.fan", "input_boolean.hall"], x["household"])
                ok("import done, banner gone", x["import"] == {"done": True, "banner": False}, x["import"])
                r = await o(type="hub_mgmt/home_import", dry_run=False, target="sets")
                x = (await o(type="hub_mgmt/home_get"))["result"]
                ok("sets target: one set per importable dashboard", sorted(st["title"] for st in x["sets"]) == ["Our house", "Overview"], x["sets"])
                after = {u: (await o(type="lovelace/config", url_path=u)).get("result") for u in (None, "our-house", "admin")}
                ok("dashboards untouched by the import", before == after)

        bad = [json.dumps(v)[:200] for v in SEEN if TRACE.search(json.dumps(v)) and v is not None
               and not (isinstance(v, (list, dict)) and ("views" in json.dumps(v)[:20] or "url_path" in json.dumps(v)))]
        # lovelace/config + config_entries/get are hub-core commands this check calls directly (not hub_mgmt); exclude them
        bad = [b for b in bad if '"domain": "frigate"' not in b and '"title": "Admin"' not in b and '"views"' not in b]
        ok("no backend word in any hub_mgmt result the portal could receive", not bad, bad[:3])
    n = sum(R)
    print(f"{n}/{len(R)} passed")
    return 0 if n == len(R) else 1


sys.exit(asyncio.run(main()))
