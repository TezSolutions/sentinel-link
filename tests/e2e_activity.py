#!/usr/bin/env python3
"""P2-B portal E2E (activity feed, entity history v2, notifications, health): python3 e2e_activity.py <host> <admin_user> [--seeded]
Everything the browser does goes through the portal relay on https (/portal/login + /portal/ws); fixtures are made on the hub
core (HUB_URL, loopback-only) with the admin's token.  Throwaway users 'e2ep2b*', one throwaway VIRTUAL template switch and one
persistent notification; all removed in finally.  Never touches a real device.

--seeded: the contract harness has also created two repair issues in-process before the run (issue registry has no public
create API): domain `homeassistant_alerts` / id `e2e_p2b_alert` (must be HIDDEN) and domain `e2e_p2b` / id `e2e_p2b_issue`
(must be shown as needs_attention), and the hub was started less than 24 h ago (a hub_started item must be there).
"""
import asyncio, hashlib, json, os, re, sys, uuid
from datetime import datetime, timedelta, timezone

import aiohttp

HOST, ADMIN = sys.argv[1], sys.argv[2]
SEEDED = "--seeded" in sys.argv[3:]
P = (os.environ.get("HA_UI_PASS") or re.search(r'^\s*export\s+HA_UI_PASS=(["\']?)(.*?)\1\s*$', open(os.path.expanduser("~/.bashrc")).read(), re.M).group(2))
B = f"https://{HOST}"; H = {"X-Requested-With": "portal", "Content-Type": "application/json"}
HUB = os.environ.get("HUB_URL") or "http://" + HOST + ":8123"
PW = "Tmp-" + uuid.uuid4().hex[:14] + "-Aa1"
NOTE_ID = "e2e_p2b_note_" + uuid.uuid4().hex[:6]
NOTE_MSG = ("Frigate needs attention. Read [the guide](https://www.home-assistant.io/integrations/frigate/) or open "
            "https://github.com/blakeblackshear/frigate-hass-integration . Home Assistant will retry.")
BACKEND = re.compile(r"home assistant|home-assistant\.io|frigate|hass", re.I)
ENGLISH = re.compile(r"\b(turned on|turned off|triggered by|was opened|was closed|started|stopped)\b", re.I)
res = []


def ck(name, ok, extra=""):
    res.append(bool(ok)); print(("PASS " if ok else "FAIL ") + name, ("" if ok else str(extra)[:300]))


def nid(raw):
    return "n" + hashlib.sha256(raw.encode()).hexdigest()[:16]


def rid(domain, issue):
    return "r" + hashlib.sha256(f"{domain}:{issue}".encode()).hexdigest()[:16]


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat()


async def hub_token(hs):
    hc = HUB + "/"
    r = await hs.post(HUB + "/auth/login_flow", json={"client_id": hc, "handler": ["homeassistant", None], "redirect_uri": hc + "?auth_callback=1"})
    fid = (await r.json())["flow_id"]
    r = await hs.post(f"{HUB}/auth/login_flow/{fid}", json={"username": ADMIN, "password": P, "client_id": hc}); j = await r.json()
    r = await hs.post(HUB + "/auth/token", data={"grant_type": "authorization_code", "code": j["result"], "client_id": hc})
    return {"Authorization": "Bearer " + (await r.json())["access_token"]}


async def main():
    made, entry_id, eid = [], None, None
    scanned = []          # (label, response) of every non-vendor answer, scanned for backend words at the end
    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as adm, aiohttp.ClientSession() as hs:
        async def call(s, **m):
            r = await s.post(B + "/portal/ws", json=m, headers=H, ssl=False); return r.status, await r.json()

        async def A(**m):
            return (await call(adm, **m))[1]

        r = await adm.post(B + "/portal/login", json={"username": ADMIN, "password": P}, headers=H, ssl=False)
        ck("admin signs in", r.status == 200, r.status)
        role = (await A(type="hub_mgmt/whoami"))["result"]["role"]
        vendor = role == "superadmin"
        hh = await hub_token(hs)
        try:
            # ---- fixtures: a virtual switch and a notification with a link and a backend name
            r = await hs.post(HUB + "/api/config/config_entries/flow", headers=hh, json={"handler": "template"}); fl = (await r.json())["flow_id"]
            await hs.post(f"{HUB}/api/config/config_entries/flow/{fl}", headers=hh, json={"next_step_id": "switch"})
            r = await hs.post(f"{HUB}/api/config/config_entries/flow/{fl}", headers=hh, json={"name": "E2E P2B Switch", "turn_on": [], "turn_off": []})
            fx = await r.json(); entry_id = (fx.get("result") or {}).get("entry_id") if isinstance(fx.get("result"), dict) else None
            ck("fixture: virtual switch created", fx.get("type") == "create_entry", fx)
            await asyncio.sleep(2)
            r = await hs.get(HUB + "/api/states", headers=hh)
            # the new entity, not a left-over "unavailable" one from an earlier, interrupted run (its id gets a _2 suffix then)
            cands = [s for s in await r.json() if s["entity_id"].startswith("switch.e2e_p2b_switch") and s["state"] != "unavailable"]
            eid = max(cands, key=lambda s: s["last_changed"])["entity_id"] if cands else None
            ck("fixture: switch entity present", eid, eid)
            t0 = datetime.now(timezone.utc) - timedelta(seconds=0.5)   # after the switch's first state: only our toggles are in [t0, now]
            for cmd in ("turn_on", "turn_off"):
                d = await A(type="hub_mgmt/entity_control", entity_id=eid, command=cmd); ck(f"switch {cmd}", d.get("ok"), d)
                await asyncio.sleep(1.2)
            r = await hs.post(HUB + "/api/services/persistent_notification/create", headers=hh,
                              json={"notification_id": NOTE_ID, "title": "Frigate", "message": NOTE_MSG})
            ck("fixture: notification created", r.status == 200, r.status)
            await asyncio.sleep(3)   # the recorder commits about once a second

            # ---- activity (admin)
            d = await A(type="hub_mgmt/activity", start=iso(t0 - timedelta(hours=1)), limit=200); ck("activity ok", d.get("ok"), d.get("error"))
            act = d.get("result") or {}; scanned.append(("activity", act))
            mine = [i for i in act.get("items", []) if i["subject"]["id"] == eid]
            ck("activity shows the switch going on and off as keys", [i["key"] for i in mine][:2] == ["turned_off", "turned_on"], mine)
            ck("switch items: kind switch, actor is the signed-in person",
               mine and all(i["kind"] == "switch" and i["actor"] and i["actor"]["type"] == "person" for i in mine[:2]), mine[:2])
            ck("item shape is keys and args only", all(set(i) == {"ts", "kind", "key", "args", "subject", "actor"} for i in act.get("items", [])),
               act.get("items", [])[:1])
            ck("no hub English sentences in the feed", not ENGLISH.search(json.dumps(act)), ENGLISH.search(json.dumps(act)))
            ck("plumbing domains are not in the feed", not any(i["subject"]["id"] and str(i["subject"]["id"]).split(".")[0] in
                                                           ("sun", "zone", "update", "persistent_notification", "hub_mgmt", "sentinel_link") for i in act.get("items", [])))
            ck("newest first", [i["ts"] for i in act.get("items", [])] == sorted((i["ts"] for i in act.get("items", [])), reverse=True))
            if SEEDED:
                hub = [i for i in act.get("items", []) if i["kind"] == "hub"]
                d2 = await A(type="hub_mgmt/activity", start=iso(datetime.now(timezone.utc) - timedelta(hours=24)), kinds=["hub"])
                hub = (d2.get("result") or {}).get("items", []); scanned.append(("activity hub", d2))
                ck("hub start is reported as hub_started (seeded run)", any(i["key"] == "hub_started" and i["subject"]["name"] is None for i in hub), hub)
            # filters
            d = await A(type="hub_mgmt/activity", start=iso(t0), entity_ids=[eid]); f = (d.get("result") or {}).get("items", [])
            ck("entity filter", d.get("ok") and f and all(i["subject"]["id"] == eid for i in f), d)
            d = await A(type="hub_mgmt/activity", start=iso(t0), kinds=["lock"]); ck("kinds filter", d.get("ok") and all(i["kind"] == "lock" for i in d["result"]["items"]), d)
            d = await A(type="hub_mgmt/activity", start=iso(t0), kinds=["bogus"]); ck("unknown kind refused", not d.get("ok"), d)
            d = await A(type="hub_mgmt/activity", start=iso(t0), limit=500); ck("limit over 200 refused", not d.get("ok"), d)
            d = await A(type="hub_mgmt/activity", start="yesterday"); ck("bad start refused", not d.get("ok"), d)
            d = await A(type="hub_mgmt/activity", start=iso(t0), cursor="garbage"); ck("bad cursor refused", not d.get("ok"), d)
            us = (await A(type="hub_mgmt/users_list"))["result"]["users"]
            me = next((u["id"] for u in us if u["username"] == ADMIN), None)
            if me:
                d = await A(type="hub_mgmt/activity", start=iso(t0), user_id=me)
                ck("person filter", d.get("ok") and any(i["subject"]["id"] == eid for i in d["result"]["items"])
                   and all(i["actor"]["id"] == me for i in d["result"]["items"]), d)
                d = await A(type="hub_mgmt/activity", start=iso(t0), user_id="nobody"); ck("person filter: nobody", d.get("ok") and d["result"]["items"] == [], d)
            # paging: Load earlier, then poll for newer
            d1 = (await A(type="hub_mgmt/activity", start=iso(t0), entity_ids=[eid], limit=1))["result"]
            d2 = (await A(type="hub_mgmt/activity", start=iso(t0), entity_ids=[eid], limit=1, cursor=d1["cursor"]))["result"]
            ck("Load earlier returns the previous item", d1["items"] and d2["items"] and d1["items"][0]["key"] == "turned_off" and d2["items"][0]["key"] == "turned_on"
               and d1["more"], (d1, d2))
            d = await A(type="hub_mgmt/entity_control", entity_id=eid, command="turn_on")
            for _ in range(8):                  # the hub writes its history every 5 seconds
                await asyncio.sleep(2)
                d3 = (await A(type="hub_mgmt/activity", start=iso(t0), entity_ids=[eid], cursor=d2["cursor"], direction="newer"))["result"]
                if d3["items"]:
                    break
            ck("poll for newer returns only the new change", [i["key"] for i in d3["items"]] == ["turned_on"], d3)
            d4 = (await A(type="hub_mgmt/activity", start=iso(t0), entity_ids=[eid], cursor=d3["cursor"], direction="newer"))["result"]
            ck("poll again: nothing new", d4["items"] == [] and not d4["more"], d4)
            d5 = (await A(type="hub_mgmt/activity", start=iso(t0), entity_ids=[eid], cursor=d4["cursor"]))["result"]
            ck("Load earlier still works from the polled cursor", d5["items"] == [], d5)   # nothing older than the first item
            await A(type="hub_mgmt/entity_control", entity_id=eid, command="turn_off")

            # ---- entity history: old shape unchanged, new shapes
            d = await A(type="hub_mgmt/entity_history", entity_id=eid, hours=24)
            ck("entity_history old call shape: exactly kind/points/hours", d.get("ok") and list(d["result"]) == ["kind", "points", "hours"] and d["result"]["hours"] == 24, d)
            ck("entity_history old shape still has the changes", d.get("ok") and d["result"]["kind"] == "state" and len(d["result"]["points"]) >= 2, d)
            d = await A(type="hub_mgmt/entity_history", entity_ids=[eid], start=iso(t0 - timedelta(minutes=5)), minimal=True)
            ck("entity_history entity_ids + start + minimal", d.get("ok") and eid in d["result"]["series"] and set(d["result"]) == {"series", "start", "end"}, d)
            d = await A(type="hub_mgmt/entity_history", entity_ids=[eid] * 2 + ["a.b", "c.d", "e.f"]); ck("entity_history: at most 4 entities", not d.get("ok"), d)
            d = await A(type="hub_mgmt/entity_history", entity_id=eid, entity_ids=[eid]); ck("entity_history: entity_id and entity_ids together refused", not d.get("ok"), d)

            # ---- notifications (admin)
            d = await A(type="hub_mgmt/notifications", count_only=True); ck("notifications count_only", d.get("ok") and set(d["result"]) == {"unread"}, d)
            d = await A(type="hub_mgmt/notifications"); ck("notifications ok", d.get("ok"), d.get("error"))
            if not vendor:
                scanned.append(("notifications", d))
            items = (d.get("result") or {}).get("items", [])
            note = next((i for i in items if i["id"] == nid(NOTE_ID)), None)
            ck("our notification is listed under an opaque id", note is not None, [i["id"] for i in items])
            if note:
                ck("notification mapped to other/component_message", note["type"] == "other" and note["key"] == "component_message", note)
                ck("notification text has no link or URL", not re.search(r"https?://|www\.|\]\(", note["args"]["text"]), note)
                ck("notification text has no backend names", not BACKEND.search(note["args"]["text"]) and "AINVR" in note["args"]["text"], note)
                ck("raw text only for the vendor", ("raw" in note) == vendor, note)
                ck("notification fields", {"id", "type", "key", "args", "target", "ts", "read"} <= set(note), note)
            d = await A(type="hub_mgmt/notifications"); n2 = next((i for i in d["result"]["items"] if i["id"] == nid(NOTE_ID)), {})
            ck("listed notification is read for this user", n2.get("read") is True, n2)
            d = await A(type="hub_mgmt/notification_dismiss", notification_id="nope"); ck("dismiss unknown -> not_found", not d.get("ok") and d["error"]["code"] == "not_found", d)
            d = await A(type="hub_mgmt/notification_dismiss"); ck("dismiss needs an id or all", not d.get("ok"), d)

            # ---- health (admin)
            d = await A(type="hub_mgmt/health"); ck("health ok", d.get("ok"), d.get("error"))
            h = d.get("result") or {}; scanned.append(("health", h))
            ck("health shape", set(h) == {"repairs", "recorder", "integrations_failed", "updates_pending"}, h)
            ck("recorder ok with a size and an oldest time", h.get("recorder", {}).get("ok") is True and (h["recorder"].get("db_bytes") or 0) > 0
               and h["recorder"].get("oldest"), h.get("recorder"))
            ck("repairs carry keys, not text or links", all(set(x) == {"id", "severity", "key", "args", "component"} for x in h.get("repairs", []))
               and "http" not in json.dumps(h.get("repairs")), h.get("repairs"))
            ck("updates_pending is a count", isinstance(h.get("updates_pending"), int))
            if SEEDED:
                ids = {x["id"]: x for x in h.get("repairs", [])}
                ck("homeassistant_alerts repair is hidden (seeded run)", rid("homeassistant_alerts", "e2e_p2b_alert") not in ids, list(ids))
                shown = ids.get(rid("e2e_p2b", "e2e_p2b_issue"))
                ck("other repair is shown as needs_attention (seeded run)", shown and shown["key"] == "needs_attention" and shown["component"] == "E2E P2B", shown)

            # ---- roles
            roles, uids = {}, {}
            for rl in ("homeowner", "installer"):
                u = f"e2ep2b{rl[:4]}"
                d = await A(type="hub_mgmt/user_create", name="E2E " + rl, username=u, password=PW, role=rl)
                ck(f"create throwaway {rl}", d.get("ok"), d.get("error"))
                us = (await A(type="hub_mgmt/users_list"))["result"]["users"]
                uid = next((x["id"] for x in us if x["username"] == u), None)
                if uid:
                    made.append(uid)
                roles[rl], uids[rl] = u, uid
            for rl, u in roles.items():
                async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as s:
                    r = await s.post(B + "/portal/login", json={"username": u, "password": PW}, headers=H, ssl=False)
                    if r.status == 429:
                        await asyncio.sleep(70); r = await s.post(B + "/portal/login", json={"username": u, "password": PW}, headers=H, ssl=False)
                    ck(f"{rl} signs in", r.status == 200, r.status)
                    st, d = await call(s, type="hub_mgmt/activity", start=iso(t0)); scanned.append((f"{rl} activity", d))
                    ck(f"{rl}: activity allowed", d.get("ok") and any(i["subject"]["id"] == eid for i in d["result"]["items"]), d)
                    st, d = await call(s, type="hub_mgmt/activity", start=iso(t0), kinds=["sign_in"]); scanned.append((f"{rl} sign-ins", d))
                    si = (d.get("result") or {}).get("items", [])
                    ck(f"{rl}: sees its own sign-in and no one else's", d.get("ok") and si and all(i["subject"]["id"] == uids[rl] for i in si), d)
                    st, d = await call(s, type="hub_mgmt/entity_history", entity_ids=[eid], minimal=True); ck(f"{rl}: entity_history v2 allowed", d.get("ok"), d)
                    for c, extra in (("notifications", {}), ("notifications", {"count_only": True}), ("health", {}),
                                     ("notification_dismiss", {"notification_id": nid(NOTE_ID)}), ("notification_dismiss", {"all": True})):
                        st, d = await call(s, type="hub_mgmt/" + c, **extra); scanned.append((f"{rl} {c}", d))
                        ck(f"{rl}: {c} {extra or ''} -> unauthorized", not d.get("ok") and d.get("error", {}).get("code") == "unauthorized", d)
                    await asyncio.sleep(2)
            d = await A(type="hub_mgmt/notifications"); ck("notification survived the forbidden dismiss attempts", any(i["id"] == nid(NOTE_ID) for i in d["result"]["items"]))
            d = await A(type="hub_mgmt/notification_dismiss", notification_id=nid(NOTE_ID)); ck("admin dismisses the notification", d.get("ok") and d["result"]["dismissed"] == 1, d)
            d = await A(type="hub_mgmt/notifications"); ck("dismissed notification is gone", not any(i["id"] == nid(NOTE_ID) for i in d["result"]["items"]))

            # ---- backend words, every answer a non-vendor gets from the new commands
            bad = [(lbl, BACKEND.search(json.dumps(x)).group(0)) for lbl, x in scanned if BACKEND.search(json.dumps(x))]
            ck(f"no backend words in {len(scanned)} answers (home assistant, home-assistant.io, frigate, hass)", not bad, bad)
        finally:
            try:
                await hs.post(HUB + "/api/services/persistent_notification/dismiss", headers=hh, json={"notification_id": NOTE_ID})
            except Exception as e:  # noqa: BLE001
                print("cleanup notification failed", e)
            for uid in made:
                await A(type="hub_mgmt/user_remove", user_id=uid)
            if entry_id:
                r = await hs.delete(f"{HUB}/api/config/config_entries/entry/{entry_id}", headers=hh); print("cleanup virtual switch", r.status)
    print(f"{sum(res)}/{len(res)} passed")
    sys.exit(0 if all(res) else 1)


asyncio.run(main())
