#!/usr/bin/env python3
"""P2-D portal E2E (energy, people & places, calendar, to-do, media; TEZ-640): python3 e2e_p2d.py <host> <admin_user>

Everything goes through /portal/ws, as the portal pages do. Owner = the admin; member = a throwaway homeowner 'e2ep2dhome'.
Safe on a real node by design:
  - energy: read-only (the only save sent is one the hub must refuse); the owner's set-up is compared before and after
  - places: one throwaway place at a fixed test point far from any home (mid-Atlantic), removed in `finally`; no person is
    created (hub_mgmt has no person delete), person_save is only checked for refusals that stop before any write
  - calendar / to-do: one throwaway local calendar and local list made through integ_flow_start, removed with integ_remove
  - media: browse only; media_play is only checked for refusals, so no speaker or screen in the home ever plays anything
Every member answer is scanned for coordinates and backend words (plan TEZ-636 p2d-plan rev 1 §4 / §7).
"""
import asyncio, json, os, re, sys, uuid
from datetime import date, timedelta

import aiohttp

HOST, ADMIN = sys.argv[1], sys.argv[2]
P = (os.environ.get("HA_UI_PASS") or re.search(r'^\s*export\s+HA_UI_PASS=(["\']?)(.*?)\1\s*$', open(os.path.expanduser("~/.bashrc")).read(), re.M).group(2))
PW = "Tmp-" + uuid.uuid4().hex[:14] + "-Aa1"
TAG = uuid.uuid4().hex[:6]
B = f"https://{HOST}"
H = {"X-Requested-With": "portal", "Content-Type": "application/json"}
MEMBER = "e2ep2dhome"
TEST_PT = (0.02, -30.02)   # open ocean, far from any customer (plan §7 `customer`)
BANNED = ("Frigate", "Radio Browser", "Home Assistant", "sensor.", "zone.", "not_home", "latitude", "longitude", "media-source://")
R = []


def ok(n, c, x=""):
    R.append(bool(c)); print(("PASS " if c else "FAIL ") + n + (f"  [{str(x)[:300]}]" if x and not c else ""))


def jar():
    return aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True))


async def post(s, path, body=None):
    for _ in range(14):
        r = await s.post(B + path, json=body, headers=H, ssl=False)
        if r.status in (429, 503) and r.content_type != "application/json":      # the web server's own limits
            await asyncio.sleep(5); continue
        try:
            return r.status, await r.json()
        except Exception:  # noqa: BLE001
            return r.status, {}
    return r.status, {}


async def ws(s, **m):
    return (await post(s, "/portal/ws", m))[1]


def code(d):
    return (d.get("error") or {}).get("code") if isinstance(d.get("error"), dict) else d.get("error")


def clean(name, payload):
    txt = json.dumps(payload)
    hits = [w for w in BANNED if w in txt]
    ok(f"member answer clean: {name}", not hits, hits)


async def energy(adm, mem):
    o = await ws(adm, type="hub_mgmt/energy_prefs"); ok("energy_prefs owner", o.get("ok"), o)
    if not o.get("ok"):
        return
    before = o["result"].get("setup")
    ok("energy_prefs owner: meters are listed with names", all(m.get("name") for m in o["result"].get("meters", [])), o["result"].get("meters"))
    m = await ws(mem, type="hub_mgmt/energy_prefs"); ok("energy_prefs member", m.get("ok"), m)
    mr = m.get("result") or {}
    ok("energy_prefs member: no set-up sheet, no meter list", "setup" not in mr and "meters" not in mr, list(mr))
    clean("energy_prefs", mr)
    ok("energy_prefs_save member refused", code(await ws(mem, type="hub_mgmt/energy_prefs_save", setup={})) == "unauthorized")
    ok("energy_problems member refused", code(await ws(mem, type="hub_mgmt/energy_problems")) == "unauthorized")
    d = await ws(adm, type="hub_mgmt/energy_problems")
    ok("energy_problems owner", d.get("ok") and isinstance(d["result"].get("problems"), list), d)
    d = await ws(adm, type="hub_mgmt/energy_prefs_save", setup={"grid": {"import": "sun.sun"}})
    ok("energy_prefs_save refuses a non-meter (nothing written)", code(d) == "invalid", d)
    y = date.today() - timedelta(days=1)
    for period, n in (("day", 24), ("week", 7), ("month", None), ("year", 12)):
        d = await ws(mem, type="hub_mgmt/energy_usage", period=period, start=y.isoformat())
        if not ok(f"energy_usage {period} member", d.get("ok"), d):
            continue
        u = d["result"]; clean(f"energy_usage {period}", u)
        if n is not None:
            ok(f"energy_usage {period}: {n} buckets", len(u["buckets"]) == n, len(u["buckets"]))
        else:
            nd = (date.fromisoformat(u["end"]) - date.fromisoformat(u["start"])).days
            ok("energy_usage month: one bucket per day", len(u["buckets"]) == nd, (len(u["buckets"]), nd))
        ok(f"energy_usage {period}: bucket totals are numbers", all(isinstance(b.get("used"), (int, float)) for b in u["buckets"]))
    a = await ws(adm, type="hub_mgmt/energy_usage", period="day", start=y.isoformat())
    b = await ws(mem, type="hub_mgmt/energy_usage", period="day", start=y.isoformat())
    ok("energy_usage owner and member see the same totals", a.get("ok") and b.get("ok") and a["result"]["totals"] == b["result"]["totals"])
    ok("energy_usage invalid date refused", code(await ws(mem, type="hub_mgmt/energy_usage", period="day", start="2026-13-40")) == "invalid")
    o = await ws(adm, type="hub_mgmt/energy_prefs")
    ok("owner energy set-up unchanged after the run", o.get("ok") and o["result"].get("setup") == before)


async def places(adm, mem, made):
    m = await ws(mem, type="hub_mgmt/places"); ok("places member", m.get("ok"), m)
    if not m.get("ok"):
        return
    clean("places", m["result"])
    ok("places member: home has no name", all(p["name"] is None for p in m["result"]["places"] if p["home"]))
    ok("places member: presence is home/away/place/unknown only",
       all(p["where"] in ("home", "away", "place", "unknown") for p in m["result"]["people"]), m["result"]["people"])
    for cmd, extra in (("place_save", {"place": {"name": "X", "latitude": 0, "longitude": 0}}), ("place_delete", {"place_id": "zone.home"}),
                       ("person_save", {"name": "X"})):
        ok(f"{cmd} member refused", code(await ws(mem, type=f"hub_mgmt/{cmd}", **extra)) == "unauthorized")
    name = f"E2E P2D {TAG}"
    d = await ws(adm, type="hub_mgmt/place_save", place={"name": name, "latitude": TEST_PT[0], "longitude": TEST_PT[1], "radius": 80})
    ok("place_save owner (throwaway place)", d.get("ok"), d)
    if not d.get("ok"):
        return
    pid = d["result"]["id"]; made["place"] = pid
    d = await ws(adm, type="hub_mgmt/place_save", place_id=pid, place={"name": name, "latitude": TEST_PT[0], "longitude": TEST_PT[1], "radius": 120, "passive": True})
    ok("place_save owner update", d.get("ok"), d)
    o = await ws(adm, type="hub_mgmt/places")
    mine = next((p for p in o["result"]["places"] if p.get("name") == name), {}) if o.get("ok") else {}
    ok("places owner: place with coordinates, radius, passive, editable",
       mine.get("latitude") == TEST_PT[0] and mine.get("radius") == 120 and mine.get("passive") and mine.get("editable"), mine)
    m = await ws(mem, type="hub_mgmt/places")
    mm = next((p for p in m["result"]["places"] if p.get("name") == name), None) if m.get("ok") else None
    ok("places member: sees the place by name, no coordinates or id", mm is not None and not {"latitude", "longitude", "id"} & set(mm), mm)
    ok("place_save duplicate name refused", code(await ws(adm, type="hub_mgmt/place_save", place={"name": name.lower(), "latitude": 1, "longitude": 1})) == "duplicate")
    ok("place_save 'Home' refused", code(await ws(adm, type="hub_mgmt/place_save", place={"name": "Home", "latitude": 1, "longitude": 1})) == "invalid")
    ok("place_delete home refused", code(await ws(adm, type="hub_mgmt/place_delete", place_id="zone.home")) == "not_found")
    ok("person_save unknown tracker refused (nothing written)",
       code(await ws(adm, type="hub_mgmt/person_save", name=f"E2E P2D {TAG}", device_trackers=["sun.sun"])) == "invalid")
    d = await ws(adm, type="hub_mgmt/place_delete", place_id=pid); ok("place_delete owner", d.get("ok"), d)
    if d.get("ok"):
        made.pop("place", None)


async def add_entry(adm, domain, data, title):
    d = await ws(adm, type="hub_mgmt/integ_flow_start", domain=domain)
    if not d.get("ok"):
        return None, d
    r = d["result"]
    if r.get("type") == "form":
        d = await ws(adm, type="hub_mgmt/integ_flow_step", flow_id=r["flow_id"], user_input=data)
        if not d.get("ok"):
            return None, d
        r = d["result"]
    if r.get("type") != "create_entry":
        return None, r
    ov = await ws(adm, type="hub_mgmt/integ_overview")
    e = next((x for x in ov["result"]["entries"] if x["domain"] == domain and x["title"] == title), None) if ov.get("ok") else None
    return (e or {}).get("id"), r


async def find(s, cmd, key, name, tries=10):
    for _ in range(tries):
        d = await ws(s, type=f"hub_mgmt/{cmd}")
        x = next((c for c in (d.get("result") or {}).get(key, []) if c["name"] == name), None)
        if x:
            return x
        await asyncio.sleep(1)
    return None


async def agenda(adm, mem, made):
    o = await ws(adm, type="hub_mgmt/calendars"); m = await ws(mem, type="hub_mgmt/calendars")
    ok("calendars: owner may create, member may not", o.get("ok") and m.get("ok") and o["result"]["can_add"] is True
       and m["result"]["can_add"] is False and o["result"]["add_domain"] == "local_calendar", (o, m))
    ok("member cannot start the calendar set-up", code(await ws(mem, type="hub_mgmt/integ_flow_start", domain="local_calendar")) == "unauthorized")
    cname = f"E2E P2D {TAG}"
    eid, r = await add_entry(adm, "local_calendar", {"calendar_name": cname}, cname)
    ok("create a calendar through integ_flow_start", eid, r)
    if eid:
        made["cal_entry"] = eid
    cal = await find(mem, "calendars", "calendars", cname)
    ok("member sees the new calendar, writable", cal and cal["can_create"] and cal["can_update"] and cal["can_delete"], cal)
    if cal:
        ce = cal["entity_id"]; tmr = date.today() + timedelta(days=1)
        d1 = await ws(mem, type="hub_mgmt/calendar_event_save", entity_id=ce, event={"summary": "E2E dentist", "start": f"{tmr}T10:00:00", "end": f"{tmr}T11:00:00"})
        d2 = await ws(mem, type="hub_mgmt/calendar_event_save", entity_id=ce, event={"summary": "E2E holiday", "start": tmr.isoformat(), "all_day": True})
        ok("calendar_event_save member (timed + all day)", d1.get("ok") and d2.get("ok"), (d1, d2))
        rng = {"start": f"{date.today()}T00:00:00", "end": f"{date.today() + timedelta(days=7)}T00:00:00"}
        d = await ws(mem, type="hub_mgmt/calendar_events", **rng)
        ev = [e for e in (d.get("result") or {}).get("events", []) if e["summary"].startswith("E2E ")]
        clean("calendar_events", [{k: v for k, v in e.items() if k != "calendar"} for e in ev])
        ok("calendar_events: both events, all day first", [e["summary"] for e in ev] == ["E2E holiday", "E2E dentist"], ev)
        dent = next((e for e in ev if e["summary"] == "E2E dentist"), None)
        if dent:
            d = await ws(mem, type="hub_mgmt/calendar_event_save", entity_id=ce, uid=dent["uid"],
                         event={"summary": "E2E dentist moved", "start": f"{tmr}T15:00:00", "end": f"{tmr}T16:00:00"})
            ok("calendar_event_save update", d.get("ok"), d)
            ok("calendar_event_delete", (await ws(mem, type="hub_mgmt/calendar_event_delete", entity_id=ce, uid=dent["uid"])).get("ok"))
            d = await ws(mem, type="hub_mgmt/calendar_events", **rng)
            ok("calendar_events after delete", [e["summary"] for e in d["result"]["events"] if e["summary"].startswith("E2E ")] == ["E2E holiday"])
        ok("calendar_event_save end before start refused", code(await ws(mem, type="hub_mgmt/calendar_event_save", entity_id=ce,
           event={"summary": "x", "start": f"{tmr}T10:00:00", "end": f"{tmr}T09:00:00"})) == "invalid")
    ok("calendar_event_save non-calendar refused", code(await ws(mem, type="hub_mgmt/calendar_event_save", entity_id="sun.sun",
       event={"summary": "x", "start": f"{date.today()}T10:00:00"})) == "not_found")
    ok("calendar_events range over 62 days refused", code(await ws(mem, type="hub_mgmt/calendar_events", start="2026-01-01T00:00:00", end="2026-06-01T00:00:00")) == "invalid")

    o = await ws(adm, type="hub_mgmt/todo_lists")
    ok("todo_lists: owner may create a list", o.get("ok") and o["result"]["can_add"] is True and o["result"]["add_domain"] == "local_todo", o)
    lname = f"E2E P2D {TAG}"
    lid, r = await add_entry(adm, "local_todo", {"todo_list_name": lname}, lname)
    ok("create a list through integ_flow_start", lid, r)
    if lid:
        made["todo_entry"] = lid
    lst = await find(mem, "todo_lists", "lists", lname)
    ok("member sees the new list with all features", lst and all(lst[k] for k in ("can_create", "can_update", "can_delete", "can_move")), lst)
    if lst:
        te = lst["entity_id"]
        for s in ("Milk", "Bread", "Eggs"):
            await ws(mem, type="hub_mgmt/todo_item_save", entity_id=te, item={"summary": s})
        items = (await ws(mem, type="hub_mgmt/todo_items", entity_id=te)).get("result", {}).get("items", [])
        ok("todo_item_save add x3", [i["summary"] for i in items] == ["Milk", "Bread", "Eggs"], items)
        uid = {i["summary"]: i["uid"] for i in items}
        if len(uid) == 3:
            await ws(mem, type="hub_mgmt/todo_item_save", entity_id=te, uid=uid["Bread"], item={"done": True})
            await ws(mem, type="hub_mgmt/todo_item_save", entity_id=te, uid=uid["Milk"], item={"summary": "Oat milk"})
            await ws(mem, type="hub_mgmt/todo_item_move", entity_id=te, uid=uid["Eggs"], previous_uid=None)
            items = (await ws(mem, type="hub_mgmt/todo_items", entity_id=te))["result"]["items"]
            ok("todo tick off, rename, move to top", [(i["summary"], i["done"]) for i in items] == [("Eggs", False), ("Oat milk", False), ("Bread", True)], items)
            clean("todo_items", items)
            d = await ws(mem, type="hub_mgmt/todo_item_delete", entity_id=te, uids=[uid["Bread"]])
            ok("todo_item_delete (remove completed)", d.get("ok") and d["result"]["removed"] == 1, d)
        lst = await find(mem, "todo_lists", "lists", lname)
        ok("todo_lists: open count", lst and lst["open"] == 2, lst)
        ok("todo_item_move unknown item refused", code(await ws(mem, type="hub_mgmt/todo_item_move", entity_id=te, uid="nope")) == "not_found")
        ok("todo_item_save empty refused", code(await ws(mem, type="hub_mgmt/todo_item_save", entity_id=te, item={"summary": "  "})) == "invalid")


async def media(adm, mem):
    d = await ws(mem, type="hub_mgmt/media_browse"); ok("media_browse member root", d.get("ok"), d)
    if not d.get("ok"):
        return
    r = d["result"]; clean("media_browse root", r)
    ok("media_browse root: local files only", all(str(i.get("path", "")).startswith("local") for i in r["items"]), [i.get("path") for i in r["items"]])
    ok("media_browse: players are speakers/screens with names", all(p.get("name") for p in r["players"]), r["players"])
    folder = next((i for i in r["items"] if i.get("kind") == "folder"), None)
    if folder:
        d = await ws(mem, type="hub_mgmt/media_browse", path=folder["path"])
        ok("media_browse a local folder", d.get("ok") and d["result"]["crumbs"][-1]["path"] == folder["path"], d)
    for bad in ("frigate", "frigate/clips", "media-source://frigate", "radio_browser", "p2d_clips", "p2d_radio", "tts", "local/../etc", "/media"):
        ok(f"media_browse refuses {bad!r}", code(await ws(mem, type="hub_mgmt/media_browse", path=bad)) == "forbidden")
    pl = (r["players"] or [{}])[0].get("entity_id") or "media_player.none"
    ok("media_play refuses another source", code(await ws(mem, type="hub_mgmt/media_play", path="frigate/clips/x.mp4", player=pl)) == "forbidden")
    ok("media_play refuses a non-player", code(await ws(mem, type="hub_mgmt/media_play", path="local/x.mp3", player="sun.sun")) == "invalid")
    if r["players"]:
        ok("media_play refuses a missing file", code(await ws(mem, type="hub_mgmt/media_play", path=f"local/e2e-{TAG}.mp3", player=pl)) == "not_found")


async def maps_setting(adm, mem):
    """Read-only on a real node: the owner's "Show maps" choice is never changed here."""
    d = await ws(adm, type="hub_mgmt/system_info")
    ok("system_info has show_maps (bool)", d.get("ok") and isinstance(d["result"]["settings"].get("show_maps"), bool), d)
    ok("show_maps: member refused", code(await ws(mem, type="hub_mgmt/system_settings_save", values={"show_maps": True})) == "unauthorized")
    ok("show_maps: non-bool refused", code(await ws(adm, type="hub_mgmt/system_settings_save", values={"show_maps": "yes"})) == "invalid")


async def main():
    made = {}
    try:
        async with jar() as adm:
            st, me = await post(adm, "/portal/login", {"username": ADMIN, "password": P}); ok("admin login", st == 200, (st, me))
            d = await ws(adm, type="hub_mgmt/whoami")
            ok("hub_mgmt answers (0.16.0 or later)", d.get("ok"), d)
            d = await ws(adm, type="hub_mgmt/users_list")
            for u in d["result"]["users"]:
                if (u.get("username") or "").startswith("e2ep2d"):
                    await ws(adm, type="hub_mgmt/user_remove", user_id=u["id"])
            d = await ws(adm, type="hub_mgmt/user_create", name="E2E P2D member", username=MEMBER, password=PW, role="homeowner")
            ok(f"create {MEMBER}", d.get("ok"), d)
            async with jar() as mem:
                st, me = await post(mem, "/portal/login", {"username": MEMBER, "password": PW}); ok("member login", st == 200, (st, me))
                d = await ws(mem, type="hub_mgmt/whoami")
                ok("member is homeowner with entities, without system", d.get("ok") and "entities" in d["result"]["caps"]
                   and "system" not in d["result"]["caps"], d)
                for name, fn in (("energy", energy(adm, mem)), ("places", places(adm, mem, made)), ("agenda", agenda(adm, mem, made)),
                                 ("media", media(adm, mem)), ("maps_setting", maps_setting(adm, mem))):
                    try:
                        await fn
                    except Exception as e:  # noqa: BLE001
                        ok(f"{name}: no exception", False, repr(e))
    finally:
        async with jar() as adm:
            await post(adm, "/portal/login", {"username": ADMIN, "password": P})
            if made.get("place"):
                d = await ws(adm, type="hub_mgmt/place_delete", place_id=made["place"]); print("cleanup place", d.get("ok"))
            for k in ("cal_entry", "todo_entry"):
                if made.get(k):
                    d = await ws(adm, type="hub_mgmt/integ_remove", entry_id=made[k]); ok(f"cleanup: {k} removed", d.get("ok"), d)
            d = await ws(adm, type="hub_mgmt/users_list")
            for u in (d.get("result") or {}).get("users", []):
                if (u.get("username") or "").startswith("e2ep2d"):
                    d2 = await ws(adm, type="hub_mgmt/user_remove", user_id=u["id"]); print("cleanup", u.get("username"), d2.get("ok"))
            await post(adm, "/portal/logout")
    print(f"\n{sum(R)}/{len(R)} passed")
    sys.exit(0 if all(R) else 1)

asyncio.run(main())
