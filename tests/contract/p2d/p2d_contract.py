#!/usr/bin/env python3
"""TEZ-640 P2-D contract run: hub_mgmt 0.15.0 against a real HA release (plan TEZ-636 p2d-plan rev 1 §9 step 1).

Runs against a throwaway HA (run_contract.sh starts it on 127.0.0.1:18640 with configuration.yaml from this folder).
Owner = HA administrator (`admin`, caps incl. `system`); member = hub_mgmt `homeowner`. Every new command is called
by both, writes are checked through HA's own read APIs, and every member answer is scanned for coordinates and
backend words. Energy totals must equal the recorder's own `change` sums (to 0.001 kWh).
Last line of the output: CONTRACT {json verdict}.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

import aiohttp

BASE = os.environ.get("HA_URL", "http://127.0.0.1:18640")
WS = BASE.replace("http", "ws", 1) + "/api/websocket"
CID = BASE + "/"
TZ = ZoneInfo("Asia/Kolkata")
OWNER = ("p2d-owner", "Contract-Owner-640!")
MEMBER = ("p2d-member", "Contract-Member-640!")
# words a member answer must never contain (rendered-text scan, plan §4 / §7)
MEMBER_BANNED = ("Frigate", "Radio Browser", "Home Assistant", "sensor.", "zone.", "not_home", "latitude", "longitude",
                 "p2d_clips", "p2d_radio", "media-source://")

RESULTS: list[dict] = []
STARTS: dict[str, list] = {}


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append({"check": name, "ok": bool(ok), "detail": detail[:300]})
    print(f"{'PASS' if ok else 'FAIL'} {name}{(' - ' + detail[:3000]) if detail and not ok else ''}", flush=True)
    return bool(ok)


class Conn:
    def __init__(self, s: aiohttp.ClientSession, token: str):
        self.s, self.token, self.n, self.ws = s, token, 0, None

    async def open(self):
        self.ws = await self.s.ws_connect(WS, max_msg_size=0)
        await self.ws.receive_json()
        await self.ws.send_json({"type": "auth", "access_token": self.token})
        r = await self.ws.receive_json()
        assert r["type"] == "auth_ok", r
        return self

    async def call(self, typ: str, **kw) -> dict:
        self.n += 1
        await self.ws.send_json({"id": self.n, "type": typ, **kw})
        while True:
            r = await self.ws.receive_json()
            if r.get("id") == self.n and r.get("type") == "result":
                return r

    async def ok(self, typ: str, **kw):
        r = await self.call(typ, **kw)
        if not r.get("success"):
            raise RuntimeError(f"{typ}: {r.get('error')}")
        return r["result"]


def err(r: dict) -> str | None:
    return None if r.get("success") else (r.get("error") or {}).get("code")


async def wait_up(s):
    for _ in range(180):
        try:
            async with s.get(BASE + "/api/onboarding", timeout=aiohttp.ClientTimeout(total=3)) as r:
                if r.status in (200, 401, 404):
                    return
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(2)
    sys.exit("HA did not come up")


async def token_from_code(s, code):
    async with s.post(BASE + "/auth/token", data={"grant_type": "authorization_code", "code": code, "client_id": CID}) as r:
        return (await r.json())["access_token"]


async def onboard(s) -> str:
    async with s.post(BASE + "/api/onboarding/users", json={"client_id": CID, "name": "Contract Owner", "username": OWNER[0],
                                                           "password": OWNER[1], "language": "en"}) as r:
        if r.status != 200:
            sys.exit(f"onboarding failed: {r.status} {await r.text()}")
        code = (await r.json())["auth_code"]
    tok = await token_from_code(s, code)
    h = {"Authorization": f"Bearer {tok}"}
    for step, body in (("core_config", {}), ("analytics", {}), ("integration", {"client_id": CID, "redirect_uri": CID})):
        async with s.post(f"{BASE}/api/onboarding/{step}", json=body, headers=h) as r:
            pass
    return tok


async def login(s, user, pw) -> str:
    async with s.post(BASE + "/auth/login_flow", json={"client_id": CID, "handler": ["homeassistant", None], "redirect_uri": CID}) as r:
        fid = (await r.json())["flow_id"]
    async with s.post(f"{BASE}/auth/login_flow/{fid}", json={"client_id": CID, "username": user, "password": pw}) as r:
        res = await r.json()
    return await token_from_code(s, res["result"])


def member_clean(name: str, payload) -> None:
    txt = json.dumps(payload)
    hits = [w for w in MEMBER_BANNED if w in txt]
    check(f"member answer clean: {name}", not hits, f"found {hits}")


# ------------------------------------------------------------------ energy
STATS = {  # statistic_id -> (unit, hourly change function)
    "sensor.p2d_grid_in": ("kWh", lambda h: 0.2 + (h % 3) * 0.5),
    "sensor.p2d_grid_out": ("kWh", lambda h: 0.1 if 11 <= h <= 14 else 0.0),
    "sensor.p2d_solar": ("Wh", lambda h: 800.0 if 7 <= h <= 17 else 0.0),
    "sensor.p2d_fridge": ("kWh", lambda h: 0.05),
    "sensor.p2d_heater": ("kWh", lambda h: 0.3 if 18 <= h <= 22 else (-0.1 if h == 3 else 0.0)),  # one negative step
}


async def seed_statistics(owner: Conn, days: int) -> None:
    end = datetime.combine(date.today(), datetime.min.time(), TZ)
    start = end - timedelta(days=days)
    for sid, (unit, fn) in STATS.items():
        total, rows, t = 0.0, [], start
        while t < end:
            total += fn(t.hour)
            rows.append({"start": t.isoformat(), "sum": round(total, 6), "state": round(total, 6)})
            t += timedelta(hours=1)
        await owner.ok("recorder/import_statistics", metadata={
            "has_mean": False, "mean_type": 0, "has_sum": True, "name": None, "source": "recorder", "statistic_id": sid,
            "unit_class": "energy", "unit_of_measurement": unit}, stats=rows)


async def recorder_totals(owner: Conn, start: date, end: date, period: str) -> dict[str, float]:
    res = await owner.ok("recorder/statistics_during_period", start_time=datetime.combine(start, datetime.min.time(), TZ).isoformat(),
                         end_time=datetime.combine(end, datetime.min.time(), TZ).isoformat(), statistic_ids=list(STATS),
                         period=period, units={"energy": "kWh"}, types=["change"])
    # the recorder also returns the bucket that starts AT end_time for day/month periods; the period is [start, end)
    lim = datetime.combine(end, datetime.min.time(), TZ).timestamp() * 1000
    res = {k: [r for r in v if r["start"] < lim] for k, v in res.items()}
    STARTS[period] = [datetime.fromtimestamp(r["start"] / 1000, TZ).isoformat() for r in res.get("sensor.p2d_grid_in", [])]
    return {k: sum((r.get("change") or 0.0) for r in v) for k, v in res.items()}


async def energy(owner: Conn, member: Conn) -> None:
    m = await member.ok("hub_mgmt/energy_prefs")
    check("energy_prefs member: not set up, no set-up sheet", m["set_up"] is False and "setup" not in m and "meters" not in m, json.dumps(m))
    member_clean("energy_prefs (empty)", m)
    o = await owner.ok("hub_mgmt/energy_prefs")
    stats = {x["stat"] for x in o.get("meters", [])}
    check("energy_prefs owner: meters are energy sensors only",
          {"sensor.p2d_grid_in", "sensor.p2d_solar", "sensor.p2d_heater"} <= stats and "sensor.p2d_temperature" not in stats, str(stats))
    check("energy_prefs_save member refused", err(await member.call("hub_mgmt/energy_prefs_save", setup={})) == "unauthorized")
    check("energy_problems member refused", err(await member.call("hub_mgmt/energy_problems")) == "unauthorized")
    bad = await owner.call("hub_mgmt/energy_prefs_save", setup={"grid": {"import": "sensor.p2d_temperature"}})
    check("energy_prefs_save rejects a non-energy sensor", err(bad) == "invalid", json.dumps(bad))
    setup = {"grid": {"import": "sensor.p2d_grid_in", "export": "sensor.p2d_grid_out", "price": 8.5}, "solar": ["sensor.p2d_solar"],
             "battery": [], "devices": ["sensor.p2d_fridge", "sensor.p2d_heater"]}
    r = await owner.call("hub_mgmt/energy_prefs_save", setup=setup)
    check("energy_prefs_save owner", r.get("success") and r["result"]["set_up"], json.dumps(r))
    ha = await owner.ok("energy/get_prefs")
    grid = next((s for s in ha["energy_sources"] if s["type"] == "grid"), {})
    check("HA energy prefs hold the saved set-up", grid.get("stat_energy_from") == "sensor.p2d_grid_in" and grid.get("number_energy_price") == 8.5
          and [d["stat_consumption"] for d in ha["device_consumption"]] == ["sensor.p2d_fridge", "sensor.p2d_heater"], json.dumps(ha)[:300])
    m = await member.ok("hub_mgmt/energy_prefs")
    check("energy_prefs member after set-up", m["set_up"] and {s["role"] for s in m["sources"]} == {"grid_in", "grid_out", "solar"}
          and [d["name"] for d in m["devices"]] == ["P2D fridge", "P2D heater"], json.dumps(m))
    member_clean("energy_prefs", m)
    o = await owner.ok("hub_mgmt/energy_prefs")
    check("energy_prefs owner set-up sheet prefilled", o["setup"]["grid"]["import"] == "sensor.p2d_grid_in" and o["setup"]["solar"] == ["sensor.p2d_solar"])

    await seed_statistics(owner, 75)
    await asyncio.sleep(3)
    today = date.today()
    y = today - timedelta(days=1)
    first_prev = (today.replace(day=1) - timedelta(days=1)).replace(day=1)
    cases = [("day", y, "hour", 24), ("week", y - timedelta(days=7), "day", 7), ("month", first_prev, "day", None),
             ("year", y, "month", 12)]
    for period, day, bucket, n in cases:
        mres = await member.call("hub_mgmt/energy_usage", period=period, start=day.isoformat())
        if not check(f"energy_usage {period} member", mres.get("success"), json.dumps(mres)):
            continue
        u = mres["result"]
        member_clean(f"energy_usage {period}", u)
        if n is not None:
            check(f"energy_usage {period}: {n} buckets of {bucket}", len(u["buckets"]) == n and u["bucket"] == bucket, f"{len(u['buckets'])} {u['bucket']}")
        else:
            nd = (date.fromisoformat(u["end"]) - date.fromisoformat(u["start"])).days
            check(f"energy_usage {period}: one bucket per day", len(u["buckets"]) == nd, f"{len(u['buckets'])} vs {nd}")
        rec = await recorder_totals(owner, date.fromisoformat(u["start"]), date.fromisoformat(u["end"]), bucket)
        t = u["totals"]
        exp_used = rec.get("sensor.p2d_grid_in", 0) + rec.get("sensor.p2d_solar", 0) - rec.get("sensor.p2d_grid_out", 0)
        same = (abs(t.get("grid_in", 0) - rec.get("sensor.p2d_grid_in", 0)) < 0.001 and abs(t.get("solar", 0) - rec.get("sensor.p2d_solar", 0)) < 0.001
                and abs(t.get("grid_out", 0) - rec.get("sensor.p2d_grid_out", 0)) < 0.001)
        check(f"energy_usage {period}: totals equal the recorder (kWh, Wh->kWh)", same, f"portal {t} recorder {rec} recorder rows {STARTS.get(bucket)} portal rows {[b['start'] for b in u['buckets']]}")
        if period != "year":   # the year includes today's partial hours on both sides
            bucket_used = sum(b["used"] for b in u["buckets"])
            check(f"energy_usage {period}: used = grid_in + solar - grid_out", abs(bucket_used - exp_used) < 0.01 and exp_used > 0,
                  f"{bucket_used} vs {exp_used}")
        dev = {d["name"]: d["kwh"] for d in u["devices"]}
        check(f"energy_usage {period}: device totals equal the recorder",
              abs(dev.get("P2D fridge", -1) - rec.get("sensor.p2d_fridge", 0)) < 0.001 and abs(dev.get("P2D heater", -1) - rec.get("sensor.p2d_heater", 0)) < 0.001,
              f"{dev} {rec}")
    o = await owner.ok("hub_mgmt/energy_usage", period="day", start=y.isoformat())
    check("energy_usage owner = member answer", o["totals"] == (await member.ok("hub_mgmt/energy_usage", period="day", start=y.isoformat()))["totals"])
    check("energy_usage invalid date", err(await member.call("hub_mgmt/energy_usage", period="day", start="2026-13-40")) == "invalid")
    p = await owner.call("hub_mgmt/energy_problems")
    check("energy_problems owner", p.get("success") and isinstance(p["result"]["problems"], list), json.dumps(p)[:300])


# ------------------------------------------------------------------ people & places
async def places(owner: Conn, member: Conn, member_uid: str) -> None:
    m = await member.ok("hub_mgmt/places")
    member_clean("places", m)
    names = [(p["home"], p["name"]) for p in m["places"]]
    check("places member: Home (no hub name) + Office", (True, None) in names and (False, "Office") in names, str(names))
    o = await owner.ok("hub_mgmt/places")
    office = next(p for p in o["places"] if p["name"] == "Office")
    check("places owner: coordinates, yaml place read-only", office["latitude"] == 0.01 and office["editable"] is False, json.dumps(office))
    check("place_save member refused", err(await member.call("hub_mgmt/place_save", place={"name": "X", "latitude": 0, "longitude": 0})) == "unauthorized")
    check("person_save member refused", err(await member.call("hub_mgmt/person_save", name="X")) == "unauthorized")
    r = await owner.call("hub_mgmt/place_save", place={"name": "Gym", "latitude": 0.02, "longitude": -30.02, "radius": 80})
    check("place_save owner create", r.get("success"), json.dumps(r))
    gid = r.get("result", {}).get("id")
    await asyncio.sleep(1)
    check("place_save update", (await owner.call("hub_mgmt/place_save", place_id=gid, place={"name": "Gym", "latitude": 0.02, "longitude": -30.02, "radius": 120})).get("success"))
    zl = await owner.ok("zone/list")
    check("HA zone list holds the place", any(z.get("name") == "Gym" and z.get("radius") == 120 for z in zl), json.dumps(zl)[:300])
    check("place_save duplicate name", err(await owner.call("hub_mgmt/place_save", place={"name": "office", "latitude": 1, "longitude": 1})) == "duplicate")
    check("place_save 'Home' refused", err(await owner.call("hub_mgmt/place_save", place={"name": "Home", "latitude": 1, "longitude": 1})) == "invalid")
    check("place_delete yaml place refused", err(await owner.call("hub_mgmt/place_delete", place_id="zone.office")) == "not_found")
    check("place_delete home refused", err(await owner.call("hub_mgmt/place_delete", place_id="zone.home")) == "not_found")

    await owner.ok("call_service", domain="device_tracker", service="see", service_data={"dev_id": "p2d_phone", "gps": [0.0, -30.0], "gps_accuracy": 5})
    await asyncio.sleep(1)
    r = await owner.call("hub_mgmt/person_save", name="Asha", user_id=member_uid, device_trackers=["device_tracker.p2d_phone"])
    check("person_save owner create (linked user + tracker)", r.get("success"), json.dumps(r))
    check("person_save duplicate user link", err(await owner.call("hub_mgmt/person_save", name="Other", user_id=member_uid)) == "duplicate")
    check("person_save unknown tracker", err(await owner.call("hub_mgmt/person_save", name="Other", device_trackers=["sensor.p2d_fridge"])) == "invalid")
    pl = await owner.ok("person/list")
    check("HA person list holds the link", any(p.get("name") == "Asha" and p.get("user_id") == member_uid and p.get("device_trackers") == ["device_tracker.p2d_phone"]
                                              for p in pl.get("storage", [])), json.dumps(pl)[:300])

    async def where():
        await asyncio.sleep(2)
        mm = await member.ok("hub_mgmt/places")
        member_clean("places (with people)", mm)
        a = next((p for p in mm["people"] if p["name"] == "Asha"), None)
        return (a or {}).get("where"), (a or {}).get("place"), mm
    w = await where()
    check("presence: Home", w[:2] == ("home", None), str(w[:2]))
    await owner.ok("call_service", domain="device_tracker", service="see", service_data={"dev_id": "p2d_phone", "gps": [0.02, -30.02], "gps_accuracy": 5})
    w = await where()
    check("presence: at a place", w[:2] == ("place", "Gym"), str(w[:2]))
    gym = next(p for p in w[2]["places"] if p["name"] == "Gym")
    check("places: people there now", gym["people"] == 1, json.dumps(gym))
    await owner.ok("call_service", domain="device_tracker", service="see", service_data={"dev_id": "p2d_phone", "gps": [5.0, 5.0], "gps_accuracy": 5})
    w = await where()
    check("presence: Away (not_home never shown)", w[:2] == ("away", None), str(w[:2]))
    o = await owner.ok("hub_mgmt/places")
    asha = next(p for p in o["people"] if p["name"] == "Asha")
    check("places owner: person has user, trackers, coordinates", asha["user_id"] == member_uid and asha["trackers"][0]["entity_id"] == "device_tracker.p2d_phone"
          and asha["latitude"] == 5.0 and asha["editable"], json.dumps(asha))
    check("place_delete owner", (await owner.call("hub_mgmt/place_delete", place_id=gid)).get("success"))


# ------------------------------------------------------------------ calendar & to-do
async def add_flow(owner: Conn, domain: str, data: dict) -> bool:
    r = await owner.ok("hub_mgmt/integ_flow_start", domain=domain)
    if r.get("type") == "form":
        r = await owner.ok("hub_mgmt/integ_flow_step", flow_id=r["flow_id"], user_input=data)
    return r.get("type") == "create_entry"


async def agenda(owner: Conn, member: Conn) -> None:
    mc = await member.ok("hub_mgmt/calendars")
    oc = await owner.ok("hub_mgmt/calendars")
    check("calendars: owner may create a calendar, member may not", oc["can_add"] is True and mc["can_add"] is False and oc["add_domain"] == "local_calendar")
    check("create calendar through integ_flow_start (local calendar)", await add_flow(owner, "local_calendar", {"calendar_name": "Family"}))
    check("member cannot start the calendar set-up", err(await member.call("hub_mgmt/integ_flow_start", domain="local_calendar")) == "unauthorized")
    await asyncio.sleep(2)
    cals = (await member.ok("hub_mgmt/calendars"))["calendars"]
    fam = next((c for c in cals if c["name"] == "Family"), None)
    check("calendars member: new calendar, writable", fam is not None and fam["can_create"] and fam["can_update"] and fam["can_delete"], json.dumps(cals))
    if fam is None:
        return
    eid = fam["entity_id"]
    tmr = date.today() + timedelta(days=1)
    r1 = await member.call("hub_mgmt/calendar_event_save", entity_id=eid, event={"summary": "Dentist", "start": f"{tmr}T10:00:00", "end": f"{tmr}T11:00:00"})
    r2 = await member.call("hub_mgmt/calendar_event_save", entity_id=eid, event={"summary": "Holiday", "start": tmr.isoformat(), "all_day": True})
    check("calendar_event_save member (timed + all day)", r1.get("success") and r2.get("success"), json.dumps([r1, r2]))
    rng = {"start": f"{date.today()}T00:00:00", "end": f"{date.today() + timedelta(days=7)}T00:00:00"}
    ev = (await member.ok("hub_mgmt/calendar_events", **rng))["events"]
    member_clean("calendar_events", [{k: v for k, v in e.items() if k != "calendar"} for e in ev])
    check("calendar_events: agenda order (all day first)", [e["summary"] for e in ev] == ["Holiday", "Dentist"] and ev[0]["all_day"], json.dumps(ev))
    dent = next(e for e in ev if e["summary"] == "Dentist")
    r = await member.call("hub_mgmt/calendar_event_save", entity_id=eid, uid=dent["uid"], event={"summary": "Dentist (moved)", "start": f"{tmr}T15:00:00", "end": f"{tmr}T16:00:00"})
    check("calendar_event_save update", r.get("success"), json.dumps(r))
    ha = await owner.ok("call_service", domain="calendar", service="get_events", target={"entity_id": eid},
                        service_data={"start_date_time": rng["start"], "end_date_time": rng["end"]}, return_response=True)
    hev = ha["response"][eid]["events"]
    check("HA calendar holds the change", any(e["summary"] == "Dentist (moved)" and "15:00" in e["start"] for e in hev), json.dumps(hev))
    check("calendar_event_delete", (await member.call("hub_mgmt/calendar_event_delete", entity_id=eid, uid=dent["uid"])).get("success"))
    ev = (await member.ok("hub_mgmt/calendar_events", **rng))["events"]
    check("calendar_events after delete", [e["summary"] for e in ev] == ["Holiday"], json.dumps(ev))
    check("calendar_event_save end before start", err(await member.call("hub_mgmt/calendar_event_save", entity_id=eid, event={"summary": "x", "start": f"{tmr}T10:00:00", "end": f"{tmr}T09:00:00"})) == "invalid")
    check("calendar_event_save unknown calendar", err(await member.call("hub_mgmt/calendar_event_save", entity_id="calendar.nope", event={"summary": "x", "start": f"{tmr}T10:00:00"})) == "not_found")
    check("calendar_event_save non-calendar entity", err(await member.call("hub_mgmt/calendar_event_save", entity_id="sensor.p2d_fridge", event={"summary": "x", "start": f"{tmr}T10:00:00"})) == "not_found")
    check("calendar_events range too long", err(await member.call("hub_mgmt/calendar_events", start="2026-01-01T00:00:00", end="2026-06-01T00:00:00")) == "invalid")

    ol = await owner.ok("hub_mgmt/todo_lists")
    check("todo_lists: owner may create a list", ol["can_add"] is True and ol["add_domain"] == "local_todo")
    check("create list through integ_flow_start (local to-do)", await add_flow(owner, "local_todo", {"todo_list_name": "Shopping"}))
    await asyncio.sleep(2)
    lists = (await member.ok("hub_mgmt/todo_lists"))["lists"]
    sh = next((x for x in lists if x["name"] == "Shopping"), None)
    check("todo_lists member: new list with all features", sh is not None and all(sh[k] for k in ("can_create", "can_update", "can_delete", "can_move")), json.dumps(lists))
    if sh is None:
        return
    tid = sh["entity_id"]
    for s in ("Milk", "Bread", "Eggs"):
        await member.ok("hub_mgmt/todo_item_save", entity_id=tid, item={"summary": s})
    items = (await member.ok("hub_mgmt/todo_items", entity_id=tid))["items"]
    check("todo_item_save add x3", [i["summary"] for i in items] == ["Milk", "Bread", "Eggs"], json.dumps(items))
    uid = {i["summary"]: i["uid"] for i in items}
    await member.ok("hub_mgmt/todo_item_save", entity_id=tid, uid=uid["Bread"], item={"done": True})
    await member.ok("hub_mgmt/todo_item_save", entity_id=tid, uid=uid["Milk"], item={"summary": "Oat milk"})
    await member.ok("hub_mgmt/todo_item_move", entity_id=tid, uid=uid["Eggs"], previous_uid=None)
    items = (await member.ok("hub_mgmt/todo_items", entity_id=tid))["items"]
    check("todo tick off, rename, move to top", [(i["summary"], i["done"]) for i in items] == [("Eggs", False), ("Oat milk", False), ("Bread", True)], json.dumps(items))
    member_clean("todo_items", items)
    st = await owner.ok("get_states")
    n = next((x["state"] for x in st if x["entity_id"] == tid), None)
    check("HA list state = open items", n == "2", str(n))
    r = await member.call("hub_mgmt/todo_item_delete", entity_id=tid, uids=[uid["Bread"]])
    check("todo_item_delete (remove completed)", r.get("success") and r["result"]["removed"] == 1, json.dumps(r))
    check("todo_item_move unknown item", err(await member.call("hub_mgmt/todo_item_move", entity_id=tid, uid="nope")) == "not_found")
    check("todo_item_save empty", err(await member.call("hub_mgmt/todo_item_save", entity_id=tid, item={"summary": "  "})) == "invalid")


# ------------------------------------------------------------------ media
async def media(owner: Conn, member: Conn) -> None:
    root = await owner.ok("media_source/browse_media")
    titles = [c["title"] for c in root.get("children", [])]
    check("fixture live: HA root lists Frigate and Radio Browser sources", "Frigate" in titles and "Radio Browser" in titles, str(titles))
    r = await member.ok("hub_mgmt/media_browse")
    member_clean("media_browse root", r)
    names = [(i["name"], i["kind"]) for i in r["items"]]
    check("media_browse root: local files only", ("Music", "folder") in names and ("clip.mp4", "video") in names and len(names) == 2, str(names))
    check("media_browse: players listed", [p["name"] for p in r["players"]] == ["Kitchen speaker"], json.dumps(r["players"]))
    clip = next(i for i in r["items"] if i["name"] == "clip.mp4")
    check("media_browse: file size", clip.get("size") == 2048, json.dumps(clip))
    r = await member.ok("hub_mgmt/media_browse", path="local/Music")
    check("media_browse folder", [i["name"] for i in r["items"]] == ["song.mp3"] and r["crumbs"] == [{"name": "Music", "path": "local/Music"}], json.dumps(r))
    for bad in ("p2d_clips", "p2d_clips/x", "media-source://p2d_clips", "local/../etc", "/media", "tts"):
        check(f"media_browse refuses {bad!r}", err(await member.call("hub_mgmt/media_browse", path=bad)) == "forbidden")
    check("media_play refuses another source", err(await member.call("hub_mgmt/media_play", path="p2d_clips/x", player="media_player.kitchen_speaker")) == "forbidden")
    check("media_play refuses a non-player", err(await member.call("hub_mgmt/media_play", path="local/Music/song.mp3", player="sensor.p2d_fridge")) == "invalid")
    check("media_play refuses a folder", err(await member.call("hub_mgmt/media_play", path="local/Music/nope.mp3", player="media_player.kitchen_speaker")) == "not_found")
    r = await member.call("hub_mgmt/media_play", path="local/Music/song.mp3", player="media_player.kitchen_speaker")
    check("media_play member", r.get("success"), json.dumps(r))
    await asyncio.sleep(1)
    st = next(x for x in await owner.ok("get_states") if x["entity_id"] == "media_player.kitchen_speaker")
    check("speaker played the local file", st["state"] == "playing" and str(st["attributes"].get("p2d_last_played", "")).startswith("/media/local/Music/song.mp3"),
          json.dumps(st["attributes"]))


async def maps_setting(owner: Conn, member: Conn) -> None:
    """The owner's "Show maps" choice (D-D1 a): one field on system_settings_save, saved where tez-update reads it."""
    def stored():   # the file tez-update reads; run_contract.sh passes the throwaway hub's .storage as HA_STORAGE_DIR
        try:
            with open(os.path.join(os.environ["HA_STORAGE_DIR"], "hub_mgmt.maps")) as f:
                return json.load(f)["data"].get("show_maps")
        except FileNotFoundError:
            return None
    info = await owner.ok("hub_mgmt/system_info")
    check("show_maps off by default", info["settings"].get("show_maps") is False and stored() is None, json.dumps(info["settings"]))
    check("show_maps: member refused", err(await member.call("hub_mgmt/system_settings_save", values={"show_maps": True})) == "unauthorized")
    check("show_maps: non-bool refused", err(await owner.call("hub_mgmt/system_settings_save", values={"show_maps": "yes"})) == "invalid")
    check("show_maps: refused save stores nothing", stored() is None)
    name = info["settings"]["name"]
    r = await owner.ok("hub_mgmt/system_settings_save", values={"show_maps": True})
    check("show_maps on: changed", r.get("changed") == ["show_maps"], json.dumps(r))
    check("show_maps on: stored for tez-update", stored() is True)
    info = await owner.ok("hub_mgmt/system_info")
    check("show_maps on: system_info", info["settings"].get("show_maps") is True and info["settings"]["name"] == name)
    r = await owner.ok("hub_mgmt/system_settings_save", values={"show_maps": True})
    check("show_maps unchanged: nothing changed", r.get("changed") == [], json.dumps(r))
    r = await owner.ok("hub_mgmt/system_settings_save", values={"show_maps": False, "name": name + " 2"})
    check("show_maps off with a core field", r.get("changed") == ["location_name", "show_maps"] and stored() is False, json.dumps(r))
    await owner.ok("hub_mgmt/system_settings_save", values={"name": name})


async def main() -> None:
    async with aiohttp.ClientSession() as s:
        await wait_up(s)
        otok = await onboard(s)
        owner = await Conn(s, otok).open()
        ver = (await owner.ok("get_config"))["version"]
        want = {"hub_mgmt", "energy", "recorder", "person", "zone", "media_source", "p2d_clips", "p2d_radio"}
        for _ in range(90):   # the API answers onboarding before every integration has finished its set-up
            comps = set((await owner.ok("get_config"))["components"])
            if want <= comps and (await owner.ok("get_config")).get("state") == "RUNNING":
                break
            await asyncio.sleep(2)
        check("hub_mgmt and the P2-D members loaded", want <= comps, str(sorted(want - comps)))
        mres = await owner.ok("hub_mgmt/user_create", name="Contract Member", username=MEMBER[0], password=MEMBER[1], role="homeowner")
        muid = mres.get("id") or mres.get("user_id") or (mres.get("user") or {}).get("id")
        member = await Conn(s, await login(s, *MEMBER)).open()
        who = await member.ok("hub_mgmt/whoami")
        check("member is homeowner without system cap", who["role"] == "homeowner" and "system" not in who["caps"] and "entities" in who["caps"], json.dumps(who))
        for name, fn in (("energy", energy(owner, member)), ("places", places(owner, member, muid)), ("agenda", agenda(owner, member)),
                         ("media", media(owner, member)), ("maps_setting", maps_setting(owner, member))):
            try:
                await fn
            except Exception as e:  # noqa: BLE001
                check(f"{name}: no exception", False, repr(e))
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print("CONTRACT " + json.dumps({"ha": ver, "hub_mgmt": "0.15.0", "checks": len(RESULTS), "failed": failed, "pass": not failed}))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    asyncio.run(main())
