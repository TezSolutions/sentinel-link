"""hub_mgmt/vision_scope contract run against a real hub core (TEZ-660 step 1, F2 plan §2.3 and §8).

Throwaway core only (tests/contract/vision/run.sh starts one from the pinned HA image). Reuses e2e_gateway.py's setup
(owner, household users, areas, sentinel_link entry, gateway members), then:
  - places the stub vision cameras in areas (front_door -> living, kids_room -> kids, garage -> garage, no_area none)
  - gives the household users the portal role homeowner, and adds an installer and a plain user
  - asks hub_mgmt/vision_scope as each of them and checks cameras, rights, health and the household role
  - narrows a member through the gateway API and checks the next answer follows at once
Exit status: number of failed checks (capped at 100). Nothing here prints a password, token or key.
"""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
import time

import aiohttp

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e_gateway as G  # noqa: E402

VISION = ["camera.front_door", "camera.garage", "camera.kids_room", "camera.no_area"]
PLACE = {"camera.front_door": "living", "camera.kids_room": "kids", "camera.garage": "garage"}
HOMEOWNERS = ("adult", "child", "guest", "agent", "nscope", "nomember")
FULL = {"live": True, "review": True, "report": True}
LIVE = {"live": True, "review": False, "report": False}
FAILS: list[str] = []


def check(name: str, cond: bool, info: object = "") -> None:
    print(("PASS " if cond else "FAIL ") + name + (f"  [{str(info)[:160]}]" if not cond and info != "" else ""))
    if not cond:
        FAILS.append(name)


async def one(s: aiohttp.ClientSession, refresh: str, msg: dict) -> dict:
    (r,) = await G.native_cmds(s, await G.ha_refresh(s, refresh), [msg])
    return r


async def scope(s: aiohttp.ClientSession, refresh: str) -> dict:
    return await one(s, refresh, {"type": "hub_mgmt/vision_scope"})


def ids(r: dict) -> list[str]:
    return sorted(c["entity_id"] for c in (r.get("result") or {}).get("cameras", []))


async def main() -> int:
    await G.cmd_setup()
    async with aiohttp.ClientSession() as s:
        users = G._load("users.json")
        owner = users["owner"]["refresh_token"]
        tok = await G.owner_ha(s)
        # cameras into areas
        upd = [{"type": "config/entity_registry/update", "entity_id": e, "area_id": a} for e, a in PLACE.items()]
        res = await G.native_cmds(s, tok, upd)
        check("stub vision cameras placed in areas", all(r.get("success") for r in res), [r.get("error") for r in res])
        # portal roles
        for role in HOMEOWNERS:
            r = await one(s, owner, {"type": "hub_mgmt/user_set_role", "user_id": users[role]["user_id"], "role": "homeowner"})
            check(f"{role}: portal role homeowner", r.get("success"), r.get("error"))
        extra = G._load("vision_users.json", {})
        for role in ("installer", "user"):
            if role in extra:
                continue
            pw = "Vs-" + secrets.token_urlsafe(16) + "-a1A"
            r = await one(s, owner, {"type": "hub_mgmt/user_create", "name": f"VS {role}", "username": f"vs{role}",
                                     "password": pw, "role": role})
            check(f"create {role}", r.get("success"), r.get("error"))
            extra[role] = {"refresh_token": await G.ha_login(s, f"vs{role}", pw)}
            G._save("vision_users.json", extra)

        # ---- owner (HA owner = portal admin) and support (HA administrator, not a configured vendor = portal admin)
        for who in ("owner", "support"):
            r = await scope(s, users[who]["refresh_token"])
            R = r.get("result") or {}
            check(f"{who}: ok, household owner, health card", r.get("success") and R.get("role") == "owner" and R.get("health") is True, r)
            check(f"{who}: exactly the four vision cameras (no demo camera, no composite)", ids(r) == VISION, ids(r))
            check(f"{who}: full rights on each", all(c["rights"] == FULL for c in R.get("cameras", [])))
        R = (await scope(s, owner))["result"]
        fd = next(c for c in R["cameras"] if c["entity_id"] == "camera.front_door")
        check("row carries backend name, area and online", fd["backend"] == "front_door" and fd["area_id"] == "living"
              and isinstance(fd["online"], bool) and fd["name"], fd)
        check("unplaced camera has no area", next(c for c in R["cameras"] if c["entity_id"] == "camera.no_area")["area_id"] is None)

        # ---- homeowners: household roles from the gateway
        want = {"adult": ("adult", VISION), "nomember": ("adult", VISION), "nscope": ("adult", ["camera.front_door"]),
                "child": ("child", []), "guest": ("guest", []), "agent": ("agent", [])}
        for who, (hh, cams) in want.items():
            r = await scope(s, users[who]["refresh_token"])
            R = r.get("result") or {}
            check(f"{who}: household {hh}, cameras {cams or 'none'}", r.get("success") and R.get("role") == hh and ids(r) == cams,
                  (R.get("role"), ids(r), r.get("error")))
            check(f"{who}: no health card, full rights on what is visible",
                  R.get("health") is False and all(c["rights"] == FULL for c in R.get("cameras", [])))

        # ---- the older still-picture commands follow the same rule (they are not part of vision_scope's vision-only list)
        for who, (_hh, cams) in want.items():
            r = await one(s, users[who]["refresh_token"], {"type": "hub_mgmt/camera_list"})
            got = [e for e in ids(r) if e in VISION]
            check(f"{who}: camera_list shows {cams or 'none'}", r.get("success") and got == cams, (got, r.get("error")))
            r = await one(s, users[who]["refresh_token"], {"type": "hub_mgmt/camera_snapshot", "entity_id": "camera.kids_room"})
            code = (r.get("error") or {}).get("code")
            check(f"{who}: still of kids_room {'allowed' if 'camera.kids_room' in cams else 'refused'}",
                  (code != "not_found") if "camera.kids_room" in cams else code == "not_found", r.get("error"))
        r = await one(s, owner, {"type": "hub_mgmt/camera_list"})
        check("owner: camera_list still has every camera", set(VISION) <= set(ids(r)), ids(r))

        # ---- installer: live only, every camera; plain user: refused
        r = await scope(s, extra["installer"]["refresh_token"])
        R = r.get("result") or {}
        check("installer: every vision camera, live only, no health", r.get("success") and ids(r) == VISION and R.get("health") is False
              and all(c["rights"] == LIVE for c in R.get("cameras", [])), r)
        r = await scope(s, extra["user"]["refresh_token"])
        check("plain user: unauthorized", not r.get("success") and (r.get("error") or {}).get("code") == "unauthorized", r)

        # ---- a member change applies to the next answer
        lt = G._load("link_tokens.json")
        nid = users["nscope"]["user_id"]
        st, _ = await G.rest(s, "PUT", f"/members/{nid}", lt["owner"], {"role": "adult", "areas": ["kids", "garage"]})
        r = await scope(s, users["nscope"]["refresh_token"])
        check("nscope moved to kids+garage: follows at once", st == 200 and ids(r) == ["camera.garage", "camera.kids_room"], (st, ids(r)))
        st, _ = await G.rest(s, "PUT", f"/members/{nid}", lt["owner"], {"role": "adult", "deny_entities": ["camera.garage"]})
        r = await scope(s, users["nscope"]["refresh_token"])
        check("deny_entities removes that camera", st == 200 and ids(r) == ["camera.front_door", "camera.kids_room", "camera.no_area"], ids(r))
        # ---- and its values with it, at every door (TEZ-1037, finding 3); the garage camera is hidden from nscope now
        ref, start = users["nscope"]["refresh_token"], time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() - 3600))
        for v in ("garage_busy", "front_door_busy", "plain"):
            await one(s, owner, {"type": "call_service", "domain": "input_boolean", "service": "turn_on", "service_data": {"entity_id": "input_boolean." + v}})
        await asyncio.sleep(7)         # the recorder writes every 5 s
        hid, seen = ["sensor.garage_status", "input_boolean.garage_busy", "switch.garage_lamp", "camera.garage"], ["sensor.front_door_status", "switch.front_door_lamp", "input_boolean.front_door_busy", "input_boolean.plain"]

        async def values(who: str, refresh: str, link: str | None) -> dict[str, set]:
            """door -> the test entities it answers for."""
            got: dict[str, set] = {}
            every = hid + seen
            for e in every:
                r = await one(s, refresh, {"type": "hub_mgmt/entity_history", "entity_id": e})
                if r.get("success"):
                    got.setdefault("history", set()).add(e)
                elif (r.get("error") or {}).get("code") != "not_found":
                    got.setdefault("history", set()).add(f"{e}: {r.get('error')}")
                if not e.startswith("camera."):
                    r = await one(s, refresh, {"type": "hub_mgmt/activity", "start": start, "entity_ids": [e]})
                    if (r.get("result") or {}).get("items"):
                        got.setdefault("activity of one", set()).add(e)
                r = await one(s, refresh, {"type": "hub_mgmt/entity_update", "entity_id": e})          # changes nothing
                if r.get("success"):
                    got.setdefault("update", set()).add(e)
            for door, m in {"activity": {"type": "hub_mgmt/activity", "start": start, "limit": 200}, "device page": {"type": "hub_mgmt/device_detail", "device_id": "_none"},
                            "device states": {"type": "hub_mgmt/device_states", "device_id": "_none"}, "area page": {"type": "hub_mgmt/area_detail", "area_id": "_none"},
                            "scene devices": {"type": "hub_mgmt/scene_candidates"}, "scene capture": {"type": "hub_mgmt/scene_capture", "entity_ids": [e for e in every if e.startswith("input_")]},
                            "home": {"type": "hub_mgmt/home_get", "candidates": True}, "device list": {"type": "hub_mgmt/device_list"}}.items():
                r = await one(s, refresh, m)
                check(f"{who}: {door} answers", r.get("success"), r.get("error"))
                res = r.get("result")
                if door == "scene capture":
                    res = res["entities"]
                got[door] = {e for e in every if f'"{e}"' in json.dumps(res)}
            if link:
                for e in every:
                    async with s.get(f"{G.BASE}/api/sentinel_link/v1/entities/{e}", headers={"Authorization": "Bearer " + link}) as r2:
                        if r2.status == 200:
                            got.setdefault("link api", set()).add(e)
                async with s.get(f"{G.BASE}/api/sentinel_link/v1/entities", headers={"Authorization": "Bearer " + link}) as r2:
                    body = await r2.text()
                    check(f"{who}: link api list answers", r2.status == 200, r2.status)
                    got["link api list"] = {e for e in every if f'"{e}"' in body}
                gw = await G.GwWs.open(s, link)
                got["app"] = {x["entity_id"] for x in (await gw.call({"type": "get_states"})).get("result") or [] if x["entity_id"] in every}
                await gw.close()
            return got
        full = await values("owner", owner, lt["owner"])
        mine = await values("nscope", ref, lt["nscope"])
        for door, all_ in sorted(full.items()):
            if door in ("device list", "scene capture"):
                continue
            check(f"{door}: the owner gets the hidden camera's values (the test can see a leak)", any(e in all_ for e in hid), all_)
            check(f"{door}: nothing of a hidden camera", not (set(hid) & mine.get(door, set())), mine.get(door))
            check(f"{door}: everything else as the owner", mine.get(door, set()) == all_ - set(hid), (mine.get(door), all_))
        r = await one(s, ref, {"type": "hub_mgmt/entity_control", "entity_id": "switch.garage_lamp", "command": "turn_off"})
        check("control of a hidden value: refused", (r.get("error") or {}).get("code") == "not_found", r)
        r = await one(s, ref, {"type": "hub_mgmt/entity_control", "entity_id": "switch.front_door_lamp", "command": "turn_off"})
        check("control of a visible one: works", r.get("success"), r)
        r = await one(s, ref, {"type": "hub_mgmt/bulk_assign", "entity_ids": ["camera.garage"], "area_id": "living"})
        check("a hidden camera cannot be moved into an own area", (r.get("error") or {}).get("code") == "not_found", r)
        r = await one(s, ref, {"type": "hub_mgmt/area_delete", "area_id": "garage", "move_to": "living"})
        check("nor by deleting its area", (r.get("error") or {}).get("code") == "forbidden", r)
        async def rule(eid: str) -> dict:
            return await one(s, ref, {"type": "hub_mgmt/rule_save", "rule": {"name": "peek " + eid[-5:], "enabled": False, "trigger": {"type": "state", "entity_id": eid, "to": "on"},
                                                                             "actions": [{"type": "entity", "entity_id": "input_boolean.plain", "command": "turn_on"}]}})
        r = await rule("input_boolean.plain")
        check("a rule on a visible value: saved", r.get("success"), r.get("error"))
        if r.get("success"):
            await one(s, ref, {"type": "hub_mgmt/rule_delete", "rule_id": r["result"]["id"]})
        r = await rule("input_boolean.garage_busy")
        check("a rule on a hidden value: refused", (r.get("error") or {}).get("code") == "invalid" and "not available" in str(r["error"].get("message")), r)
        inst = await values("installer", extra["installer"]["refresh_token"], None)
        check("installer: sees devices, states and history of everything (on purpose)", all(inst.get(d) == full[d] for d in ("history", "device page", "device states", "activity of one")), inst)
        st, _ = await G.rest(s, "PUT", f"/members/{nid}", lt["owner"], {"role": "child", "areas": ["living", "kids", "garage"]})
        r = await scope(s, users["nscope"]["refresh_token"])
        check("same user made child: no cameras", st == 200 and ids(r) == [], ids(r))
        got = await values("child", ref, lt["nscope"])
        check("child: none of the values outside their areas, at any door", not any(got.values()), {k: v for k, v in got.items() if v})
        st, _ = await G.rest(s, "PUT", f"/members/{nid}", lt["owner"], G.MEMBERS["nscope"])
        check("nscope restored", st == 200)
    print(f"{'ALL PASS' if not FAILS else str(len(FAILS)) + ' FAILED'}")
    return min(len(FAILS), 100)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
