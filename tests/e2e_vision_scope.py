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
import os
import secrets
import sys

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
        st, _ = await G.rest(s, "PUT", f"/members/{nid}", lt["owner"], {"role": "child", "areas": ["living", "kids", "garage"]})
        r = await scope(s, users["nscope"]["refresh_token"])
        check("same user made child: no cameras", st == 200 and ids(r) == [], ids(r))
        st, _ = await G.rest(s, "PUT", f"/members/{nid}", lt["owner"], G.MEMBERS["nscope"])
        check("nscope restored", st == 200)
    print(f"{'ALL PASS' if not FAILS else str(len(FAILS)) + ' FAILED'}")
    return min(len(FAILS), 100)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
