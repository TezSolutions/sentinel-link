#!/usr/bin/env python3
"""Contract checks for hub_mgmt 0.15.0 (TEZ-670 P3, TEZ-673), run INSIDE the throwaway hub-core container by run.sh.

Owner, installer, homeowner (member) and a plain user. Rules, Runs, routines, virtual devices, templates, scenes and the
migration corpus, each fired on the real hub core where it acts on something (virtual switches behind template lights and
sensors), plus caps, rev conflicts, the *.pre-p3 copy and a scan of every result for backend words."""
import asyncio
import json
import os
import re
import sys

import aiohttp

B = "http://127.0.0.1:8123"
CID = B + "/"
PW = "Contract-pass-123"
TRACE = re.compile(r"home[ _-]?assistant|hass_frontend|home-assistant\.io|nabu ?casa|persistent_notification"
                   r"|blueprint|jinja|\{\{|traceback|homeassistant\.", re.I)
R = []
SEEN = []


def ok(name, cond, extra=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{str(extra)[:500]}]" if extra and not cond else ""))


class WS:
    def __init__(self, s, token, scan=True):
        self.s, self.token, self.n, self.scan = s, token, 0, scan

    async def __aenter__(self):
        self.ws = await self.s.ws_connect(B + "/api/websocket", max_msg_size=0)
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
                if self.scan and m["type"].startswith("hub_mgmt/"):
                    SEEN.append((m["type"], r.get("result") if r.get("success") else r.get("error")))
                return r


def code(r):
    return (r.get("error") or {}).get("code")


def res(r):
    return r.get("result") or {}


async def token_from_code(s, c):
    async with s.post(B + "/auth/token", data={"grant_type": "authorization_code", "code": c, "client_id": CID}) as r:
        return (await r.json())["access_token"]


async def login(s, user, pw):
    async with s.post(B + "/auth/login_flow", json={"client_id": CID, "handler": ["homeassistant", None],
                                                    "redirect_uri": CID}) as r:
        fid = (await r.json())["flow_id"]
    async with s.post(B + "/auth/login_flow/" + fid, json={"client_id": CID, "username": user, "password": pw}) as r:
        d = await r.json()
    return await token_from_code(s, d["result"])


async def state(o, eid):
    r = await o(type="get_states")
    return next((x["state"] for x in r.get("result") or [] if x["entity_id"] == eid), None)


async def wait_state(o, eid, want, secs=8.0):
    for _ in range(int(secs / 0.25)):
        if await state(o, eid) == want:
            return True
        await asyncio.sleep(0.25)
    return False


async def svc(o, domain, service, eid):
    return await o(type="call_service", domain=domain, service=service, target={"entity_id": eid})


def model(name, when, then, only_if=(), **kw):
    return {"v": 1, "name": name, "description": "", "mode": "single", "when": list(when), "only_if": list(only_if),
            "then": list(then), **kw}


async def main():
    async with aiohttp.ClientSession() as s:
        async with s.post(B + "/api/onboarding/users", json={"client_id": CID, "name": "Owner", "username": "owner",
                                                             "password": PW, "language": "en"}) as r:
            owner_tok = await token_from_code(s, (await r.json())["auth_code"])
        async with WS(s, owner_tok, scan=False) as raw:
            for u, role in (("inst", "installer"), ("home", "homeowner"), ("plain", "user")):
                r = await raw(type="hub_mgmt/user_create", name=u.title(), username=u, password=PW, role=role)
                ok(f"create {role}", r.get("success"), r)
        toks = {u: await login(s, u, PW) for u in ("inst", "home", "plain")}
        async with WS(s, owner_tok) as o, WS(s, toks["home"]) as m, WS(s, toks["plain"]) as p, \
                WS(s, toks["inst"]) as ins:
            # ---------------------------------------------------------------- migration corpus (plan 5)
            r = await o(type="hub_mgmt/automation_list")
            kinds = {x["id"]: x["kind"] for x in res(r).get("items", [])}
            ok("corpus: classes A-E on the real hub core", kinds == {
                "portal_0123456789ab": "portal", "1734000000001": "model", "1734000000002": "template",
                "1734000000003": "advanced", "ups_on_battery_alert": "builtin"}, kinds)
            ok("corpus: owner line counts", res(r).get("counts") == {"total": 4, "editable": 2, "support_only": 2},
               res(r).get("counts"))
            r = await m(type="hub_mgmt/automation_list")
            ok("member does not see Built-in", "ups_on_battery_alert" not in {x["id"] for x in res(r).get("items", [])})
            r = await p(type="hub_mgmt/automation_list")
            ok("plain user refused", code(r) == "unauthorized", r)
            r = await o(type="hub_mgmt/automation_inventory")
            inv = res(r)
            ok("inventory: automations A1 B1 C1 D1 E1", (inv.get("automations") or {}).get("classes") == {
                "A": 1, "B": 1, "C": 1, "D": 1, "E": 1}, inv.get("automations"))
            r = await m(type="hub_mgmt/automation_inventory")
            ok("inventory refused for a member", code(r) == "unauthorized", r)

            # class B: first save rewrites in normal form, second save is byte-stable
            g = res(await o(type="hub_mgmt/automation_get", rule_id="1734000000001"))
            r1 = await o(type="hub_mgmt/automation_save", rule_id="1734000000001", rev=g.get("rev"), model=g.get("model"))
            ok("class B save", r1.get("success"), r1)
            ok("*.pre-p3 copy made before the first write", os.path.exists("/config/automations.yaml.pre-p3")
               and "Uses a template" in open("/config/automations.yaml.pre-p3").read())
            before = open("/config/automations.yaml").read()
            g2 = res(await o(type="hub_mgmt/automation_get", rule_id="1734000000001"))
            r2 = await o(type="hub_mgmt/automation_save", rule_id="1734000000001", rev=g2.get("rev"), model=g2.get("model"))
            ok("class B round trip byte-stable after a second save",
               r2.get("success") and open("/config/automations.yaml").read() == before and g2["model"] == g["model"])
            r = await o(type="hub_mgmt/automation_save", rule_id="1734000000001", rev=g.get("rev"), model=g.get("model"))
            ok("stale rev -> rev_conflict", code(r) == "rev_conflict", r)
            r = await o(type="hub_mgmt/automation_save", rule_id="1734000000003", rev="x", model=g.get("model"))
            ok("Advanced rule not editable", code(r) == "not_editable", r)
            # class A converts on read; a member may still edit it
            ga = res(await m(type="hub_mgmt/automation_get", rule_id="portal_0123456789ab"))
            ok("class A converted for the member, editable", ga.get("kind") == "portal" and ga.get("editable"), ga)

            # ---------------------------------------------------------------- catalog and caps
            c_o = res(await o(type="hub_mgmt/automation_catalog"))
            c_m = res(await m(type="hub_mgmt/automation_catalog"))
            ok("catalog owner 12/10/12", [len(c_o.get(k, [])) for k in ("when", "only_if", "then")] == [12, 10, 12],
               [len(c_o.get(k, [])) for k in ("when", "only_if", "then")])
            ok("catalog member is the simple subset", "lock" not in c_m.get("device_commands", {}) and
               {b["key"] for b in c_m.get("then", [])} == {"device", "scene", "helper_set"})
            lock_rule = model("Lock at night", [{"key": "time", "args": {"at": "23:00", "days": ["mon"]}}],
                              [{"key": "device", "args": {"entity_id": "lock.front_lock", "command": "lock"}}])
            r = await m(type="hub_mgmt/automation_save", model=lock_rule)
            ok("member save with a lock action -> not_allowed", code(r) == "not_allowed", r)
            r = await o(type="hub_mgmt/automation_save", model=model("Ghost", [{"key": "sun", "args": {
                "event": "sunset", "offset_min": 0}}], [{"key": "device", "args": {"entity_id": "light.nowhere",
                                                                                   "command": "turn_on"}}]))
            ok("unknown entity refused", code(r) == "unknown_entity", r)

            # ---------------------------------------------------------------- a full rule, fired for real, and its Run
            full = model("Door opens", [{"key": "state", "args": {"entity_id": "binary_sensor.front_door", "to": "on"}}],
                         [{"key": "device", "args": {"entity_id": "light.hall", "command": "turn_on"}},
                          {"key": "wait", "args": {"seconds": 1}},
                          {"key": "if", "args": {},
                           "if": [{"key": "state_is", "args": {"entity_id": "lock.front_lock", "state": "unlocked"}}],
                           "then": [{"key": "device", "args": {"entity_id": "lock.front_lock", "command": "lock"}}],
                           "else": [{"key": "notify", "args": {"message": "Door opened"}}]}])
            r = await o(type="hub_mgmt/automation_save", model=full)
            ok("owner saves a full rule", r.get("success"), r)
            rid = res(r).get("id")
            await svc(o, "input_boolean", "turn_off", "input_boolean.hall_power")
            await svc(o, "input_boolean", "turn_on", "input_boolean.lock_raw")    # lock is unlocked
            await svc(o, "input_boolean", "turn_on", "input_boolean.door_raw")
            ok("rule fired: light on", await wait_state(o, "light.hall", "on"))
            ok("rule fired: if/then locked the lock", await wait_state(o, "lock.front_lock", "locked"))
            await asyncio.sleep(3)   # recorder commit (1 s in this config)
            runs = res(await o(type="hub_mgmt/run_list", kind="automation", item_id=rid)).get("runs", [])
            ok("run_list: one run, result ok, trigger key", len(runs) >= 1 and runs[0]["result"] == "ok"
               and (runs[0].get("trigger") or {}).get("key") == "state", runs)
            if runs:
                st = res(await o(type="hub_mgmt/run_get", kind="automation", item_id=rid, run_id=runs[0]["run_id"]))
                paths = [x["path"] for x in st.get("steps", [])]
                ok("run_get: steps keyed by block ids", {"when.0", "then.0", "then.1", "then.2.if.0",
                                                         "then.2.then.0"} <= set(paths), paths)
                # the lock action's own change has the run's context; a template light's re-render does not
                lock_step = next((x for x in st.get("steps", []) if x["path"] == "then.2.then.0"), {})
                ok("run_get: changed names from the logbook, on the step that made them",
                   "Front lock" in lock_step.get("changed", []), st.get("steps"))
            r = await m(type="hub_mgmt/run_list", kind="automation", item_id=rid)
            ok("Runs refused for a member", code(r) == "unauthorized", r)
            g = res(await m(type="hub_mgmt/automation_get", rule_id=rid))
            ok("member sees the full rule read-only", g.get("editable") is False, g)
            r = await m(type="hub_mgmt/automation_save", rule_id=rid, rev=g.get("rev"), model=g.get("model"))
            ok("member cannot overwrite a full-editor rule", code(r) == "not_allowed", r)
            r = await m(type="hub_mgmt/automation_set_enabled", rule_id=rid, enabled=False)
            ok("member may switch a rule off", r.get("success"), r)
            r = await m(type="hub_mgmt/automation_run", rule_id=rid)
            ok("member may run a rule", r.get("success"), r)
            r = await o(type="hub_mgmt/automation_refs", kind="automation", item_id=rid)
            ok("refs: display names of what the rule uses", {"Hall", "Front lock"} <= {
                x["name"] for x in res(r).get("devices", [])}, res(r))
            r = await o(type="hub_mgmt/automation_code", item_id=rid)
            ok("code view refused for the owner (support only)", code(r) == "unauthorized", r)
            dup = res(await o(type="hub_mgmt/automation_duplicate", rule_id=rid)).get("model")
            r = await o(type="hub_mgmt/automation_save", model=dup)
            ok("duplicate keeps the name -> duplicate_name until renamed", code(r) == "duplicate_name", r)
            r = await o(type="hub_mgmt/automation_delete", rule_id=rid)
            ok("delete", r.get("success"), r)

            # ---------------------------------------------------------------- member simple rule (today's Rules tab)
            simple = model("Evening hall", [{"key": "sun", "args": {"event": "sunset", "offset_min": -15}}],
                           [{"key": "device", "args": {"entity_id": "light.hall", "command": "turn_on"}}],
                           [{"key": "time_window", "args": {"from": "17:00", "to": "21:00"}}])
            r = await m(type="hub_mgmt/automation_save", model=simple)
            ok("member saves a simple rule", r.get("success"), r)

            # ---------------------------------------------------------------- routines with inputs
            rt = model("Hall off", [], [{"key": "device", "args": {"entity_id": "light.hall", "command": "turn_off"}}],
                       fields={"why": {"name": "Why", "selector": {"text": {}}}})
            r = await o(type="hub_mgmt/script_save", model=rt)
            ok("routine saved", r.get("success"), r)
            sid = res(r).get("id")
            r = await m(type="hub_mgmt/script_save", model=rt)
            ok("member cannot save a routine with inputs", code(r) == "not_allowed", r)
            await svc(o, "input_boolean", "turn_on", "input_boolean.hall_power")
            r = await m(type="hub_mgmt/script_run", script_id=sid, inputs={"why": "bed"})
            ok("member runs the routine with an input", r.get("success"), r)
            ok("routine acted: light off", await wait_state(o, "light.hall", "off"))
            r = await o(type="hub_mgmt/script_run", script_id=sid, inputs={"why": "{{ 1 }}"})
            ok("routine input with a template refused", code(r) == "bad_inputs", r)
            r = await o(type="hub_mgmt/script_run", script_id=sid, inputs={"other": 1})
            ok("routine input outside its fields refused", code(r) == "bad_inputs", r)
            await asyncio.sleep(1)
            runs = res(await o(type="hub_mgmt/run_list", kind="script", item_id=sid)).get("runs", [])
            ok("routine Runs", len(runs) >= 1, runs)
            ok("routine listed", sid in {x["id"] for x in res(await m(type="hub_mgmt/script_list")).get("items", [])})

            # ---------------------------------------------------------------- virtual devices, all nine types
            vd = {"input_boolean": {"name": "Guest mode"}, "input_number": {"name": "Target", "min": 10, "max": 30},
                  "input_select": {"name": "House mode", "options": ["Home", "Away"]}, "input_text": {"name": "Note"},
                  "input_datetime": {"name": "Wake", "has_time": True}, "input_button": {"name": "Test button"},
                  "counter": {"name": "Visitors"}, "timer": {"name": "Hall timer", "duration_s": 90},
                  "schedule": {"name": "Office hours", "week": {"monday": [{"from": "09:00", "to": "17:00"}]}}}
            made = {}
            for typ, fields in vd.items():
                r = await o(type="hub_mgmt/helper_save", helper_type=typ, fields=fields)
                ok(f"virtual device {typ} created", r.get("success") and res(r).get("entity_id"), r)
                made[typ] = res(r)
            lst = {(x["type"], x["id"]): x for x in res(await o(type="hub_mgmt/helper_list")).get("items", [])}
            notok = {t: lst.get((t, made[t].get("id"))) for t in vd if not lst.get((t, made[t].get("id")), {}).get("editable")}
            ok("all nine listed and editable", not notok, notok)
            r = await o(type="hub_mgmt/helper_save", helper_type="input_select", helper_id=made["input_select"]["id"],
                        fields={"name": "House mode", "options": ["Home", "Away", "Night"]})
            ok("virtual device updated", r.get("success"), r)
            r = await m(type="hub_mgmt/helper_list")
            ok("virtual devices refused for a member", code(r) == "unauthorized", r)
            use = model("Guest lights", [{"key": "helper_changes", "args": {
                "entity_id": made["input_boolean"]["entity_id"], "to": "on"}}],
                [{"key": "device", "args": {"entity_id": "light.hall", "command": "turn_on"}}])
            r = await o(type="hub_mgmt/automation_save", model=use)
            ok("rule on a virtual device", r.get("success"), r)
            r = await o(type="hub_mgmt/helper_delete", helper_type="input_boolean", helper_id=made["input_boolean"]["id"])
            ok("delete refused while a rule uses it", code(r) == "in_use", r)
            r = await o(type="hub_mgmt/helper_delete", helper_type="counter", helper_id=made["counter"]["id"])
            ok("virtual device deleted", r.get("success"), r)

            # ---------------------------------------------------------------- Tez templates
            tl = res(await o(type="hub_mgmt/template_list")).get("items", [])
            ok("8 Tez templates listed, no default ones", len(tl) == 8 and all(not t["id"].startswith("homeassistant")
                                                                             for t in tl), [t["id"] for t in tl])
            r = await o(type="hub_mgmt/automation_save", model={"v": 1, "name": "Hall motion light", "template": {
                "id": "motion_light", "inputs": {"motion": "binary_sensor.hall_motion", "light": "light.hall",
                                                 "quiet_s": 1}}})
            ok("rule from a template saved", r.get("success"), r)
            tid = res(r).get("id")
            await svc(o, "input_boolean", "turn_off", "input_boolean.hall_power")
            await svc(o, "input_boolean", "turn_on", "input_boolean.motion_raw")
            ok("template rule fired: light on", await wait_state(o, "light.hall", "on"))
            await svc(o, "input_boolean", "turn_off", "input_boolean.motion_raw")
            ok("template rule: light off after quiet time", await wait_state(o, "light.hall", "off", 10))
            r = await o(type="hub_mgmt/automation_save", model={"v": 1, "name": "Bad", "template": {
                "id": "leak_alert", "inputs": {"leak": "binary_sensor.front_door", "message": "x"}}})
            ok("template input with the wrong device class refused", code(r) == "input_entity", r)
            g = res(await o(type="hub_mgmt/automation_get", rule_id=tid))
            ok("template rule reads back as a template", g.get("kind") == "template" and
               (g.get("model") or {}).get("template", {}).get("id") == "motion_light", g)
            r = await o(type="hub_mgmt/template_detach", rule_id=tid, rev=g.get("rev"), dry_run=False)
            ok("template detach -> normal rule", r.get("success") and res(r).get("detached"), r)
            g = res(await o(type="hub_mgmt/automation_get", rule_id=tid))
            ok("detached rule is a model rule", g.get("kind") == "model", g.get("kind"))
            r = await o(type="hub_mgmt/automation_get", rule_id="1734000000002")
            ok("HA default template rule flagged for switching", res(r).get("ha_default_template") is True, res(r))

            # ---------------------------------------------------------------- scenes: preview and undo
            await svc(o, "input_boolean", "turn_off", "input_boolean.hall_power")
            r = await m(type="hub_mgmt/scene_preview", entities={"light.hall": {"state": "on"}})
            ok("scene preview applied", r.get("success") and await wait_state(o, "light.hall", "on"), r)
            r = await m(type="hub_mgmt/scene_preview_end")
            ok("scene preview undone", res(r).get("restored") and await wait_state(o, "light.hall", "off"), r)
            # a scene in use is kept, whatever made the rule (TEZ-674)
            sc1 = res(await o(type="hub_mgmt/scene_save", name="In use", entities={"light.hall": {"state": "on"}}))
            r = await o(type="hub_mgmt/automation_save", model=model("Runs a scene", [{"key": "hub_start", "args": {}}], [
                {"key": "scene", "args": {"entity_id": sc1.get("entity_id")}}]))
            ok("rule that runs a scene saved", r.get("success"), r)
            rs_id = res(r).get("id")
            r = await o(type="hub_mgmt/scene_delete", scene_id=sc1.get("id"))
            ok("scene delete refused while a rule uses it, with the name", code(r) == "in_use" and "Runs a scene" in str(r), r)
            await o(type="hub_mgmt/automation_delete", rule_id=rs_id)
            r = await o(type="hub_mgmt/scene_delete", scene_id=sc1.get("id"))
            ok("scene deleted when nothing uses it", r.get("success"), r)
            en = {x["id"]: x["enabled"] for x in res(await o(type="hub_mgmt/automation_list")).get("items", [])}
            ok("a rule the hub could not load is not shown as on", en.get("1734000000002", 0) is None, en)

            r = await ins(type="hub_mgmt/automation_catalog")
            ok("installer gets the full editor", len(res(r).get("then", [])) == 12)

        bad = [(t, json.dumps(v)[:240]) for t, v in SEEN if TRACE.search(json.dumps(v))]
        ok(f"no backend word in {len(SEEN)} hub_mgmt results", not bad, bad[:5])
    print(f"{sum(R)}/{len(R)} passed")
    return 0 if all(R) else 1


sys.exit(asyncio.run(main()))
