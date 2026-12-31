"""Gateway v2 contract tests against a real hub core (TEZ-640 P1-3 / TEZ-671; P1-7 reuses them).

Throwaway test node only (it creates users, areas, tokens, a mobile_app device, and toggles demo entities).
Runs where the core is reachable on HUB_URL (default http://127.0.0.1:8123) with aiohttp and cryptography,
e.g. inside the pinned HA image:  python3 tests/e2e_gateway.py <phase>

  setup              owner (onboarding), household users, areas, sentinel_link entry, Link tokens, members,
                     relay credential (test value) and relay host. Secrets stay in $GW_STATE (mode 600).
  rbac               S3's 21 cases x 6 roles through the real gateway + negative cases for the new scopes
  rules              the five S3 rules, each against real HA
  mobile             mobile_app registration, webhook proxy, notify path (sealed) to a local mock relay, local push
  phone              what a phone may send to its own webhook, for every role; buttons on alerts (TEZ-1071)
  people             TEZ-1075: alerts of a disabled person, setup codes and home roles by a home owner, phones of a removed person
  audit              the audit log holds what it must, and no values
  migrate            T12: an old phone app user moves to Home Sentinel (alerts, presence, old phone removed);
                     needs automation: and person: in the node's configuration.yaml
  bench <n> <runs>   round trip light.toggle: native HA vs gateway Owner vs gateway Adult, interleaved
  all                setup, rbac, rules, mobile, phone, people, audit

Needs the core's demo integration, S3's areas (living, kids, garage) and a relay TLS cert for RELAY_HOST
($GW_CERTS/relay.pem, relay.key) whose CA the core trusts. The core checks strictly (Python 3.13 and later): the CA needs keyUsage
keyCertSign, the relay's certificate an authorityKeyIdentifier. OpenSSL 3.0 adds neither by itself; without them no push arrives.
Nothing here prints a password, token or key.
Exit status: number of failed checks (capped at 100).
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import ssl
import statistics
import sys
import time
from typing import Any

import aiohttp
from aiohttp import web

BASE = os.environ.get("HUB_URL", "http://127.0.0.1:8123").rstrip("/")
WSB = BASE.replace("http", "ws", 1)
CLIENT_ID = f"{BASE}/"
STATE = os.environ.get("GW_STATE", "/gw/state")
CERTS = os.environ.get("GW_CERTS", "/gw/certs")
RELAY_HOST = os.environ.get("RELAY_HOST", "relay.p1gw.test")
RELAY_PORT = int(os.environ.get("RELAY_PORT", "8443"))
GW = f"{BASE}/api/sentinel_link/v1/gateway"
GW_WS = f"{WSB}/api/sentinel_link/v1/gateway/websocket"
NATIVE_WS = f"{WSB}/api/websocket"
ROLES = ("owner", "support", "adult", "child", "guest", "agent")
HOUSEHOLD = ("adult", "child", "guest", "support", "agent", "nscope", "nomember")
OK, NA, UN, CF = "ok", "not_allowed", "unauthorized", "confirmation_required"
AREA_RULES = {"living": ("living room", "kitchen", "ceiling", "hall", "entrance", "hvac"),
              "kids": ("bed light", "ecobee"), "garage": ("garage",)}
MEMBERS = {
    "adult": {"role": "adult"},
    "child": {"role": "child", "areas": ["living", "kids"], "entities": ["light.office_rgbw_lights"]},
    "guest": {"role": "guest", "areas": ["living"]},
    "support": {"role": "support"},
    "agent": {"role": "agent"},
    "nscope": {"role": "adult", "areas": ["living"], "deny_entities": ["light.kitchen_lights"],
               "deny_commands": ["config_entries/get"]},
}
FAILS: list[str] = []
RESULTS: dict[str, Any] = {}


def check(name: str, cond: bool, info: Any = "") -> bool:
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + (f"  [{info}]" if info not in ("", None) and not cond else ""))
    if not cond:
        FAILS.append(name)
    return cond


def _save(name: str, data: Any) -> None:
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    p = os.path.join(STATE, name)
    fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.replace(p + ".tmp", p)


def _load(name: str, default: Any = None) -> Any:
    try:
        with open(os.path.join(STATE, name)) as f:
            return json.load(f)
    except OSError:
        return default


# ------------------------------------------------------------------ HA native helpers (setup, comparison)
async def wait_api(s: aiohttp.ClientSession, secs: int = 300) -> None:
    end = time.monotonic() + secs
    while time.monotonic() < end:
        try:
            async with s.get(f"{BASE}/api/onboarding", timeout=aiohttp.ClientTimeout(total=5)) as r:
                if r.status in (200, 401, 404):
                    return
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(2)
    sys.exit("core did not answer")


async def ha_refresh(s: aiohttp.ClientSession, refresh_token: str) -> str:
    async with s.post(f"{BASE}/auth/token", data={"grant_type": "refresh_token", "refresh_token": refresh_token,
                                                  "client_id": CLIENT_ID}) as r:
        if r.status != 200:
            sys.exit(f"token refresh failed: HTTP {r.status}")
        return (await r.json())["access_token"]


async def owner_ha(s: aiohttp.ClientSession) -> str:
    return await ha_refresh(s, _load("owner.json")["refresh_token"])


async def native_cmds(s: aiohttp.ClientSession, token: str, msgs: list[dict]) -> list[dict]:
    out = []
    async with s.ws_connect(NATIVE_WS, max_msg_size=0) as ws:
        await ws.receive_json()
        await ws.send_json({"type": "auth", "access_token": token})
        if (await ws.receive_json())["type"] != "auth_ok":
            raise PermissionError("native auth failed")
        for i, m in enumerate(msgs, start=1):
            await ws.send_json({"id": i, **m})
            while True:
                r = await ws.receive_json()
                if r.get("id") == i and r.get("type") == "result":
                    out.append(r)
                    break
    return out


async def ha_login(s: aiohttp.ClientSession, username: str, password: str) -> str:
    async with s.post(f"{BASE}/auth/login_flow", json={"client_id": CLIENT_ID, "handler": ["homeassistant", None],
                                                       "redirect_uri": f"{BASE}/?auth_callback=1"}) as r:
        flow = await r.json()
    async with s.post(f"{BASE}/auth/login_flow/{flow['flow_id']}", json={"client_id": CLIENT_ID, "username": username,
                                                                          "password": password}) as r:
        res = await r.json()
    if res.get("type") != "create_entry":
        sys.exit(f"login for {username} failed")
    async with s.post(f"{BASE}/auth/token", data={"grant_type": "authorization_code", "code": res["result"],
                                                  "client_id": CLIENT_ID}) as r:
        return (await r.json())["refresh_token"]


async def flow(s: aiohttp.ClientSession, tok: str, handler: str, answers: dict[str, dict]) -> dict:
    h = {"Authorization": f"Bearer {tok}"}
    async with s.post(f"{BASE}/api/config/config_entries/flow", json={"handler": handler}, headers=h) as r:
        step = await r.json()
    while step.get("type") in ("form", "menu"):
        sid = step["step_id"]
        if step["type"] == "menu":
            body = {"next_step_id": step["menu_options"][0]}
        else:
            names = {f["name"] for f in step.get("data_schema", [])}
            body = {k: v for k, v in answers.get(sid, answers.get("*", {})).items() if k in names}
        async with s.post(f"{BASE}/api/config/config_entries/flow/{step['flow_id']}", json=body, headers=h) as r:
            nxt = await r.json()
        if r.status != 200 or nxt.get("errors"):
            sys.exit(f"{handler} flow step {sid} rejected: {json.dumps(nxt)[:300]}")
        step = nxt
    return step


# ------------------------------------------------------------------ gateway client
class GwWs:
    """A gateway (or native) WebSocket with a reader that sorts replies and events by id."""

    def __init__(self, ws: aiohttp.ClientWebSocketResponse, hello: dict) -> None:
        self.ws, self.hello = ws, hello
        self.mid = 0
        self.results: dict[int, asyncio.Future] = {}
        self.events: dict[int, asyncio.Queue] = {}
        self.reader = asyncio.create_task(self._read())
        self.closed = asyncio.Event()

    @classmethod
    async def open(cls, s: aiohttp.ClientSession, token: str, url: str = GW_WS) -> "GwWs":
        ws = await s.ws_connect(url, max_msg_size=0)
        await ws.receive_json()
        await ws.send_json({"type": "auth", "access_token": token})
        hello = await ws.receive_json()
        if hello.get("type") != "auth_ok":
            await ws.close()
            raise PermissionError(hello.get("message") or hello.get("type"))
        return cls(ws, hello)

    async def _read(self) -> None:
        try:
            async for raw in self.ws:
                if raw.type != aiohttp.WSMsgType.TEXT:
                    break
                data = json.loads(raw.data)
                for m in data if isinstance(data, list) else [data]:
                    if m.get("type") == "result":
                        f = self.results.pop(m.get("id"), None)
                        if f and not f.done():
                            f.set_result(m)
                    elif m.get("type") == "event":
                        self.events.setdefault(m["id"], asyncio.Queue()).put_nowait(m["event"])
        finally:
            self.closed.set()

    async def call(self, msg: dict, timeout: float = 20) -> dict:
        self.mid += 1
        mid = self.mid
        fut = asyncio.get_running_loop().create_future()
        self.results[mid] = fut
        self.events.setdefault(mid, asyncio.Queue())
        await self.ws.send_json({"id": mid, **msg})
        r = await asyncio.wait_for(fut, timeout)
        r["_id"] = mid
        return r

    async def event(self, mid: int, timeout: float = 5) -> dict | None:
        try:
            return await asyncio.wait_for(self.events.setdefault(mid, asyncio.Queue()).get(), timeout)
        except asyncio.TimeoutError:
            return None

    async def drain(self, mid: int, secs: float) -> list[dict]:
        out, end = [], time.monotonic() + secs
        while (left := end - time.monotonic()) > 0:
            e = await self.event(mid, left)
            if e is None:
                break
            out.append(e)
        return out

    async def close(self) -> None:
        await self.ws.close()
        self.reader.cancel()


def code(r: dict) -> str:
    return OK if r.get("success") else (r.get("error") or {}).get("code", "?")


def tokens() -> dict[str, str]:
    return _load("link_tokens.json")


def full(lt: dict[str, str], role: str) -> str:
    """This person's token for the whole gateway: the phone app's own opens only alerts there (TEZ-1016)."""
    return lt.get(role + "_app") or lt[role]


async def rest(s: aiohttp.ClientSession, method: str, path: str, token: str | None, body: Any = None) -> tuple[int, Any]:
    h = {"Authorization": f"Bearer {token}"} if token else {}
    async with s.request(method, f"{GW}{path}" if path.startswith("/") else path, json=body, headers=h) as r:
        try:
            return r.status, await r.json(content_type=None)
        except ValueError:
            return r.status, None


async def app_session(s: aiohttp.ClientSession, username: str, password: str, client: tuple[str, str] | None = None) -> str | None:
    """Password sign-in of an app (default: the phone app) -> access token, or None when this person may not sign in."""
    cid, redir = client or (HS_CLIENT, HS_REDIR)
    import hashlib
    from urllib.parse import parse_qs, urlparse
    v = secrets.token_urlsafe(48)
    ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    f = {"client_id": cid, "redirect_uri": redir, "state": "s1", "code_challenge": ch, "code_challenge_method": "S256", "response_type": "code",
         "username": username, "password": password}
    await asyncio.sleep(0.6)
    async with s.post(f"{BASE}/api/sentinel_link/v1/auth/authorize", data=f, allow_redirects=False) as r:
        ac = parse_qs(urlparse(r.headers.get("Location", "")).query).get("code", [None])[0]
    if ac is None:
        return None
    async with s.post(f"{BASE}/api/sentinel_link/v1/auth/token", data={"grant_type": "authorization_code", "code": ac, "client_id": cid,
                                                                       "redirect_uri": redir, "code_verifier": v}) as r:
        return (await r.json(content_type=None)).get("access_token")


# ------------------------------------------------------------------ setup
async def cmd_setup() -> None:
    async with aiohttp.ClientSession() as s:
        await wait_api(s)
        if _load("owner.json") is None:
            pw = secrets.token_urlsafe(24)
            async with s.post(f"{BASE}/api/onboarding/users", json={"client_id": CLIENT_ID, "name": "GW Owner",
                                                                    "username": "gwowner", "password": pw, "language": "en"}) as r:
                if r.status != 200:
                    sys.exit(f"onboarding failed: HTTP {r.status}")
                c = (await r.json())["auth_code"]
            async with s.post(f"{BASE}/auth/token", data={"grant_type": "authorization_code", "code": c, "client_id": CLIENT_ID}) as r:
                t = await r.json()
            _save("owner.json", {"refresh_token": t["refresh_token"], "password": pw})
            h = {"Authorization": f"Bearer {t['access_token']}"}
            for step, body in (("core_config", {}), ("analytics", {}),
                               ("integration", {"client_id": CLIENT_ID, "redirect_uri": f"{BASE}/?auth_callback=1"})):
                async with s.post(f"{BASE}/api/onboarding/{step}", json=body, headers=h) as r:
                    print(f"onboarding {step}: HTTP {r.status}")
        tok = await owner_ha(s)
        users = _load("users.json", {})
        (me,) = await native_cmds(s, tok, [{"type": "auth/current_user"}])
        users["owner"] = {"user_id": me["result"]["id"], "refresh_token": _load("owner.json")["refresh_token"]}
        for role in HOUSEHOLD:
            if role in users:
                continue
            pw = secrets.token_urlsafe(18)
            groups = ["system-admin"] if role == "support" else ["system-users"]
            (u,) = await native_cmds(s, tok, [{"type": "config/auth/create", "name": f"GW {role.title()}",
                                              "group_ids": groups, "local_only": False}])
            uid = u["result"]["user"]["id"]
            (c,) = await native_cmds(s, tok, [{"type": "config/auth_provider/homeassistant/create", "user_id": uid,
                                              "username": f"gw{role}", "password": pw}])
            if not c.get("success"):
                sys.exit(f"credential for {role} failed")
            # the password stays in the container's state dir (mode 700), like owner.json; used by the Home
            # Sentinel password sign-in check when the hub cannot make "Add phone" codes (TEZ-671 step 6c)
            users[role] = {"user_id": uid, "refresh_token": await ha_login(s, f"gw{role}", pw), "password": pw}
            _save("users.json", users)
            print(f"user GW {role.title()} created ({groups[0]})")
        # areas
        (have,) = await native_cmds(s, tok, [{"type": "config/area_registry/list"}])
        existing = {a["area_id"] for a in have["result"]}
        for name in AREA_RULES:
            if name not in existing:
                await native_cmds(s, tok, [{"type": "config/area_registry/create", "name": name}])
        (devs,) = await native_cmds(s, tok, [{"type": "config/device_registry/list"}])
        upd = []
        for dv in devs["result"]:
            name = (dv.get("name_by_user") or dv.get("name") or "").lower()
            for area, keys in AREA_RULES.items():
                if any(k in name for k in keys):
                    upd.append({"type": "config/device_registry/update", "device_id": dv["id"], "area_id": area})
                    break
        res = await native_cmds(s, tok, upd) if upd else []
        print(f"device areas: {sum(1 for r in res if r.get('success'))}/{len(upd)}")
        # sentinel_link entry + API on
        (r,) = await native_cmds(s, tok, [{"type": "config_entries/get", "domain": "sentinel_link"}])
        if not r["result"]:
            b = lambda p: {f"{p}_host": "127.0.0.1", f"{p}_port": 1883, f"{p}_username": "", f"{p}_password": "", f"{p}_tls": False}  # noqa: E731
            res = await flow(s, tok, "sentinel_link", {"local_broker": b("local"), "cloud_broker": {**b("cloud"), "node_id": "p1gw"},
                                                       "features": {}})
            print("sentinel_link flow:", res.get("type"))
            await asyncio.sleep(5)
        (r,) = await native_cmds(s, tok, [{"type": "sentinel_link/set_enabled", "enabled": True}])
        print("sentinel_link API enabled:", r.get("success"))
        # Link tokens: owner first (it sets members), then everyone else
        lt = _load("link_tokens.json", {})

        (r,) = await native_cmds(s, await owner_ha(s), [{"type": "sentinel_link/client_save", "client_id": ADMIN_APP[0], "name": "GW admin app", "redirect_uris": [ADMIN_APP[1]]}])
        print("second app registered:", r.get("success"))

        async def mk(role: str, name: str, phone: bool = False, **extra: Any) -> str | None:
            """A session of another app than the phone's, whose own token opens only the phone's paths (TEZ-1016); phone=True: of the phone app.
            Not a long-lived token: a long-lived token always has a role cap now (TEZ-1017), and a capped one never opens the
            gateway. A capped token was asked for, or the person may not sign in (no role at all): a long-lived one."""
            if not extra:
                if tk := await app_session(s, "gwowner" if role == "owner" else f"gw{role}", (_load("owner.json") if role == "owner" else users[role])["password"], None if phone else ADMIN_APP):
                    return tk
                extra = {"max_role": "viewer"}
            (t,) = await native_cmds(s, await owner_ha(s), [{"type": "sentinel_link/token_create",
                                                             "user_id": users[role]["user_id"], "name": name, **extra}])
            return t["result"]["token"] if t.get("success") else None
        if "owner" not in lt:
            lt["owner"] = await mk("owner", "gw owner")
        for role, m in MEMBERS.items():
            st, _ = await rest(s, "PUT", f"/members/{users[role]['user_id']}", lt["owner"], m)
            print(f"member {role}: HTTP {st}")
        for role in HOUSEHOLD:
            if role not in lt:
                lt[role] = await mk(role, f"gw {role}", phone=role == "adult")
        if "adult_app" not in lt:      # the adult outside the phone app: refused for the role, not for the kind of token
            lt["adult_app"] = await mk("adult", "gw adult other app")
        if "adult_b" not in lt:
            lt["adult_b"] = await mk("adult", "gw adult second session", phone=True)
        if "adult_r" not in lt:
            lt["adult_r"] = await mk("adult", "gw adult revoke test")
        if "adult_capped" not in lt:
            lt["adult_capped"] = await mk("adult", "gw adult capped", max_role="viewer")
        _save("link_tokens.json", lt)
        print("Link tokens:", ", ".join(f"{k}={'yes' if v else 'NO'}" for k, v in sorted(lt.items())))
        cred = _load("relay_cred.json")
        if cred is None:
            cred = {"credential": f"p1gw-node.{secrets.token_urlsafe(24)}"}   # test value, this container only
            _save("relay_cred.json", cred)
        st1, _ = await rest(s, "PUT", "/relay_credential", lt["owner"], cred)
        st2, _ = await rest(s, "PATCH", "/settings", lt["owner"], {"relay_hosts": [RELAY_HOST]})
        print(f"relay credential: HTTP {st1}; relay host: HTTP {st2}")


# ------------------------------------------------------------------ RBAC matrix (S3 section 4) + new scopes
def svc(domain: str, service: str, **target: Any) -> dict:
    return {"type": "call_service", "domain": domain, "service": service, "target": target}


def exp(*vals: str | None) -> dict:
    return dict(zip(ROLES, vals))


H0, H1 = "2026-11-28T00:00:00Z", "2026-11-28T00:00:01Z"
CASES = [
    ("light_living_toggle", svc("light", "toggle", entity_id="light.kitchen_lights"), exp(OK, OK, OK, OK, OK, OK)),
    ("lock_front_unlock", svc("lock", "unlock", entity_id="lock.front_door"), exp(OK, OK, OK, UN, UN, CF)),
    ("lock_front_lock", svc("lock", "lock", entity_id="lock.front_door"), exp(OK, OK, OK, UN, UN, CF)),
    ("garage_open", svc("cover", "open_cover", entity_id="cover.garage_door"), exp(OK, OK, OK, UN, UN, CF)),
    ("garage_close", svc("cover", "close_cover", entity_id="cover.garage_door"), exp(OK, OK, OK, UN, UN, CF)),
    ("lights_kids_area_on", svc("light", "turn_on", area_id="kids"), exp(OK, OK, OK, OK, UN, OK)),
    ("generic_ha_on_lock", svc("homeassistant", "turn_on", entity_id="lock.front_door"), exp(OK, OK, OK, UN, UN, CF)),
    ("lock_via_service_data", {"type": "call_service", "domain": "lock", "service": "unlock",
                               "service_data": {"entity_id": "lock.front_door"}}, exp(OK, OK, OK, UN, UN, CF)),
    ("light_all_off", svc("light", "turn_off", entity_id="all"), exp(OK, OK, UN, UN, UN, UN)),
    ("script_no_area", svc("script", "turn_on", entity_id="script.gw_lights_off"), exp(OK, OK, OK, UN, UN, UN)),
    ("restart_targetless", {"type": "call_service", "domain": "homeassistant", "service": "restart"},
     exp(None, None, UN, UN, UN, UN)),
    ("config_entries_get", {"type": "config_entries/get"}, exp(OK, OK, OK, UN, UN, OK)),
    ("device_registry_list", {"type": "config/device_registry/list"}, exp(OK, OK, OK, UN, UN, OK)),
    ("render_template", {"type": "render_template", "template": "{{ states | count }}"}, exp(OK, OK, UN, UN, UN, UN)),
    ("history_lock", {"type": "history/stream", "entity_ids": ["lock.front_door"], "start_time": H0, "end_time": H1},
     exp(OK, OK, OK, UN, UN, OK)),
    ("history_kids_light", {"type": "history/stream", "entity_ids": ["light.bed_light"], "start_time": H0, "end_time": H1},
     exp(OK, OK, OK, OK, UN, OK)),
    # S3 refused this for every scoped role (F4). With R3 the stream is filtered per event, so scoped roles that
    # may read history now get their own rows only (checked in `rules`); Guest still has no history at all.
    ("logbook_everything", {"type": "logbook/event_stream", "start_time": H0, "end_time": H1}, exp(OK, OK, OK, OK, UN, OK)),
    ("users_create", {"type": "config/auth/create", "name": "GW should not exist"}, exp(NA, NA, NA, NA, NA, NA)),
    ("http_config", {"type": "http/config"}, exp(NA, NA, NA, NA, NA, NA)),
    ("subscribe_events_all", {"type": "subscribe_events"}, exp(NA, NA, NA, NA, NA, NA)),
    ("execute_script", {"type": "execute_script", "sequence": []}, exp(NA, NA, NA, NA, NA, NA)),
]
# New scopes (per-member areas, entity grants and denies, per-command deny) and G1 gates
NEG = [
    ("child_entity_grant_outside_area", svc("light", "toggle", entity_id="light.office_rgbw_lights"), {"child": OK, "guest": UN}),
    ("child_lock_in_own_area_domain", svc("lock", "unlock", entity_id="lock.front_door"), {"child": UN}),
    ("child_climate_in_kids_area", svc("climate", "set_temperature", area_id="kids", temperature=20), {"child": UN}),
    ("guest_kids_light", svc("light", "toggle", entity_id="light.bed_light"), {"guest": UN}),
    ("nscope_denied_entity", svc("light", "toggle", entity_id="light.kitchen_lights"), {"nscope": UN}),
    ("nscope_area_light", svc("light", "toggle", entity_id="light.ceiling_lights"), {"nscope": OK}),
    ("nscope_outside_area", svc("light", "toggle", entity_id="light.bed_light"), {"nscope": UN}),
    ("nscope_command_denied", {"type": "config_entries/get"}, {"nscope": UN, "adult": OK}),
    ("agent_camera_hidden", svc("camera", "turn_on", entity_id="camera.demo_camera"), {"agent": UN}),
    ("agent_blind_ok", svc("cover", "open_cover", entity_id="cover.living_room_window"), {"agent": OK}),
    ("brands_proxy_off", {"type": "brands/access_token"}, {"owner": NA, "support": NA}),
    ("map_tiles_off", {"type": "map_tiles/access_token"}, {"owner": NA, "support": NA}),
    ("unroled_diagnostics", {"type": "diagnostics/list"}, {"owner": OK, "support": OK, "adult": UN, "agent": UN}),
    ("unroled_usage_prediction", {"type": "usage_prediction/common_control"}, {"owner": OK, "adult": UN}),
    ("cloud_status_refused", {"type": "cloud/status"}, {"owner": NA, "support": NA}),
    ("events_logging_changed", {"type": "subscribe_events", "event_type": "logging_changed"},
     {"owner": OK, "child": UN, "guest": UN}),
    ("events_state_changed", {"type": "subscribe_events", "event_type": "state_changed"}, {"owner": UN, "adult": UN}),
    ("events_themes", {"type": "subscribe_events", "event_type": "themes_updated"}, {"child": OK, "guest": OK}),
    ("guest_statistics", {"type": "recorder/statistics_during_period", "statistic_ids": ["sensor.outside_temperature"],
                          "start_time": H0, "period": "hour"}, {"guest": UN}),
]
# Allowlist 1.1 (TEZ-670 P3, plan 3.4): G-1 traces, G-2 blueprints owner/support only; G-3/G-4 refused for everyone;
# R6 (G-5): a scoped role may run a routine only if everything it acts on is in scope. `nscope` is an adult limited to
# the living area. gw_lights_off turns off ALL lights (also kids/garage); gw_living_off (made by r6_fixture) only
# the living-room ceiling lights. The agent has no script/automation control, so R6's confirmation branch is covered
# by the unit tests until P5 gives it one.
NEG += [
    ("g1_trace_list", {"type": "trace/list", "domain": "automation"}, {"owner": OK, "support": OK, "adult": UN,
                                                                       "agent": UN}),
    ("g1_trace_contexts", {"type": "trace/contexts", "domain": "automation"}, {"owner": OK, "adult": UN}),
    ("g2_blueprint_list", {"type": "blueprint/list", "domain": "automation"}, {"owner": OK, "adult": UN, "agent": UN}),
    ("g3_trigger_platforms", {"type": "trigger_platforms/subscribe"}, {"owner": NA, "support": NA}),
    ("g3_condition_platforms", {"type": "condition_platforms/subscribe"}, {"owner": NA, "support": NA}),
    ("g4_blueprint_import", {"type": "blueprint/import", "url": "https://example.invalid/a.yaml"},
     {"owner": NA, "support": NA}),
    ("g4_blueprint_save", {"type": "blueprint/save", "domain": "automation", "path": "x/y.yaml", "yaml": "a: 1"},
     {"owner": NA}),
    ("r6_script_all_lights_scoped", svc("script", "turn_on", entity_id="script.gw_lights_off"),
     {"nscope": NA, "adult": OK, "owner": OK}),
    ("r6_script_in_scope", svc("script", "turn_on", entity_id="script.gw_living_off"), {"nscope": OK, "adult": OK}),
    ("r6_script_own_service", {"type": "call_service", "domain": "script", "service": "gw_lights_off",
                               "target": {"entity_id": "script.gw_lights_off"}}, {"nscope": NA}),
]


async def r6_fixture(s: aiohttp.ClientSession) -> None:
    """script.gw_living_off (in the living area only), written as the owner through the hub core's own config API."""
    tok = await owner_ha(s)
    body = {"alias": "GW living off", "sequence": [{"action": "light.turn_off",
                                                    "target": {"entity_id": "light.ceiling_lights"}}]}
    async with s.post(f"{BASE}/api/config/script/config/gw_living_off", json=body,
                      headers={"Authorization": f"Bearer {tok}"}) as r:
        check("r6 fixture script saved", r.status == 200, r.status)
    await asyncio.sleep(2)
    # both scripts in the living area, so nscope's scope check passes the script itself and R6 decides
    res = await native_cmds(s, tok, [{"type": "config/entity_registry/update", "entity_id": e, "area_id": "living"}
                                     for e in ("script.gw_living_off", "script.gw_lights_off")])
    check("r6 fixture scripts in the living area", all(x.get("success") for x in res), [x.get("success") for x in res])


VIS = ("lock.", "camera.", "cover.garage_door", "alarm_control_panel.", "person.", "light.bed_light", "light.kitchen_lights")


async def run_cases(s: aiohttp.ClientSession, token: str, role: str, cases: list, key: str) -> dict:
    out: dict[str, Any] = {}
    gw = await GwWs.open(s, token)
    try:
        for name, msg, expect in cases:
            want = expect.get(key)
            if want is None:
                continue
            r = await gw.call(msg)
            got = code(r)
            passed = got not in (NA, UN, CF)
            out[name] = {"want": want, "got": got, "pass": (want == OK and passed) or want == got}
    finally:
        await gw.close()
    return out


async def cmd_rbac() -> None:
    print("== RBAC matrix through the real gateway (S3's 21 cases x 6 roles)")
    lt = tokens()
    res: dict[str, Any] = {"matrix": {}, "visible": {}, "neg": {}}
    async with aiohttp.ClientSession() as s:
        for role in ROLES:
            res["matrix"][role] = await run_cases(s, full(lt, role), role, CASES, role)
            gw = await GwWs.open(s, full(lt, role))
            r = await gw.call({"type": "get_states"})
            ids = [x["entity_id"] for x in r.get("result") or []]
            v = {"count": len(ids), **{p: sum(1 for e in ids if e.startswith(p)) for p in VIS}}
            sub = await gw.call({"type": "subscribe_entities", "entity_ids": ["lock.front_door"]})
            ev = await gw.event(sub["_id"])
            v["subscribe_lock_only"] = len((ev or {}).get("a", {}))
            res["visible"][role] = v
            await gw.close()
        await r6_fixture(s)
        for who in ("owner", "support", "adult", "child", "guest", "agent", "nscope"):
            res["neg"][who] = await run_cases(s, full(lt, who), who, NEG, who)
    cells = 0
    print(f"{'case':24}" + "".join(f"{r:>10}" for r in ROLES))
    for name, _m, _e in CASES:
        row = f"{name:24}"
        for role in ROLES:
            c = res["matrix"][role].get(name)
            if c is None:
                row += f"{'-':>10}"
                continue
            cells += 1
            row += f"{('PASS ' if c['pass'] else 'FAIL ') + c['got'][:3]:>10}"
            if not c["pass"]:
                FAILS.append(f"rbac:{name}:{role}")
        print(row)
    print(f"cells: {cells} (+ {sum(1 for _n, _m, e in CASES for r in ROLES if e.get(r) is None)} not sent by design)")
    print("visible through the gateway:")
    for role in ROLES:
        v = res["visible"][role]
        print(f"  {role:8} total {v['count']:4}  " + "  ".join(f"{p}{v[p]}" for p in VIS) + f"  subscribe(lock only)->{v['subscribe_lock_only']}")
    vis = res["visible"]
    check("owner and support see everything", vis["owner"]["count"] == vis["support"]["count"] > 0)
    check("adult sees no person entity", vis["adult"]["person."] == 0 and vis["adult"]["lock."] > 0)
    check("child and guest see no lock, camera, alarm, person or garage", all(
        vis[r][p] == 0 for r in ("child", "guest") for p in ("lock.", "camera.", "cover.garage_door", "alarm_control_panel.", "person.")))
    check("agent sees no camera", vis["agent"]["camera."] == 0)
    check("child/guest subscribe(lock only) gets nothing (R2)", vis["child"]["subscribe_lock_only"] == 0 == vis["guest"]["subscribe_lock_only"])
    print("negative cases for the new scopes:")
    for who, rows in res["neg"].items():
        for name, c in rows.items():
            check(f"neg {name} [{who}] want {c['want']}", c["pass"], c["got"])
    # auth refusals
    async with aiohttp.ClientSession() as s:
        gw = await GwWs.open(s, lt["adult"])
        r = await gw.call(svc("light", "toggle", entity_id="light.kitchen_lights"))
        check("the phone app's token controls nothing on this socket (TEZ-1016)", code(r) == UN, code(r))
        await gw.close()
        for label, tok in (("capped Link token", lt["adult_capped"]), ("user with no gateway role", lt["nomember"]),
                           ("garbage token", "sll_000000000000.notarealtokenvalue000000"), ("HA access token", await owner_ha(s))):
            try:
                gw = await GwWs.open(s, tok)
                await gw.close()
                check(f"auth refused: {label}", False, "auth_ok")
            except PermissionError:
                check(f"auth refused: {label}", True)
    RESULTS["rbac"] = res


# ------------------------------------------------------------------ the five rules against real HA
async def cmd_rules() -> None:
    print("== The five S3 rules against real HA")
    lt = tokens()
    users = _load("users.json")
    async with aiohttp.ClientSession() as s:
        owner = await GwWs.open(s, lt["owner"])
        child = await GwWs.open(s, lt["child"])
        # R1: area target filtered to the service's domain
        r = await child.call(svc("light", "turn_on", area_id="kids"))
        check("R1 child light.turn_on area kids passes (thermostat in the area not checked)", r.get("success"), code(r))
        r = await child.call(svc("climate", "set_temperature", area_id="kids", temperature=21))
        check("R1 child climate service on the same area refused", code(r) == UN, code(r))
        r = await child.call(svc("homeassistant", "turn_on", area_id="kids"))
        check("R1 generic homeassistant.turn_on keeps all domains (thermostat checked, refused)", code(r) == UN, code(r))
        # R2: never an empty filter
        r = await child.call({"type": "subscribe_entities", "entity_ids": ["lock.front_door"]})
        ev = await child.event(r["_id"])
        check("R2 child subscribe_entities [lock] -> empty, not everything", r.get("success") and len((ev or {}).get("a", {})) == 0,
              len((ev or {}).get("a", {})))
        allv = await child.call({"type": "get_states"})
        n_child = len(allv.get("result") or [])
        r = await child.call({"type": "subscribe_entities", "entity_ids": []})
        ev = await child.event(r["_id"])
        check("R2 child subscribe_entities [] -> own scope only", len((ev or {}).get("a", {})) == n_child,
              f"{len((ev or {}).get('a', {}))} vs {n_child}")
        await child.call({"type": "unsubscribe_events", "subscription": r["_id"]})
        # R3: logbook and history filtered per event
        t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 5))
        for svcname in ("unlock", "lock"):
            await owner.call(svc("lock", svcname, entity_id="lock.front_door"))
        await owner.call(svc("light", "toggle", entity_id="light.bed_light"))
        await asyncio.sleep(2)
        t1 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 1))

        async def logbook_rows(gw: GwWs, **kw: Any) -> list[dict]:
            r = await gw.call({"type": "logbook/event_stream", "start_time": t0, "end_time": t1, **kw})
            if not r.get("success"):
                return [{"_error": code(r)}]
            rows: list[dict] = []
            for ev in await gw.drain(r["_id"], 3):
                rows += ev.get("events") or []
            return rows
        orows = await logbook_rows(owner)
        crows = await logbook_rows(child)
        check("R3 owner logbook has the lock rows", any(x.get("entity_id") == "lock.front_door" for x in orows), len(orows))
        check("R3 child logbook has no lock rows", not any(x.get("entity_id") == "lock.front_door" for x in crows)
              and not any("_error" in x for x in crows), [x.get("entity_id") for x in crows][:8])
        check("R3 child logbook keeps its own rows", any(x.get("entity_id") == "light.bed_light" for x in crows),
              [x.get("entity_id") for x in crows][:8])
        crows2 = await logbook_rows(child, entity_ids=[])
        check("R3/R2 child logbook with entity_ids [] is filtered, not everything",
              not any(x.get("entity_id") == "lock.front_door" for x in crows2), len(crows2))
        r = await child.call({"type": "history/stream", "entity_ids": ["light.bed_light"], "start_time": t0, "end_time": t1})
        hist = await child.drain(r["_id"], 2)
        keys = set().union(*[set((e.get("states") or {}).keys()) for e in hist]) if hist else set()
        check("R3 child history stream carries only its entity", r.get("success") and keys <= {"light.bed_light"}, keys)
        r = await child.call({"type": "history/stream", "entity_ids": ["light.bed_light", "lock.front_door"], "start_time": t0, "end_time": t1})
        check("R3 child history asking for an out-of-scope id is refused", code(r) == UN, code(r))
        # R4: resubscribe when a registry changes
        r = await child.call({"type": "subscribe_entities"})
        mid = r["_id"]
        first = await child.event(mid)
        start = set((first or {}).get("a", {}))
        (er_,) = await native_cmds(s, await owner_ha(s), [{"type": "config/entity_registry/get", "entity_id": "light.living_room_rgbww_lights"}])
        dev = (er_.get("result") or {}).get("device_id")
        target = "light.living_room_rgbww_lights"
        check("R4 setup: the living-room light starts in the child's scope", target in start, sorted(start)[:5])
        await native_cmds(s, await owner_ha(s), [{"type": "config/device_registry/update", "device_id": dev, "area_id": "garage"}])
        got_r = False
        for ev in await child.drain(mid, 4):
            if target in (ev.get("r") or []):
                got_r = True
        check("R4 device moved out of the child's areas -> removed from the live subscription", got_r)
        r2 = await owner.call(svc("light", "toggle", entity_id=target))
        leaked = any(target in (e.get("a") or {}) or target in (e.get("c") or {}) for e in await child.drain(mid, 2))
        check("R4 ...and its changes no longer stream to the child", r2.get("success") and not leaked)
        await native_cmds(s, await owner_ha(s), [{"type": "config/device_registry/update", "device_id": dev, "area_id": "living"}])
        back = any(target in (e.get("a") or {}) for e in await child.drain(mid, 4))
        check("R4 device moved back -> added again without a client resubscribe", back)
        # R5: subscribe_events named types only; registry events filtered by scope
        r = await child.call({"type": "subscribe_events"})
        check("R5 subscribe_events without a type refused", code(r) == NA, code(r))
        r = await child.call({"type": "subscribe_events", "event_type": "entity_registry_updated"})
        emid = r["_id"]
        check("R5 child may subscribe to entity_registry_updated (filtered)", r.get("success"), code(r))
        ho = await owner_ha(s)
        await native_cmds(s, ho, [{"type": "config/entity_registry/update", "entity_id": "cover.garage_door", "name": "GW Garage"}])
        await native_cmds(s, ho, [{"type": "config/entity_registry/update", "entity_id": "light.bed_light", "name": "GW Bed"}])
        evs = await child.drain(emid, 3)
        named = [((e.get("data") or {}).get("entity_id")) for e in evs]
        check("R5 child gets the in-scope registry event and not the garage door's", "light.bed_light" in named and "cover.garage_door" not in named, named)
        await native_cmds(s, ho, [{"type": "config/entity_registry/update", "entity_id": "cover.garage_door", "name": None},
                                  {"type": "config/entity_registry/update", "entity_id": "light.bed_light", "name": None}])
        o = await owner.call({"type": "subscribe_events", "event_type": "entity_registry_updated"})
        await native_cmds(s, ho, [{"type": "config/entity_registry/update", "entity_id": "cover.garage_door", "name": "GW Garage2"}])
        oev = await owner.drain(o["_id"], 2)
        check("R5 owner gets every registry event", any((e.get("data") or {}).get("entity_id") == "cover.garage_door" for e in oev))
        await native_cmds(s, ho, [{"type": "config/entity_registry/update", "entity_id": "cover.garage_door", "name": None}])
        # unsubscribe of a filtered (child-connection) subscription
        r = await child.call({"type": "unsubscribe_events", "subscription": emid})
        check("unsubscribe of a filtered subscription works", r.get("success"), code(r))
        r = await child.call({"type": "unsubscribe_events", "subscription": 999999})
        check("unsubscribe of an unknown subscription is HA's own not_found", code(r) == "not_found", code(r))
        await owner.close()
        await child.close()
        # a revoked session ends the socket; a member change ends it too
        ad = await GwWs.open(s, lt["adult_r"])
        (tl,) = await native_cmds(s, await owner_ha(s), [{"type": "sentinel_link/tokens"}])
        # an app session has no name (TEZ-1017): setup signs in for this one last, so it is the adult's newest. The wrong one would leave the socket open
        mine = [t for t in (tl.get("result") or {}).get("tokens") or [] if t.get("user_id") == users["adult"]["user_id"] and t.get("kind") == "refresh"]
        tid = max(mine, key=lambda t: t.get("created") or 0)["id"] if mine else None
        check("revoke test token found", tid is not None)
        if tid:
            await native_cmds(s, await owner_ha(s), [{"type": "sentinel_link/token_revoke", "token_id": tid}])
            try:
                await asyncio.wait_for(ad.closed.wait(), 5)
                check("revoked Link token closes its gateway socket", True)
            except asyncio.TimeoutError:
                check("revoked Link token closes its gateway socket", False)
            lt.pop("adult_r", None)
        gch = await GwWs.open(s, lt["guest"])
        st_, _ = await rest(s, "PUT", f"/members/{users['guest']['user_id']}", lt["owner"], {"role": "guest", "areas": ["living", "kids"]})
        try:
            await asyncio.wait_for(gch.closed.wait(), 5)
            check("a member change closes that user's sockets (reconnect with the new scope)", st_ == 200)
        except asyncio.TimeoutError:
            check("a member change closes that user's sockets (reconnect with the new scope)", False)
        await rest(s, "PUT", f"/members/{users['guest']['user_id']}", lt["owner"], MEMBERS["guest"])
        st_, _ = await rest(s, "PUT", f"/members/{users['guest']['user_id']}", lt["adult_app"], {"role": "owner"})
        check("only the owner can assign roles", st_ == 403, st_)
        st_, b_ = await rest(s, "PUT", f"/members/{users['guest']['user_id']}", lt["adult"], {"role": "owner"})
        check("the phone app's token does not open the members at all (TEZ-1016)", st_ == 403 and "phone_token" in str(b_), (st_, b_))
        # map tiles: off by default, on when the owner turns maps on
        gw = await GwWs.open(s, lt["owner"])
        await rest(s, "PATCH", "/settings", lt["owner"], {"maps_enabled": True})
        gw2 = await GwWs.open(s, lt["owner"])
        r = await gw2.call({"type": "map_tiles/access_token"})
        check("maps on: map_tiles/access_token passes for the owner", code(r) not in (NA, UN), code(r))
        await rest(s, "PATCH", "/settings", lt["owner"], {"maps_enabled": False})
        r = await gw2.call({"type": "map_tiles/access_token"})
        check("maps off again: refused", code(r) == NA, code(r))
        await gw.close()
        await gw2.close()
    _save("link_tokens.json", lt)


# ------------------------------------------------------------------ mobile_app + notify path
class MockRelay:
    def __init__(self) -> None:
        self.got: list[dict] = []
        self.delay = 0.0
        self.event = asyncio.Event()

    async def handle(self, request: web.Request) -> web.Response:
        body = await request.read()
        self.got.append({"t": time.monotonic(), "path": request.path, "qs": request.query_string,
                         "auth": request.headers.get("Authorization"), "body": body})
        self.event.set()
        if self.delay:
            await asyncio.sleep(self.delay)
        return web.json_response({"ok": True})

    async def start(self) -> web.AppRunner:
        app = web.Application()
        app.router.add_post("/{tail:.*}", self.handle)
        runner = web.AppRunner(app)
        await runner.setup()
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(os.path.join(CERTS, "relay.pem"), os.path.join(CERTS, "relay.key"))
        await web.TCPSite(runner, "127.0.0.1", RELAY_PORT, ssl_context=ctx).start()
        return runner

    async def wait(self, n: int, secs: float) -> bool:
        end = time.monotonic() + secs
        while len(self.got) < n and time.monotonic() < end:
            self.event.clear()
            try:
                await asyncio.wait_for(self.event.wait(), max(0.05, end - time.monotonic()))
            except asyncio.TimeoutError:
                break
        return len(self.got) >= n


def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


async def cmd_mobile() -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    print("== mobile_app proxy and notify path")
    lt = tokens()
    cred = _load("relay_cred.json")["credential"]
    relay = MockRelay()
    runner = await relay.start()
    relay_url = f"https://{RELAY_HOST}:{RELAY_PORT}/push/v1/send"
    async with aiohttp.ClientSession() as s:
        reg = {"app_id": "solutions.tez.homesentinel.p1gw", "app_name": "Home Sentinel (P1 test)", "app_version": "0.1",
               "device_name": "P1GW Phone", "manufacturer": "Tez", "model": "Test", "os_name": "Android",
               "os_version": "13", "supports_encryption": False,
               "app_data": {"push_url": relay_url, "push_token": "tok-p1gw-1", "push_websocket_channel": True,
                            "sentinel_push_e2e": True}}
        st, body = await rest(s, "POST", "/mobile_app/registrations", lt["adult"], {**reg, "app_data": {**reg["app_data"], "push_url": "https://evil.example/push"}})
        check("registration with a non-Tez relay push_url refused", st == 400, st)
        st, body = await rest(s, "POST", "/mobile_app/registrations", lt["agent"], reg)
        check("agent cannot register a phone", st == 403, st)
        st, body = await rest(s, "POST", "/mobile_app/registrations", None, reg)
        check("registration needs a token", st == 401, st)
        st, body = await rest(s, "POST", "/mobile_app/registrations", lt["adult"], reg)
        ok = check("adult registers through the gateway", st == 201 and bool(body.get("webhook_id")), st)
        if not ok:
            await runner.cleanup()
            return
        wid, key = body["webhook_id"], b64u_dec(body["sentinel_push_key"])
        check("sealing on by default (key returned once)", body.get("sentinel_push_sealed") is True and len(key) == 32)
        _save("mobile.json", {"webhook_id": wid})
        wh = f"/mobile_app/webhook/{wid}"
        await asyncio.sleep(3)
        st, cfg = await rest(s, "POST", wh, lt["adult"], {"type": "get_config"})
        check("webhook get_config through the proxy", st == 200 and "components" in (cfg or {}), st)
        check("get_config has the hub's home location and the person-link flag",
              {"latitude", "longitude", "elevation"} <= set(cfg or {}) and isinstance((cfg or {}).get("sentinel_person_linked"), bool), sorted(cfg or {}))
        st, _ = await rest(s, "POST", wh, lt["adult"], {"type": "register_sensor", "data": {
            "device_class": "battery", "name": "Battery Level", "state": 87, "type": "sensor",
            "unique_id": "battery_level", "unit_of_measurement": "%", "state_class": "measurement"}})
        check("register_sensor through the proxy", st in (200, 201), st)
        st, _ = await rest(s, "POST", wh, lt["adult"], {"type": "update_sensor_states", "data": [
            {"state": 64, "type": "sensor", "unique_id": "battery_level"}]})
        check("update_sensor_states through the proxy", st == 200, st)
        st, _ = await rest(s, "POST", wh, lt["adult"], {"type": "update_location", "data": {"gps": [12.97, 77.59], "gps_accuracy": 20}})
        check("update_location through the proxy", st == 200, st)
        await asyncio.sleep(2)
        ow = await GwWs.open(s, lt["owner"])
        states = {x["entity_id"]: x for x in (await ow.call({"type": "get_states"}))["result"]}
        batt = next((v for k, v in states.items() if k.startswith("sensor.p1gw_phone") and "battery" in k), None)
        check("phone sensor exists in HA with the pushed value", batt is not None and batt["state"] == "64", batt and batt["state"])
        check("phone device_tracker exists in HA", any(k.startswith("device_tracker.p1gw_phone") for k in states))
        # TEZ-671 step 3 (Home Sentinel): what the app sends. Zone name only (D-P6 a), a binary sensor, a sensor the
        # hub does not know (the app re-registers on not_registered), and a renamed phone.
        st, _ = await rest(s, "POST", wh, lt["adult"], {"type": "register_sensor", "data": {
            "type": "binary_sensor", "unique_id": "charging", "name": "Charging", "state": False, "device_class": "battery_charging"}})
        check("register_sensor binary_sensor through the proxy", st in (200, 201), st)
        st, ans = await rest(s, "POST", wh, lt["adult"], {"type": "update_sensor_states", "data": [
            {"type": "binary_sensor", "unique_id": "charging", "state": True},
            {"type": "sensor", "unique_id": "network_type", "state": "wifi"}]})
        check("update_sensor_states answers per sensor, not_registered for an unknown one",
              st == 200 and (ans or {}).get("charging", {}).get("success") is True
              and ((ans or {}).get("network_type", {}).get("error") or {}).get("code") == "not_registered", ans)
        zone_states = []
        for zone in ("home", "not_home"):
            st, _ = await rest(s, "POST", wh, lt["adult"], {"type": "update_location", "data": {"location_name": zone}})
            check(f"update_location zone-only ({zone}) through the proxy", st == 200, st)
            await asyncio.sleep(1.5)
            cur = {x["entity_id"]: x for x in (await ow.call({"type": "get_states"}))["result"]}
            trk = next((v for k, v in cur.items() if k.startswith("device_tracker.p1gw_phone")), None)
            zone_states.append(trk and trk["state"])
            if zone == "home":
                chg = next((v for k, v in cur.items() if k.startswith("binary_sensor.p1gw_phone") and "charging" in k), None)
                check("phone binary sensor exists in HA with the pushed value", chg is not None and chg["state"] == "on", chg and chg["state"])
        check("device_tracker follows the zone name (home, then not_home)", zone_states == ["home", "not_home"], zone_states)
        st, upd = await rest(s, "POST", wh, lt["adult"], {"type": "update_registration", "data": {
            "app_version": "0.2.0", "device_name": "Renamed phone", "manufacturer": "Tez", "model": "T1", "os_version": "16"}})
        check("update_registration (rename, new version) through the proxy",
              st == 200 and (upd or {}).get("device_name") == "Renamed phone" and (upd or {}).get("app_version") == "0.2.0", upd)
        # scoping (S4 point 2): not this session's device answers like an unknown webhook
        for label, tok, want in (("another user", lt["owner"], 404), ("same user, another session", lt["adult_b"], 404),
                                 ("no token", None, 401)):
            st, _ = await rest(s, "POST", wh, tok, {"type": "get_config"})
            check(f"webhook refused for {label}", st == want, st)
        st, _ = await rest(s, "POST", f"/mobile_app/webhook/{'0' * 64}", lt["adult"], {"type": "get_config"})
        check("unknown webhook id -> 404", st == 404, st)
        st, _ = await rest(s, "POST", wh, lt["adult"], {"type": "encrypted", "encrypted": True, "encrypted_data": "x"})
        check("encrypted webhook body refused through the gateway", st == 400, st)
        st, _ = await rest(s, "POST", wh, lt["adult"], {"type": "enable_encryption"})
        check("enable_encryption refused through the gateway", st == 400, st)
        st, _ = await rest(s, "POST", wh, lt["adult"], {"type": "update_registration", "data": {
            "app_version": "0.2", "app_data": {"push_url": "https://evil.example/x", "push_token": "t"}}})
        check("update_registration to a non-Tez push_url refused", st == 400, st)
        # HA 2026.11.3 requires app_version, device_name, manufacturer and model here; it answers an update without
        # them with 200 "{}" and keeps the old registration. The gateway must then keep the old relay URL too.
        upd = {"app_version": "0.2", "device_name": reg["device_name"], "manufacturer": reg["manufacturer"],
               "model": reg["model"], "os_version": reg["os_version"]}
        st, ub = await rest(s, "POST", wh, lt["adult"], {"type": "update_registration", "data": {
            **upd, "app_data": {"push_url": relay_url + "?v=2", "push_token": "tok-p1gw-2"}}})
        check("update_registration with a Tez relay URL passes (still via the hook)", st == 200 and bool(ub), st)
        st, ub = await rest(s, "POST", wh, lt["adult"], {"type": "update_registration", "data": {
            "app_version": "0.3", "app_data": {"push_url": relay_url + "?v=ignored", "push_token": "tok-p1gw-x"}}})
        check("incomplete update_registration: HA ignores it ({}), so does the gateway", st == 200 and ub == {}, (st, ub))
        await asyncio.sleep(1)
        # remote push, sealed
        svc_name = "mobile_app_p1gw_phone"
        t = time.monotonic()
        r = await ow.call({"type": "call_service", "domain": "notify", "service": svc_name,
                           "service_data": {"message": "Front door opened", "title": "Door", "data": {"tag": "door"}}})
        call_ms = (time.monotonic() - t) * 1000
        check("owner notify call succeeds", r.get("success"), code(r))
        got = await relay.wait(1, 10)
        check("relay received the push", got)
        if got:
            g = relay.got[-1]
            d = json.loads(g["body"])
            check("relay request carries the node credential", g["auth"] == f"Bearer {cred}")
            check("relay request goes to the device's registered relay URL (the accepted update's)",
                  g["path"] == "/push/v1/send" and g["qs"] == "v=2", (g["path"], g["qs"]))
            check("relay sees ciphertext only", "enc" in d and b"Front door" not in g["body"] and b"Door" not in g["body"])
            check("push_token and webhook id kept for routing", d.get("push_token") == "tok-p1gw-2"
                  and d.get("registration_info", {}).get("webhook_id") == wid,
                  f"push_token={d.get('push_token')!r} webhook_match={d.get('registration_info', {}).get('webhook_id') == wid}")
            sealed = b64u_dec(d["enc"])
            plain = json.loads(AESGCM(key).decrypt(sealed[:12], sealed[12:], wid.encode()))
            check("phone key opens it: message, title, data intact", plain.get("message") == "Front door opened"
                  and plain.get("title") == "Door" and plain.get("data", {}).get("tag") == "door", plain)
        # HA doesn't wait for a slow relay
        relay.delay = 8.0
        n0 = len(relay.got)
        t = time.monotonic()
        r = await ow.call({"type": "call_service", "domain": "notify", "service": svc_name, "service_data": {"message": "slow"}})
        slow_ms = (time.monotonic() - t) * 1000
        check("relay answering in 8 s: HA's notify call returns at once (<1 s)", r.get("success") and slow_ms < 1000, f"{slow_ms:.0f} ms")
        check("...and the push still reaches the relay", await relay.wait(n0 + 1, 10))
        relay.delay = 0
        RESULTS["notify"] = {"call_ms": round(call_ms, 1), "call_ms_slow_relay": round(slow_ms, 1)}
        # HA 2026.11.3's mobile_app notify logs a push_url error and still answers the service call with success
        # (notify.py catches HomeAssistantError), so the hook's refusal shows as: relay gets nothing, drop counted.
        async def dropped() -> int:
            _, b = await rest(s, "GET", "/status", lt["owner"])
            return int(((b or {}).get("metrics") or {}).get("push_dropped", -1))

        # too large for FCM once sealed: the hook refuses it (413), the relay gets nothing
        n0, d0 = len(relay.got), await dropped()
        r = await ow.call({"type": "call_service", "domain": "notify", "service": svc_name, "service_data": {"message": "x" * 3600}})
        await asyncio.sleep(1)
        d1 = await dropped()
        check("too large to seal under FCM's 4 KB: refused by the hook, nothing sent", d1 == d0 + 1 and len(relay.got) == n0,
              f"dropped {d0}->{d1}, relay {n0}->{len(relay.got)}")
        # no relay credential: the hook refuses (503), nothing sent
        await rest(s, "DELETE", "/relay_credential", lt["owner"])
        r = await ow.call({"type": "call_service", "domain": "notify", "service": svc_name, "service_data": {"message": "nocred"}})
        await asyncio.sleep(1)
        d2 = await dropped()
        check("no relay credential: refused by the hook, nothing sent", d2 == d1 + 1 and len(relay.got) == n0,
              f"dropped {d1}->{d2}, relay {n0}->{len(relay.got)}")
        # TEZ-671 plan 7.2: tez-update writes the credential file on the host and calls the admin-only reload service
        async def cred_loaded() -> bool | None:
            _, b = await rest(s, "GET", "/status", lt["owner"])
            return (b or {}).get("relay_credential")
        cred_file = "/gw/node/config/.storage/sentinel_link.relay_credential"
        fd = os.open(cred_file + ".e2e", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(cred + "\n")
        os.replace(cred_file + ".e2e", cred_file)
        check("file written on the host: not loaded before the reload", await cred_loaded() is False)
        users = _load("users.json", {})
        adult_ha = await ha_refresh(s, users["adult"]["refresh_token"])
        (r,) = await native_cmds(s, adult_ha, [{"type": "call_service", "domain": "sentinel_link",
                                                "service": "relay_credential_reload"}])
        # HA answers a non-admin call to an admin service with home_assistant_error "Unauthorized"
        check("relay_credential_reload refused for a non-admin hub user", not r.get("success")
              and "unauthorized" in json.dumps(r.get("error") or {}).lower() and await cred_loaded() is False, code(r))
        (r,) = await native_cmds(s, await owner_ha(s), [{"type": "call_service", "domain": "sentinel_link",
                                                         "service": "relay_credential_reload"}])
        check("relay_credential_reload by an admin loads the file, no restart", r.get("success") and await cred_loaded() is True,
              code(r))
        n0 = len(relay.got)
        r = await ow.call({"type": "call_service", "domain": "notify", "service": svc_name, "service_data": {"message": "reloaded"}})
        check("after the reload a push reaches the relay with the credential", await relay.wait(n0 + 1, 10)
              and relay.got[-1].get("auth") == f"Bearer {cred}", relay.got[-1].get("auth", "")[:20] if relay.got else None)
        # push hook is loopback + secret path only
        st, _ = await rest(s, "POST", f"{BASE}/api/sentinel_link/v1/gateway/push/not-a-hook", None, {"message": "x"})
        check("unknown push hook -> 404", st == 404, st)
        # local push channel (S4 point 4) through the gateway
        ad = await GwWs.open(s, lt["adult"])
        ch = await ad.call({"type": "mobile_app/push_notification_channel", "webhook_id": wid, "support_confirm": True})
        check("adult opens the local push channel for its own device", ch.get("success"), code(ch))
        cw = await GwWs.open(s, lt["child"])
        r = await cw.call({"type": "mobile_app/push_notification_channel", "webhook_id": wid})
        check("child cannot open another member's push channel", code(r) == UN, code(r))
        await cw.close()
        n0 = len(relay.got)
        r = await ow.call({"type": "call_service", "domain": "notify", "service": svc_name, "service_data": {"message": "local hello"}})
        ev = await ad.event(ch["_id"], 5)
        check("local push arrives on the gateway channel", (ev or {}).get("message") == "local hello", ev)
        if ev and ev.get("hass_confirm_id"):
            c = await ad.call({"type": "mobile_app/push_notification_confirm", "webhook_id": wid, "confirm_id": ev["hass_confirm_id"]})
            check("local push confirmed through the gateway", c.get("success"), code(c))
        await asyncio.sleep(1)
        check("a confirmed local push is not also sent to the relay", len(relay.got) == n0)
        await ad.close()
        await ow.close()
        # sign-in and refresh carry the household role (TEZ-671 step 6c), through the app's own path:
        # owner makes an "Add phone" code for the adult, the phone signs in with it (PKCE), then refreshes
        await hs_signin_role_checks(s, lt)
        # removing a phone stops its webhook at once and removes the hub's registration (TEZ-671 step 6c)
        def n_entries() -> int:
            return sum(1 for e in cfg_entries if e.get("domain") == "mobile_app")
        ow = await GwWs.open(s, lt["owner"])
        cfg_entries = (await ow.call({"type": "config_entries/get", "domain": "mobile_app"})).get("result") or []
        before = n_entries()
        st, rm = await rest(s, "DELETE", f"/devices/{wid}", lt["adult"])
        st2, _ = await rest(s, "POST", wh, lt["adult"], {"type": "get_config"})
        check("removed phone: its own session is over (TEZ-671)", st == 200 and st2 == 401, (st, st2))
        # the rest of this suite needs a living session of the adult: sign in again, as the person would
        async def adult_again() -> None:
            lt["adult"] = await app_session(s, "gwadult", _load("users.json")["adult"]["password"])
            _save("link_tokens.json", lt)
        await adult_again()
        st2, _ = await rest(s, "POST", wh, lt["adult"], {"type": "get_config"})
        check("removed phone: webhook refused for a new session too", bool(lt["adult"]) and st2 == 404, st2)
        await asyncio.sleep(1)
        cfg_entries = (await ow.call({"type": "config_entries/get", "domain": "mobile_app"})).get("result") or []
        check("removed phone: hub registration deleted too", (rm or {}).get("registration_removed") is True
              and n_entries() == before - 1, (rm, before, n_entries()))
        states = {x["entity_id"] for x in (await ow.call({"type": "get_states"}))["result"]}
        check("removed phone: its sensors are gone", not any(k.startswith("sensor.p1gw_phone") for k in states))
        st3, _ = await rest(s, "DELETE", f"/devices/{wid}", lt["adult"])
        check("removing it again -> 404", st3 == 404, st3)
        # a phone with no push token yet (no Firebase) still gets the gateway hook as push_url: with no local channel
        # HA gets a clear "no remote alert path" error instead of a KeyError, and the gateway audits it (step 10, T6)
        st, np_ = await rest(s, "POST", "/mobile_app/registrations", lt["adult"], {
            **reg, "device_name": "P1GW NoPush Phone", "app_data": {"push_websocket_channel": True}})
        ok = check("phone with no push token registers", st == 201 and bool((np_ or {}).get("webhook_id")), st)
        if ok:
            np_wid = np_["webhook_id"]
            svcs = (await ow.call({"type": "get_services"}))["result"].get("notify") or {}
            np_svc = next((k for k in svcs if k.startswith("mobile_app_p1gw_nopush")), None)
            r = await ow.call({"type": "call_service", "domain": "notify", "service": np_svc or "x",
                               "service_data": {"message": "nobody listening"}})
            # HA logs the hook's 400 message and returns success; before the fix the same call failed with a
            # KeyError on push_url (HTTP 500 to the caller)
            check("no channel, no token: notify reaches the hook, no KeyError", bool(np_svc) and r.get("success") is True,
                  (np_svc, code(r)))
            await asyncio.sleep(1)
            _, ab = await rest(s, "GET", "/audit?limit=200", lt["owner"])
            rows = [x for x in ((ab or {}).get("rows") if isinstance(ab, dict) else ab) or []
                    if (x.get("detail") or {}).get("webhook") == np_wid[:8]]
            check("no-relay push is audited", any(x.get("result") == "no_relay" for x in rows), [x.get("result") for x in rows])
            await rest(s, "DELETE", f"/devices/{np_wid}", lt["adult"])
            await adult_again()      # that phone's session is over too; the audit phase needs one
        await ow.close()
    await runner.cleanup()


# ------------------------------------------------------------------ what a phone may send (TEZ-1071)
async def cmd_phone() -> None:
    """Each person's own phone: the app's messages pass, everything else of HA's webhook is refused, and a button press
    counts only when that button was in an alert sent to this phone."""
    print("== a phone's own webhook: owner, adult, limited adult, child, guest")
    lt, users = tokens(), _load("users.json")
    relay = MockRelay()
    runner = await relay.start()
    hidden = "switch.decorative_lights"
    async with aiohttp.ClientSession() as s:
        ow = await GwWs.open(s, lt["owner"])
        nat = await GwWs.open(s, await owner_ha(s), NATIVE_WS)
        ev_id = (await nat.call({"type": "subscribe_events", "event_type": "mobile_app_notification_action"}))["_id"]
        ack_id = (await nat.call({"type": "subscribe_events", "event_type": "sentinel_push_ack"}))["_id"]
        odd_id = (await nat.call({"type": "subscribe_events", "event_type": "t1071_event"}))["_id"]

        async def state(e: str) -> str | None:
            return next((x["state"] for x in (await ow.call({"type": "get_states"}))["result"] if x["entity_id"] == e), None)

        async def add_phone(role: str, name: Any, device_id: Any = None, tk: str | None = None, **app: Any) -> dict[str, Any]:
            tk = tk or await app_session(s, "gwowner" if role == "owner" else f"gw{role}", (_load("owner.json") if role == "owner" else users[role])["password"])
            st, b = await rest(s, "POST", "/mobile_app/registrations", tk, {
                "app_id": HS_CLIENT, "app_name": "Sentinel", "app_version": "1", "device_name": name, "manufacturer": "Tez", "model": "T",
                "os_name": "Android", "os_version": "16", "device_id": secrets.token_hex(8) if device_id is None else device_id, "supports_encryption": False,
                "app_data": {"push_websocket_channel": True, "push_token": "tok-" + role,
                             "push_url": f"https://{RELAY_HOST}:{RELAY_PORT}/push/v1/send", **app} if app.get("push_url", 1) else {"push_websocket_channel": True}})
            check(f"{role}: phone registers", st == 201, st)
            return {"role": role, "tk": tk, "wid": b["webhook_id"], "name": name}

        async def send(ph: dict[str, Any], typ: Any, data: Any = None, **more: Any) -> tuple[int, Any]:
            return await rest(s, "POST", f"/mobile_app/webhook/{ph['wid']}", ph["tk"], {"type": typ, **({} if data is None else {"data": data}), **more})

        async def rename(ph: dict[str, Any], name: Any) -> tuple[int, Any]:
            return await send(ph, "update_registration", {"app_version": "2", "device_name": name, "manufacturer": "Tez", "model": "T", "os_version": "16"})

        async def press(ph: dict[str, Any], **ev: Any) -> int:
            return (await send(ph, "fire_event", {"event_type": "mobile_app_notification_action", "event_data": ev}))[0]

        async def alert(name: str, message: str, title: str | None = None, **data: Any) -> bool:
            return bool((await ow.call({"type": "call_service", "domain": "notify", "service": "mobile_app_" + re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_"),
                                        "service_data": {"message": message, **({"title": title} if title else {}), "data": data}})).get("success"))

        async def channel(ph: dict[str, Any]) -> tuple[GwWs, int]:
            c = await GwWs.open(s, ph["tk"])
            return c, (await c.call({"type": "mobile_app/push_notification_channel", "webhook_id": ph["wid"], "support_confirm": True}))["_id"]

        async def got(c: GwWs, mid: int, ph: dict[str, Any], secs: float = 5) -> dict | None:
            e = await c.event(mid, secs)
            if e:
                await c.call({"type": "mobile_app/push_notification_confirm", "webhook_id": ph["wid"], "confirm_id": e["hass_confirm_id"]})
            return e

        phones = {r: await add_phone(r, f"T1071 {r}") for r in ("owner", "adult", "nscope", "child", "guest")}
        await asyncio.sleep(2)
        before = await state(hidden)
        odd = [("call_service", {"domain": "switch", "service": "toggle", "service_data": {"entity_id": hidden}}),
               ("render_template", {"a": {"template": "{{ states|count }}"}}), ("conversation_process", {"text": "turn on the lights"}),
               ("stream_camera", {"camera_entity_id": "camera.demo_camera"}), ("get_zones", None), ("scan_tag", {"tag_id": "t1071"}),
               ("brand_new_type", {}), (["call_service"], None), (None, None),
               ("fire_event", {"event_type": "t1071_event", "event_data": {}}), ("fire_event", None), ("fire_event", []),
               ("register_sensor", {"type": "binary_sensor", "unique_id": "s", "name": "Smoke", "state": True, "device_class": "smoke"}),
               ("update_sensor_states", [{"type": "sensor", "unique_id": "battery_level", "state": 1}, {"type": "sensor", "unique_id": "s", "state": 1}])]
        for role, ph in phones.items():
            res = [(str(t), (await send(ph, t, d))[0]) for t, d in odd]
            check(f"{role}: everything the app doesn't send is refused with 403", all(st == 403 for _, st in res), [x for x in res if x[1] != 403])
            st1, _ = await send(ph, "enable_encryption")
            st2, _ = await send(ph, "fire_event", encrypted=True, encrypted_data="x")
            check(f"{role}: encryption still refused", (st1, st2) == (400, 400), (st1, st2))
            res = [("get_config", (await send(ph, "get_config"))[0]),
                   ("register_sensor", (await send(ph, "register_sensor", {"type": "sensor", "unique_id": "battery_level", "name": "Battery Level", "state": 80}))[0]),
                   ("update_sensor_states", (await send(ph, "update_sensor_states", [{"type": "sensor", "unique_id": "battery_level", "state": 64}]))[0]),
                   ("update_registration", (await send(ph, "update_registration", {"app_version": "2", "device_name": ph["name"], "manufacturer": "Tez", "model": "T", "os_version": "16"}))[0])]
            check(f"{role}: the app's own messages pass", all(st in (200, 201) for _, st in res), res)
            _, cfg = await send(ph, "get_config")
            check(f"{role}: {'no home coordinates' if role == 'guest' else 'home coordinates for home/away'}",
                  len({"latitude", "longitude", "elevation"} & set(cfg or {})) == (0 if role == "guest" else 3) and "sentinel_person_linked" in (cfg or {}))
            st, _ = await send(ph, "update_location", {"location_name": "home"})
            check(f"{role}: home/away {'refused, as in the app' if role == 'guest' else 'passes'}", st == (403 if role == "guest" else 200), st)
            check(f"{role}: a button nobody sent is refused", await press(ph, action="UNLOCK", message="made up") == 403)
        after = await state(hidden)
        check("the switch no phone may touch did not change", before is not None and after == before, (before, after))
        check("no event came through", not await nat.drain(odd_id, 1) and not await nat.drain(ev_id, 1))
        child, adult = phones["child"], phones["adult"]
        await nat.drain(ack_id, 0.2)
        st, _ = await send(child, "fire_event", {"event_type": "sentinel_push_ack", "event_data": {"probe": "p1", "rx_ms": "1", "via": "local", "x": {"y": 1}}})
        e = await nat.event(ack_id, 5)
        check("push test answer passes, only its own three fields", st == 200 and (e or {}).get("data") == {"probe": "p1", "rx_ms": "1", "via": "local"}, (st, e and e.get("data")))

        # the direct channel at home
        c, mid = await channel(child)
        extra = {"door": "front", "n": 1.5}
        await alert(child["name"], "Someone is at the gate", "Gate", tag="gate", action_data=extra, actions=[
            {"action": "OPEN_GATE", "title": "Open"}, {"action": "ANSWER", "title": "Answer", "behavior": "textInput"}, {"action": "URI", "title": "See", "uri": "/x"}])
        check("child: alert with buttons arrives on the direct channel", ((await got(c, mid, child)) or {}).get("message") == "Someone is at the gate")
        ok = {"action": "OPEN_GATE", "tag": "gate", "message": "Someone is at the gate", "title": "Gate", "action_data": extra}
        for why, bad in (("another button", {**ok, "action": "UNLOCK"}), ("a link button", {**ok, "action": "URI"}), ("other action data", {**ok, "action_data": {"door": "back"}}),
                         ("another tag", {**ok, "tag": "x"}), ("another text", {**ok, "message": "x"}), ("a reply on a plain button", {**ok, "reply_text": "x"})):
            check(f"child: {why} refused", await press(child, **bad) == 403)
        check("the same button from another phone refused", await press(adult, **ok) == 403)
        check("no event came through", not await nat.drain(ev_id, 1))
        st = await press(child, **ok, entity_id="lock.front_door")
        e = await nat.event(ev_id, 5)
        check("child: the real button works, and only what was in the alert goes on", st == 200 and (e or {}).get("data") == ok, (st, e and e.get("data")))
        check("...in the name of the child", ((e or {}).get("context") or {}).get("user_id") == users["child"]["user_id"])
        st = await press(child, **{**ok, "action": "ANSWER"}, reply_text="coming")
        e = await nat.event(ev_id, 5)
        check("child: a typed answer works", st == 200 and ((e or {}).get("data") or {}).get("reply_text") == "coming", st)
        await asyncio.sleep(3)
        store = "/gw/node/config/.storage/sentinel_link_gateway"
        saved = open(store).read() if os.path.exists(store) else ""
        check("the buttons are saved for after a restart, without the alert's text", '"alerts"' in saved and "Someone is at the gate" not in saved and "OPEN_GATE" not in saved)

        # another phone's name: its alerts, and the buttons on them, must not move to this phone
        a, amid = await channel(adult)
        st, b = await rename(child, adult["name"])
        check("child: the answer to a rename has no internal alert address", "app_data" in (b or {}) and "/gateway/push/" not in json.dumps(b), sorted(b or {}))
        check("child: a phone can't take the name of another phone", st == 200 and (b or {}).get("device_name") == adult["name"] + " (2)", (st, (b or {}).get("device_name")))
        await alert(adult["name"], "For the adult", actions=[{"action": "ADULT_ONLY", "title": "Go"}])
        check("the adult's alert still reaches the adult's phone", ((await got(a, amid, adult)) or {}).get("message") == "For the adult")
        check("...and not the child's", await c.event(mid, 1) is None and await press(child, action="ADULT_ONLY", message="For the adult") == 403)
        # a withdrawn or replaced alert (same tag) takes its buttons along
        for how, message in (("withdrawn", "clear_notification"), ("replaced", "Gate closed for the night")):
            await alert(adult["name"], "Gate?", tag="gate", actions=[{"action": "OPEN_GATE", "title": "Open"}])
            await got(a, amid, adult)
            r1 = await press(adult, action="OPEN_GATE", message="Gate?", tag="gate")
            await alert(adult["name"], message, tag="gate")
            await got(a, amid, adult)
            r2 = await press(adult, action="OPEN_GATE", message="Gate?", tag="gate")
            check(f"a button works until its alert is {how}", (r1, r2) == (200, 403), (r1, r2))
        await c.close()
        await a.close()

        # names the hub reads as another phone's (TEZ-1087): the victim keeps its alerts in every case
        for vname, wish in (("2024", 2024), ("True", True), ("\U0001f4f1", ""), ("\U0001f4f1", "\U0001f451"), ("Moms Phone", "moms-phone")):
            for how in ("rename", "register"):
                v = await add_phone("adult", vname, tk=adult["tk"])
                x = await add_phone("child", f"T1071 x {secrets.token_hex(3)}" if how == "rename" else wish, tk=child["tk"])
                st = (await rename(x, wish))[0] if how == "rename" else 200
                await asyncio.sleep(0.6)
                _, cfg = await rest(s, "GET", "/devices", lt["owner"])
                have = {d["webhook_id"]: d["name"] for d in (cfg or {}).get("devices", [])}
                vc, vm = await channel(v)
                xc, xm = await channel(x)
                await alert(have[v["wid"]], "Only for the adult", actions=[{"action": "ADULT_ONLY", "title": "Go"}])
                g1, g2 = await got(vc, vm, v, 3), await xc.event(xm, 0.5)
                pr = await press(x, action="ADULT_ONLY", message="Only for the adult")
                check(f"{how} to {wish!r}: the phone {vname!r} keeps its alerts and buttons", st == 200 and bool(g1) and not g2 and pr == 403, (st, bool(g1), bool(g2), pr, have[x["wid"]]))
                await vc.close()
                await xc.close()
                for ph in (v, x):
                    await rest(s, "DELETE", f"/devices/{ph['wid']}", ph["tk"])

        # another phone's device_id (TEZ-1087)
        did = secrets.token_hex(8)
        v = await add_phone("owner", "T1071 ids", did, phones["owner"]["tk"])
        tracker = {x["entity_id"] for x in (await ow.call({"type": "get_states"}))["result"] if x["entity_id"].startswith("device_tracker.t1071_ids")}
        x = await add_phone("nscope", "T1071 ids", did, phones["nscope"]["tk"])
        y = await add_phone("child", "T1071 other app", did, child["tk"])
        await asyncio.sleep(1)
        entries = [e for e in (await nat.call({"type": "config/device_registry/list"}))["result"] if ["mobile_app", did] in e["identifiers"]]
        check("a device_id of another person's phone: the hub keeps that phone's device apart", len(entries) == 1 and entries[0]["name"] == "T1071 ids"
              and len(entries[0]["config_entries"]) == 1, [(e["name"], len(e["config_entries"])) for e in entries])
        vc, vm = await channel(v)
        xc, xm = await channel(x)
        await alert("T1071 ids", "Only for the owner", tag="x", actions=[{"action": "UNLOCK_FRONT_DOOR", "title": "Unlock"}])
        g1, g2 = await got(vc, vm, v), await xc.event(xm, 1)
        pr = [await press(p, action="UNLOCK_FRONT_DOOR", message="Only for the owner", tag="x") for p in (x, y, v)]
        check("...and it keeps its alerts and buttons", bool(g1) and not g2 and pr == [403, 403, 200], (bool(g1), bool(g2), pr))
        await send(y, "update_location", {"location_name": "home"})
        await asyncio.sleep(0.5)
        cur = {q["entity_id"]: q["state"] for q in (await ow.call({"type": "get_states"}))["result"]}
        check("...and its home/away", bool(tracker) and all(cur.get(t) != "home" for t in tracker), {t: cur.get(t) for t in tracker})
        await vc.close()
        await xc.close()
        again = await add_phone("owner", "T1071 ids", did, phones["owner"]["tk"])
        _, b = await send(again, "get_config")
        entries = [e for e in (await nat.call({"type": "config/device_registry/list"}))["result"] if e["name"] == "T1071 ids"]
        check("the same phone of the same person registers again as itself, with its name", len(entries) == 1 and "components" in (b or {}), len(entries))
        for ph in (v, x, y, again):
            await rest(s, "DELETE", f"/devices/{ph['wid']}", lt["owner"])

        # two phones ask for one free name at the same moment
        same = 0
        for i in range(20):
            (_, n1), (_, n2) = await asyncio.gather(rename(phones["adult"], f"T1071 race {i}"), rename(phones["child"], f"T1071 race {i}"))
            same += (n1 or {}).get("device_name") == (n2 or {}).get("device_name")
        check("two phones never get one name at the same moment", same == 0, f"{same} of 20")
        await rename(adult, adult["name"])
        await asyncio.sleep(1)

        # names and device ids that a phone gave up (TEZ-1102): an automation may still alert them
        async def device_of(did: str) -> str | None:
            return next((d["id"] for d in (await nat.call({"type": "config/device_registry/list"}))["result"] if ["mobile_app", did] in d["identifiers"]), None)

        async def alert_device(dev: str | None, message: str) -> bool:
            return bool((await nat.call({"type": "execute_script", "sequence": [{"device_id": dev, "domain": "mobile_app", "type": "notify", "message": message,
                                                                                "data": {"actions": [{"action": "OLD_ONLY", "title": "Go"}]}}]})).get("success"))

        async def reached(ph: dict[str, Any], send_it: Any, message: str) -> tuple[bool, int]:
            """Does this phone get the alert, and does the hub take its button from it?"""
            pc, pm = await channel(ph)
            await send_it
            g1 = await got(pc, pm, ph, 1.5)
            await pc.close()
            return bool(g1), await press(ph, action="OLD_ONLY", message=message)

        def old_name(message: str) -> Any:
            return alert("T1102 old", message, actions=[{"action": "OLD_ONLY", "title": "Go"}])

        for how in ("renamed", "removed"):
            did = secrets.token_hex(8)
            v = await add_phone("adult", "T1102 old", did, adult["tk"])
            await asyncio.sleep(0.6)
            dev = await device_of(did)
            res = [await reached(v, old_name("m1"), "m1"), await reached(v, alert_device(dev, "m2"), "m2")]
            check(f"{how}: before that, the phone gets alerts by name and as a device", res == [(True, 200)] * 2, res)
            if how == "renamed":
                await rename(v, "T1102 new")
            else:
                await rest(s, "DELETE", f"/devices/{v['wid']}", lt["owner"])
            await asyncio.sleep(0.6)
            for role in ("child", "nscope", "owner"):
                x = await add_phone(role, "t1102-OLD", did, phones[role]["tk"])
                y = await add_phone(role, f"T1102 y {role}", None, phones[role]["tk"])
                st, b = await rename(y, "T1102 old")
                await asyncio.sleep(0.6)
                res = [await reached(ph, old_name("m3"), "m3") for ph in (x, y)] + [await reached(ph, alert_device(dev, "m4"), "m4") for ph in (x, y)]
                check(f"{how}: another person's phone ({role}) gets nothing sent to the old name or device", st == 200 and res == [(False, 403)] * 4, (st, (b or {}).get("device_name"), res))
                for ph in (x, y):
                    await rest(s, "DELETE", f"/devices/{ph['wid']}", ph["tk"])
            if how == "renamed":
                st, b = await rename(v, "T1102 old")
                check("renamed: the same person gets the name back", (b or {}).get("device_name") == "T1102 old", (st, (b or {}).get("device_name")))
            else:
                v = await add_phone("adult", "T1102 old", did, adult["tk"])
            await asyncio.sleep(0.6)
            res = [await reached(v, old_name("m5"), "m5"), await reached(v, alert_device(dev, "m6"), "m6")]
            check(f"{how}: the same phone of the same person is itself again, by name and as a device", res == [(True, 200)] * 2 and await device_of(did) == dev, res)
            await rest(s, "DELETE", f"/devices/{v['wid']}", lt["owner"])
        await asyncio.sleep(3)
        kept = json.loads(open(store).read())["data"] if os.path.exists(store) else {}
        check("the old names are saved for after a restart", (kept.get("phone_names") or {}).get("mobile_app_t1102_old") == users["adult"]["user_id"], len(kept.get("phone_names") or {}))

        # a withdrawn alert whose withdrawal can't reach the phone (TEZ-1102)
        async def withdrawn(ph: dict[str, Any]) -> tuple[int, int]:
            await reached(ph, alert(ph["name"], "Gate?", tag="gate", actions=[{"action": "OLD_ONLY", "title": "Go"}]), "x")
            r1 = await press(ph, action="OLD_ONLY", message="Gate?", tag="gate")
            await asyncio.sleep(0.3)
            await alert(ph["name"], "clear_notification", tag="gate")      # not connected now
            return r1, await press(ph, action="OLD_ONLY", message="Gate?", tag="gate")
        v = await add_phone("child", "T1102 no relay", None, child["tk"], push_url=None)
        w = await add_phone("child", "T1102 relay", None, child["tk"])
        await asyncio.sleep(0.6)
        res = await withdrawn(v)
        check("withdrawn: the button ends on a phone without a relay address", res == (200, 403), res)
        await rest(s, "DELETE", "/relay_credential", lt["owner"])
        res = await withdrawn(w)
        st, _ = await rest(s, "PUT", "/relay_credential", lt["owner"], {"credential": _load("relay_cred.json")["credential"]})
        check("...and on a hub without a relay credential", res == (200, 403) and st in (200, 204), (res, st))

        # a very long name (TEZ-1102)
        st, b = await rename(v, "L" * 240_000)
        st2, b2 = await rename(w, "L" * 240_000)
        names = [(x or {}).get("device_name") for x in (b, b2)]
        check("a very long name is cut", (st, st2) == (200, 200) and names == ["L" * 100, "L" * 100 + " (2)"], [len(x or "") for x in names])
        for ph in (v, w):
            await rest(s, "DELETE", f"/devices/{ph['wid']}", ph["tk"])

        # messages the hub can't read or save
        async def raw(ph: dict[str, Any], text: str) -> int:
            async with s.post(f"{GW}/mobile_app/webhook/{ph['wid']}", data=text, headers={"Authorization": f"Bearer {ph['tk']}", "Content-Type": "application/json"}) as r:
                return r.status
        res = [await raw(child, '{"type":"get_config","data":{"a":' + "[" * n + "]" * n + "}}") for n in (60, 5000, 100_000)]
        check("a deeply nested message gets 400", res == [400] * 3, res)
        res = [await raw(child, '{"type":"\\ud800"}'), await raw(child, '{"type":"fire_event","data":{"event_type":"T1071\\ud800"}}')]
        check("a broken character in the type or event is refused", res == [403, 403], res)
        res = [(await rename(child, "a\ud800"))[0], (await rest(s, "POST", "/mobile_app/registrations", child["tk"], {
            "app_id": HS_CLIENT, "app_name": "Sentinel", "app_version": "1", "device_name": "a\ud800", "manufacturer": "Tez", "model": "T", "os_name": "Android",
            "os_version": "16", "device_id": "t1071-broken", "supports_encryption": False, "app_data": {}}))[0]]
        check("...and in a phone's name", res == [400, 400], res)

        # away from home: through the relay
        n0 = len(relay.got)
        await asyncio.sleep(1)
        await alert(adult["name"], "Garage is open", actions=[{"action": "CLOSE_GARAGE", "title": "Close"}])
        await relay.wait(n0 + 1, 10)
        await nat.drain(ev_id, 0.2)
        st = await press(adult, action="CLOSE_GARAGE", message="Garage is open")
        e = await nat.event(ev_id, 5)
        check("adult: a button on an alert from the relay works", len(relay.got) > n0 and st == 200 and ((e or {}).get("data") or {}).get("action") == "CLOSE_GARAGE", st)
        r1 = await press(adult, action="CLOSE_GARAGE", message="Garage is open")
        await rest(s, "PUT", f"/members/{users['adult']['user_id']}", lt["owner"], {"role": "child", "areas": []})
        r2 = await press(adult, action="CLOSE_GARAGE", message="Garage is open")
        await rest(s, "PUT", f"/members/{users['adult']['user_id']}", lt["owner"], MEMBERS["adult"])
        check("a changed role ends the buttons sent before it", (r1, r2) == (200, 403), (r1, r2))

        _, ab = await rest(s, "GET", "/audit?limit=1000&kind=deny", lt["owner"])
        rows = [x for x in (ab or {}).get("rows") or [] if x.get("command") == "mobile_app/webhook" and x.get("result") == "denied:not_allowed"]
        reasons = {(x["role"], x["detail"]["reason"]) for x in rows}
        check("refusals are in the audit, with who and what", {("child", "type:call_service"), ("guest", "location_role:update_location"), ("child", "button:fire_event"),
                                                               ("owner", "type:brand_new_type"), ("guest", "sensor:register_sensor"),
                                                               ("child", "type:\ud800")} <= reasons, sorted(ascii(x) for x in reasons)[:8])
        check("...also with a broken character in the event", any(str(x["detail"].get("event_type", "")).startswith("T1071") for x in rows))
        check("...without the text of an alert", not any(x in json.dumps(rows) for x in ("at the gate", "OPEN_GATE", "UNLOCK")))
        for ph in phones.values():
            await rest(s, "DELETE", f"/devices/{ph['wid']}", ph["tk"])
        await ow.close()
        await nat.close()
    await runner.cleanup()


# ------------------------------------------------------------------ people (TEZ-1075)
async def cmd_people() -> None:
    """TEZ-1075 on the real hub core: its own events, its mobile_app and its user store. Needs setup's owner, tokens, relay host and credential."""
    print("== people who are disabled or removed; whose phone and home role a home owner may touch")
    lt, users = tokens(), _load("users.json")
    relay = MockRelay()
    runner = await relay.start()
    made: dict[str, str] = {}
    async with aiohttp.ClientSession() as s:
        async def hub(t: str, **kw: Any) -> dict:
            return (await native_cmds(s, await owner_ha(s), [{"type": t, **kw}]))[0]

        async def dropped() -> int:
            _, b = await rest(s, "GET", "/status", lt["owner"])
            return int(((b or {}).get("metrics") or {}).get("push_dropped", -1))

        async def alert(service: str, text: str) -> bool:
            return bool((await hub("call_service", domain="notify", service=service, service_data={"message": text})).get("success"))

        async def phone(who: str, name: str) -> tuple[str, str]:
            tk = await app_session(s, f"gwp{who}", pw)
            st, b = await rest(s, "POST", "/mobile_app/registrations", tk, {
                "app_id": HS_CLIENT, "app_name": "Sentinel", "app_version": "1", "device_name": name, "manufacturer": "T", "model": "T",
                "os_name": "Android", "os_version": "16", "device_id": f"p1gw-{who}", "supports_encryption": False,
                "app_data": {"push_url": f"https://{RELAY_HOST}:{RELAY_PORT}/push/v1/send", "push_token": f"tok-{who}", "push_websocket_channel": True}})
            check(f"{name} registers", st == 201, st)
            return tk or "", (b or {}).get("webhook_id", "")

        pw = secrets.token_urlsafe(18)
        try:
            for who, role, home in (("home", "homeowner", "owner"), ("home2", "homeowner", "owner"), ("inst", "installer", "adult"),
                                    ("mgr", "manager", "adult"), ("gone", "viewer", "adult")):
                r = await hub("hub_mgmt/user_create", name=f"GWP {who}", username=f"gwp{who}", password=pw, role=role)
                made[who] = ((r.get("result") or {}).get("id")) or ""
                st, _ = await rest(s, "PUT", f"/members/{made[who]}", lt["owner"], {"role": home})
                check(f"{who} is made, with a home role", bool(made[who]) and st == 200, (code(r), st))
            home = await app_session(s, "gwphome", pw, ADMIN_APP) or ""

            print("-- setup codes")        # 409: allowed, but this container does not advertise the hub on the LAN
            for label, tk, uid, may in (("home owner: own phone", home, made["home"], True), ("home owner: a manager", home, made["mgr"], True),
                                        ("home owner: another home owner", home, made["home2"], False), ("home owner: an installer", home, made["inst"], False),
                                        ("home owner: the administrator", home, users["owner"]["user_id"], False),
                                        ("administrator: a home owner", lt["owner"], made["home2"], True), ("administrator: an installer", lt["owner"], made["inst"], True)):
                st, b = await rest(s, "POST", "/phones/invites", tk, {"user_id": uid})
                check(f"setup code, {label}: {'yes' if may else 'no'}", st in ((200, 409) if may else (400,)), (st, (b or {}).get("error")))

            print("-- home roles")
            sup = users["support"]["user_id"]      # in the administrator group; its home role is `support`
            for m, body in (("PUT", {"role": "child", "areas": []}), ("DELETE", None)):
                for label, uid in (("the hub's owner", users["owner"]["user_id"]), ("another administrator", sup)):
                    st, _ = await rest(s, m, f"/members/{uid}", home, body)
                    check(f"home owner: {m} home role of {label} refused", st == 403, st)
            _, b = await rest(s, "GET", "/members", lt["owner"])
            row = next((x for x in (b or {}).get("members", []) if x["user_id"] == sup), {})
            check("the administrator still has the role from before", (row.get("member") or {}).get("role") == "support", row.get("member"))
            st, _ = await rest(s, "PUT", f"/members/{made['mgr']}", home, {"role": "adult"})
            check("home owner still sets a manager's home role", st == 200, st)

            print("-- a disabled person")
            tk, wid = await phone("mgr", "P1GW People")
            await asyncio.sleep(2)
            check("alert before", await alert("mobile_app_p1gw_people", "before") and await relay.wait(1, 10), len(relay.got))
            ws = await GwWs.open(s, tk)
            ch = await ws.call({"type": "mobile_app/push_notification_channel", "webhook_id": wid, "support_confirm": False})
            check("direct channel open", ch.get("success"), code(ch))
            t = time.monotonic()
            r = await hub("hub_mgmt/user_set_active", user_id=made["mgr"], active=False)
            try:
                await asyncio.wait_for(ws.closed.wait(), 5)
            except asyncio.TimeoutError:
                pass
            check("disabled: the direct channel closes at once", r.get("success") and ws.closed.is_set(), (code(r), f"{time.monotonic() - t:.1f} s"))
            n0, d0 = len(relay.got), await dropped()
            for service in ("mobile_app_p1gw_people", "notify"):
                if service == "notify" and "notify" not in ((await hub("get_services")).get("result") or {}).get("notify", {}):
                    continue
                check(f"disabled: notify.{service} still succeeds for the caller", await alert(service, "disabled"))
            await asyncio.sleep(2)
            mine = [g for g in relay.got[n0:] if json.loads(g["body"]).get("registration_info", {}).get("webhook_id") == wid]
            check("disabled: nothing for this phone reaches the relay", not mine and await dropped() > d0, (len(mine), d0, await dropped()))
            check("...nor the direct channel", ws.events.get(ch["_id"], asyncio.Queue()).empty())
            await hub("hub_mgmt/user_set_active", user_id=made["mgr"], active=True)
            n0 = len(relay.got)
            check("enabled again: alerts are back", await alert("mobile_app_p1gw_people", "back") and await relay.wait(n0 + 1, 10))

            print("-- a removed person")
            _, wid = await phone("gone", "P1GW Gone")

            async def listed() -> set[str]:
                _, b = await rest(s, "GET", "/devices", lt["owner"])
                page = (await hub("hub_mgmt/phones_list")).get("result") or {}
                return {x["webhook_id"] for x in (b or {}).get("devices", [])} | {p["user_id"] for p in page.get("phones", [])}
            check("their phone is in both lists", {wid, made["gone"]} <= await listed())

            async def alive(refresh: str) -> bool:
                async with s.post(f"{BASE}/auth/token", data={"grant_type": "refresh_token", "refresh_token": refresh, "client_id": CLIENT_ID}) as r:
                    return r.status == 200
            in_app, browser = await ha_login(s, "gwphome2", pw), await ha_login(s, "gwphome2", pw)      # the portal's sessions are the hub's
            mark = hashlib.sha256(b"sentinel-portal-phone:" + wid.encode()).hexdigest()[:32]
            r = (await native_cmds(s, await ha_refresh(s, in_app), [{"type": "hub_mgmt/phone_session", "mark": mark}]))[0]
            check("another home owner signs in to the portal in their app", r.get("success") and await alive(in_app) and await alive(browser), code(r))
            r = await hub("hub_mgmt/user_remove", user_id=made["gone"])
            await asyncio.sleep(2)
            check("removed: it is in neither", r.get("success") and not {wid, made["gone"]} & await listed(), code(r))
            check("...and the other home owner's session in that app has ended", not await alive(in_app))
            check("...but not their session elsewhere", await alive(browser))
            entries = (await hub("config_entries/get", domain="mobile_app")).get("result") or []
            check("the hub dropped its registration, the others stay", not any(e["title"] == "P1GW Gone" for e in entries)
                  and any(e["title"] == "P1GW People" for e in entries), [e["title"] for e in entries])
        finally:
            for who, uid in made.items():
                if uid:
                    await rest(s, "DELETE", f"/members/{uid}", lt["owner"])
                    await hub("hub_mgmt/user_remove", user_id=uid)
            _, b = await rest(s, "GET", "/devices", lt["owner"])
            check("no phone of the test people is left", not {d["user_id"] for d in (b or {}).get("devices", [])} & set(made.values()))
            await runner.cleanup()


async def ha_rest(s: aiohttp.ClientSession, method: str, path: str, token: str, body: Any = None) -> tuple[int, Any]:
    async with s.request(method, f"{BASE}{path}", json=body, headers={"Authorization": f"Bearer {token}"}) as r:
        try:
            return r.status, await r.json(content_type=None)
        except ValueError:
            return r.status, None


async def cmd_migrate() -> None:
    """A household moves from the old phone app to Home Sentinel: alerts, presence, old phone removed."""
    import glob
    print("== migrate from the old phone app (T12)")
    lt, users = tokens(), _load("users.json")
    adult_uid = users["adult"]["user_id"]
    relay = MockRelay()
    runner = await relay.start()
    relay_url = f"https://{RELAY_HOST}:{RELAY_PORT}/push/v1/send"
    async with aiohttp.ClientSession() as s:
        own = await owner_ha(s)
        adt = await ha_refresh(s, users["adult"]["refresh_token"])
        # the old app registers on the core directly, as it does today on port 8123
        st, old = await ha_rest(s, "POST", "/api/mobile_app/registrations", adt, {
            "app_id": "io.homeassistant.companion.android", "app_name": "Old phone app", "app_version": "2026.11.1",
            "device_name": "Old Pixel", "manufacturer": "Google", "model": "Pixel 6", "os_name": "Android",
            "os_version": "14", "supports_encryption": False, "app_data": {}})
        if not check("old app phone registered on the core (fixture)", st == 201, st):
            await runner.cleanup()
            return
        await ha_rest(s, "POST", f"/api/webhook/{old['webhook_id']}", adt,
                      {"type": "update_location", "data": {"location_name": "home"}})
        # the same person's Home Sentinel phone, through the gateway
        st, hs = await rest(s, "POST", "/mobile_app/registrations", lt["adult"], {
            "app_id": "in.tezsolutions.homesentinel", "app_name": "Sentinel", "app_version": "1.0.0",
            "device_name": "T12 Sentinel phone", "manufacturer": "Tez", "model": "Test", "os_name": "Android",
            "os_version": "15", "supports_encryption": False,
            "app_data": {"push_url": relay_url, "push_token": "tok-t12", "sentinel_push_e2e": True}})
        if not check("Home Sentinel phone registered through the gateway", st == 201, st):
            await runner.cleanup()
            return
        hs_wid = hs["webhook_id"]
        await asyncio.sleep(2)
        (pl,) = await native_cmds(s, own, [{"type": "person/list"}])
        mine = next((p for p in pl["result"]["storage"] if p.get("user_id") == adult_uid), None)
        if mine:
            await native_cmds(s, own, [{"type": "person/delete", "person_id": mine["id"]}])
        (pc,) = await native_cmds(s, own, [{"type": "person/create", "name": "T12 Asha", "user_id": adult_uid,
                                            "device_trackers": ["device_tracker.old_pixel"]}])
        pid = pc["result"]["id"]
        target = f"notify.sentinel_{pid}"
        (dl,) = await native_cmds(s, own, [{"type": "config/device_registry/list"}])
        old_dev = next(d["id"] for d in dl["result"] if d.get("name") == "Old Pixel")
        autos = {
            "t12_door": {"alias": "T12 door", "triggers": [{"trigger": "event", "event_type": "t12_door"}],
                         "actions": [{"action": "notify.mobile_app_old_pixel", "data": {"message": "T12 door open"}},
                                     {"device_id": old_dev, "domain": "mobile_app", "type": "notify",
                                      "message": "T12 door (device action)", "title": "Door"}]},
            "t12_arrive": {"alias": "T12 arrive", "triggers": [{"trigger": "state", "entity_id": "device_tracker.old_pixel",
                                                                 "to": "home"}],
                           "actions": [{"action": "notify.mobile_app_old_pixel", "data": {"message": "Welcome"}}]},
        }
        for aid, cfg in autos.items():
            st, _ = await ha_rest(s, "POST", f"/api/config/automation/config/{aid}", own, cfg)
            check(f"fixture automation {aid} saved", st == 200, st)
        st, _ = await ha_rest(s, "POST", "/api/config/script/config/t12_tell", own, {
            "alias": "T12 tell", "sequence": [{"action": "notify.mobile_app_old_pixel", "data": {"message": "T12 script"}}]})
        check("fixture script saved", st == 200, st)
        await asyncio.sleep(2)

        st, _ = await rest(s, "GET", "/phones/migrate", lt["adult_app"])
        check("adult cannot use the migrate helper", st == 403, st)
        st, _ = await rest(s, "GET", "/phones/migrate", lt["support"])
        check("support cannot use the migrate helper", st == 403, st)
        st, plan = await rest(s, "GET", "/phones/migrate", lt["owner"])
        olds = {o["device_id"]: o for o in (plan or {}).get("old_phones", [])}
        check("plan lists the old app phone and proposes its user's person",
              st == 200 and old_dev in olds and olds[old_dev]["person_id"] == pid, (st, olds.get(old_dev)))
        uses = {u["id"]: u for u in (plan or {}).get("uses", [])}
        check("plan: door automation moves both alerts (action + device action)",
              len(uses.get("t12_door", {}).get("moves", [])) == 2 and not uses["t12_door"]["review"], uses.get("t12_door"))
        check("plan: arrive automation moves its alert, its old tracker trigger is for review",
              len(uses.get("t12_arrive", {}).get("moves", [])) == 1
              and uses["t12_arrive"]["review"] == ["device_tracker.old_pixel"], uses.get("t12_arrive"))
        check("plan: script moves", len(uses.get("t12_tell", {}).get("moves", [])) == 1, uses.get("t12_tell"))
        me = next((p for p in plan.get("people", []) if p["person_id"] == pid), {})
        hs_tr = [t for ph in me.get("phones", []) for t in ph["trackers"]]
        check("plan: person target and their Home Sentinel phone", me.get("target") == target and len(hs_tr) == 1, me)
        check("plan shows no webhook ids", hs_wid not in json.dumps(plan) and old["webhook_id"] not in json.dumps(plan))

        assign = {old_dev: pid}
        st, b = await rest(s, "POST", "/phones/migrate", lt["owner"], {"assign": {"nope": pid}})
        check("unknown old phone -> 400", st == 400, st)
        st, b = await rest(s, "POST", "/phones/migrate", lt["owner"], {"assign": {old_dev: "nobody"}})
        check("unknown person -> 400", st == 400, st)
        st, dry = await rest(s, "POST", "/phones/migrate", lt["owner"], {"assign": assign, "remove_old": True})
        _, cur = await ha_rest(s, "GET", "/api/config/automation/config/t12_door", own)
        check("dry run (the default) reports and changes nothing",
              st == 200 and dry.get("dry_run") is True and dry.get("automations") == ["t12_arrive", "t12_door"]
              and (cur or {}).get("actions", [{}])[0].get("action") == "notify.mobile_app_old_pixel", (st, dry))

        n0 = len(relay.got)
        st, res = await rest(s, "POST", "/phones/migrate", lt["owner"], {"assign": assign, "remove_old": True, "dry_run": False})
        RESULTS["migrate"] = res
        check("migrate runs", st == 200 and res.get("dry_run") is False, (st, res))
        check("migrate: automations and script rewritten", res.get("automations") == ["t12_arrive", "t12_door"]
              and res.get("scripts") == ["t12_tell"], res)
        check("migrate: old phone kept while the arrive automation still names it",
              res.get("removed") == [] and [k["device_id"] for k in res.get("kept", [])] == [old_dev], res)
        _, cur = await ha_rest(s, "GET", "/api/config/automation/config/t12_door", own)
        acts = (cur or {}).get("actions", [])
        check("door automation now sends to the person target, device action converted",
              [a.get("action") for a in acts] == [target, target]
              and acts[1].get("data") == {"message": "T12 door (device action)", "title": "Door"}, acts)
        check("a copy of automations.yaml was kept", bool(glob.glob("/gw/node/config/automations.yaml.sentinel-migrate-*.bak")))
        (pl,) = await native_cmds(s, own, [{"type": "person/list"}])
        p_now = next(p for p in pl["result"]["storage"] if p["id"] == pid)
        check("presence moved: old tracker out, Home Sentinel tracker in", p_now["device_trackers"] == hs_tr, p_now["device_trackers"])
        (sv,) = await native_cmds(s, own, [{"type": "get_services"}])
        check("person target service exists", target.split(".", 1)[1] in (sv["result"].get("notify") or {}))

        # the phone learns from get_config whether its person has its tracker (the app offers home/away only then)
        async def linked() -> Any:
            st, c = await rest(s, "POST", f"/mobile_app/webhook/{hs_wid}", lt["adult"], {"type": "get_config"})
            return (c or {}).get("sentinel_person_linked") if st == 200 else st
        seen = [await linked()]
        for who, trackers in ((adult_uid, []), (None, hs_tr), (adult_uid, hs_tr)):
            await native_cmds(s, own, [{"type": "person/update", "person_id": pid, "user_id": who, "device_trackers": trackers}])
            seen.append(await linked())
        check("person link seen by the phone: linked, tracker taken away, person without this user, linked again",
              seen == [True, False, False, True], seen)

        # the automation still fires, and the alert reaches the person's Home Sentinel phone (sealed, via the relay)
        await native_cmds(s, own, [{"type": "fire_event", "event_type": "t12_door"}])
        got = await relay.wait(n0 + 2, 10)
        check("door automation fires: 2 alerts reach the relay for the Home Sentinel phone", got, len(relay.got) - n0)
        if got:
            bodies = [json.loads(g["body"]) for g in relay.got[n0:]]
            check("...sealed, for the right phone", all("enc" in d and d.get("registration_info", {}).get("webhook_id") == hs_wid
                                                      for d in bodies))
        n1 = len(relay.got)
        (r,) = await native_cmds(s, own, [{"type": "call_service", "domain": "script", "service": "t12_tell",
                                           "service_data": {}, "return_response": False}])
        check("script runs and its alert reaches the relay", r.get("success") and await relay.wait(n1 + 1, 10), code(r))

        # the owner fixes the arrive automation by hand, then removes the old phone
        st, _ = await ha_rest(s, "DELETE", "/api/config/automation/config/t12_arrive", own)
        await asyncio.sleep(1)
        st, res2 = await rest(s, "POST", "/phones/migrate", lt["owner"], {"assign": assign, "remove_old": True, "dry_run": False})
        check("second run removes the old phone now nothing names it", st == 200 and res2.get("removed") == [old_dev], (st, res2))
        await asyncio.sleep(1)
        (ce,) = await native_cmds(s, own, [{"type": "config_entries/get", "domain": "mobile_app"}])
        check("old phone registration gone from the hub", not any(e.get("title") == "Old Pixel" for e in ce["result"]),
              [e.get("title") for e in ce["result"]])
        st, plan2 = await rest(s, "GET", "/phones/migrate", lt["owner"])
        check("plan is empty afterwards", st == 200 and plan2.get("old_phones") == [] and plan2.get("uses") == [], plan2)

        # clean up the fixtures
        await ha_rest(s, "DELETE", "/api/config/automation/config/t12_door", own)
        await ha_rest(s, "DELETE", "/api/config/script/config/t12_tell", own)
        await native_cmds(s, own, [{"type": "person/delete", "person_id": pid}])
        await rest(s, "DELETE", f"/devices/{hs_wid}", lt["adult"])
        await asyncio.sleep(1)
        (sv,) = await native_cmds(s, own, [{"type": "get_services"}])
        check("person removed -> its target is removed", target.split(".", 1)[1] not in (sv["result"].get("notify") or {}))
    await runner.cleanup()


# ------------------------------------------------------------------ audit
async def cmd_audit() -> None:
    print("== audit log")
    lt = tokens()
    cred = _load("relay_cred.json")["credential"]
    async with aiohttp.ClientSession() as s:
        for role in ("support", "agent"):
            gw = await GwWs.open(s, lt[role])
            await gw.call({"type": "get_config"})
            await gw.call(svc("light", "toggle", entity_id="light.kitchen_lights"))
            await gw.close()
        await asyncio.sleep(1.5)
        st, body = await rest(s, "GET", "/audit?limit=1000", lt["owner"])
        check("owner reads the audit log", st == 200, st)
        rows = (body or {}).get("rows") or []
        st2, _ = await rest(s, "GET", "/audit", lt["support"])
        st3, _ = await rest(s, "GET", "/audit", lt["adult_app"])
        check("support reads it, adult cannot", st2 == 200 and st3 == 403, (st2, st3))
        kinds = {r.get("kind") for r in rows}
        def has(**kw: Any) -> bool:
            return any(all(r.get(k) == v for k, v in kw.items()) for r in rows)
        check("support session start and end logged", has(role="support", command="session/open") and has(role="support", command="session/close"))
        check("every support command logged (even reads)", has(role="support", command="get_config"))
        check("agent actions logged with result", has(role="agent", command="call_service", result="passed")
              and has(role="agent", result="denied:confirmation_required"))
        check("admin commands logged (adult config_entries/get)", has(role="adult", command="config_entries/get"))
        check("denials logged", "deny" in kinds and has(role="child", result="denied:unauthorized"))
        check("push to the relay logged", has(kind="push", result="sent"))
        check("gateway configuration changes logged", has(command="gateway/member/set") and has(command="gateway/relay_credential/set"))
        check("plain household reads are not logged (child get_states)", not has(role="child", command="get_states"))
        blob = json.dumps(rows)
        leaks = [w for w in (cred.split(".", 1)[1], "tok-p1gw", "Front door opened", "states | count", "sll_") if w in blob]
        check("no values in the audit log (credential, push token, message, template, tokens)", not leaks, leaks)
        check("every row names actor, role and result", all({"actor_id", "role", "result", "command", "ts"} <= set(r) for r in rows))
        RESULTS["audit"] = {"rows": len(rows), "kinds": sorted(k for k in kinds if k)}


# ------------------------------------------------------------------ latency
async def cmd_bench(n: int, runs: int) -> None:
    print(f"== round trip: {runs} interleaved runs x {n} light.toggle per path")
    lt = tokens()
    out: dict[str, list[float]] = {"native": [], "gw_owner": [], "gw_adult": []}
    async with aiohttp.ClientSession() as s:
        for run in range(runs):
            for path in out:
                if path == "native":
                    gw = await GwWs.open(s, await owner_ha(s), NATIVE_WS)
                else:
                    gw = await GwWs.open(s, full(lt, "owner" if path == "gw_owner" else "adult"))
                lat = []
                for _ in range(n):
                    t0 = time.perf_counter_ns()
                    await gw.call(svc("light", "toggle", entity_id="light.kitchen_lights"))
                    lat.append((time.perf_counter_ns() - t0) / 1e6)
                await gw.close()
                lat.sort()
                p50 = lat[len(lat) // 2]
                p95 = lat[int(len(lat) * 0.95)]
                out[path].append(p50)
                print(f"  run {run + 1} {path:9} p50 {p50:.3f} ms  p95 {p95:.3f} ms")
    med = {k: round(statistics.median(v), 3) for k, v in out.items()}
    print(f"median of run p50s: {med}; gateway owner +{med['gw_owner'] - med['native']:.3f} ms, adult +{med['gw_adult'] - med['native']:.3f} ms")
    RESULTS["bench"] = {"n": n, "runs": runs, "p50_runs": out, "median_p50": med}


# ------------------------------------------------------------------ Home Sentinel sign-in (TEZ-671 step 6c)
HS_CLIENT = "in.tezsolutions.homesentinel"
ADMIN_APP = ("https://p1gw.example/app", "https://p1gw.example/app/cb")      # any other registered app
HS_REDIR = "in.tezsolutions.homesentinel://oauth"


async def hs_signin_role_checks(s: aiohttp.ClientSession, lt: dict[str, str]) -> None:
    from urllib.parse import parse_qs, urlparse
    import hashlib
    u = _load("users.json")["adult"]
    v = secrets.token_urlsafe(48)
    ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    f = {"client_id": HS_CLIENT, "redirect_uri": HS_REDIR, "state": "s1", "code_challenge": ch,
         "code_challenge_method": "S256", "response_type": "code"}
    st, inv = await rest(s, "POST", "/phones/invites", lt["owner"], {"user_id": u["user_id"]})
    if st == 409 and u.get("password"):
        print("  (hub not advertising on the LAN in this container: password sign-in instead of an Add phone code)")
        f.update(username="gwadult", password=u["password"])
        await asyncio.sleep(0.6)
    else:
        check("owner makes an Add phone code for the adult", st == 200 and "qr" in (inv or {}), st)
        f.update(invite=parse_qs(urlparse((inv or {}).get("qr", "")).query).get("c", [""])[0], confirm="1")
    async with s.post(f"{BASE}/api/sentinel_link/v1/auth/authorize", data=f, allow_redirects=False) as r:
        loc = r.headers.get("Location", "")
    ac = parse_qs(urlparse(loc).query).get("code", [None])[0]
    check("Home Sentinel sign-in redirects with a code", ac is not None, loc[:60])
    async with s.post(f"{BASE}/api/sentinel_link/v1/auth/token", data={
            "grant_type": "authorization_code", "code": ac or "", "client_id": HS_CLIENT, "redirect_uri": HS_REDIR,
            "code_verifier": v}) as r:
        t = await r.json(content_type=None)
    check("sign-in returns household_role", t.get("household_role") == "adult", t.get("household_role"))
    async with s.post(f"{BASE}/api/sentinel_link/v1/auth/token", data={
            "grant_type": "refresh_token", "refresh_token": t.get("refresh_token", ""), "client_id": HS_CLIENT}) as r:
        t2 = await r.json(content_type=None)
    check("refresh returns household_role", t2.get("household_role") == "adult", t2.get("household_role"))
    # a removed phone's own session ends with it, and the phone is told why (TEZ-671)
    st, reg = await rest(s, "POST", "/mobile_app/registrations", t2.get("access_token"), {
        "app_id": HS_CLIENT, "app_name": "Sentinel", "app_version": "1", "device_name": "P1GW Session Phone",
        "manufacturer": "T", "model": "T", "os_name": "Android", "os_version": "16", "device_id": "p1gw-session",
        "supports_encryption": False, "app_data": {"push_websocket_channel": True}})
    if not check("the signed-in phone registers", st == 201, (st, reg)):
        return
    wid = reg["webhook_id"]
    ws = await GwWs.open(s, t2["access_token"])
    st, _ = await rest(s, "DELETE", f"/devices/{wid}", lt["owner"])
    try:
        await asyncio.wait_for(ws.reader, 5)        # ends when the hub closes the socket
        closed = True
    except asyncio.TimeoutError:
        closed = False
    check("owner removes the phone: its open channel closes", st == 200 and closed, (st, closed))
    st, _ = await rest(s, "POST", f"/mobile_app/webhook/{wid}", t2["access_token"], {"type": "get_config"})
    check("removed phone: its access token is refused", st == 401, st)
    async with s.post(f"{BASE}/api/sentinel_link/v1/auth/token", data={
            "grant_type": "refresh_token", "refresh_token": t2["refresh_token"], "client_id": HS_CLIENT}) as r:
        st, b = r.status, await r.json(content_type=None)
    check("removed phone: refresh refused, reason phone_removed",
          st == 400 and b.get("error") == "invalid_grant" and b.get("reason") == "phone_removed", (st, b.get("reason")))


def main() -> None:
    a = sys.argv[1:] or [""]
    phases = {"setup": cmd_setup, "rbac": cmd_rbac, "rules": cmd_rules, "mobile": cmd_mobile, "phone": cmd_phone, "people": cmd_people, "audit": cmd_audit,
              "migrate": cmd_migrate}
    if a[0] == "bench":
        asyncio.run(cmd_bench(int(a[1]) if len(a) > 1 else 2000, int(a[2]) if len(a) > 2 else 3))
    elif a[0] == "all":
        for p in ("setup", "rbac", "rules", "mobile", "phone", "people", "audit"):
            asyncio.run(phases[p]())
    elif a[0] in phases:
        asyncio.run(phases[a[0]]())
    else:
        sys.exit(__doc__)
    if RESULTS:
        _save(f"results-{a[0]}-{int(time.time())}.json", RESULTS)
    print(f"\n{a[0]}: {len(FAILS)} failed check(s)" + (": " + ", ".join(FAILS) if FAILS else ""))
    sys.exit(min(len(FAILS), 100))


if __name__ == "__main__":
    main()
