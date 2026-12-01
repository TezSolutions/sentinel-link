"""mDNS contract-test helper (TEZ-669, from the TEZ-640 S1/S2 helper): talks to the test HA over loopback only.

Runs inside the pinned HA image (it ships aiohttp):
  docker run --rm --network host -v /opt/tez640/p1mdns:/k -e HA_CRED=/k/state/owner-<cfg>.json --entrypoint python3 <ha> /k/tools/ha.py <cmd> [arg]

Commands:
  wait [secs]       wait until the API answers and HA reports state RUNNING
  onboard           create the throwaway owner once (password and refresh token
                    saved to $HA_CRED, mode 600; never printed)
  ws '<json>'       send one WebSocket command, print the result
  components        print whether frontend, hub_mgmt, sentinel_link, config load
  probe             loopback GET of a few paths (status codes only)
  flow-sentinel ID  create the sentinel_link config entry (both brokers = loopback Mosquitto)
  zc [secs]         HA's own zeroconf view (zeroconf/subscribe_discovery): types and fakes
  flows             discovery config flows in progress (handler, source)
  lan-cleanup       remove config entries HA added by itself from LAN discovery, and ignore
                    pending discovery flows, so the test HA never keeps an office device

The owner exists only inside the throwaway spike container. No key or token is
ever printed.
"""

import asyncio
import json
import os
import secrets
import sys
import time

import aiohttp

BASE = "http://127.0.0.1:8123"
CLIENT_ID = f"{BASE}/"
CRED = os.environ.get("HA_CRED", "/k/state/owner.json")


async def _wait_api(s: aiohttp.ClientSession, secs: int) -> None:
    end = time.monotonic() + secs
    last = None
    while time.monotonic() < end:
        try:
            async with s.get(f"{BASE}/api/onboarding", timeout=aiohttp.ClientTimeout(total=5)) as r:
                if r.status in (200, 401, 404):
                    return
                last = r.status
        except Exception as err:  # noqa: BLE001
            last = type(err).__name__
        await asyncio.sleep(2)
    sys.exit(f"HA API on {BASE} did not answer within {secs}s (last: {last})")


async def _access_token(s: aiohttp.ClientSession) -> str:
    with open(CRED) as f:
        cred = json.load(f)
    async with s.post(
        f"{BASE}/auth/token",
        data={"grant_type": "refresh_token", "refresh_token": cred["refresh_token"], "client_id": CLIENT_ID},
    ) as r:
        if r.status != 200:
            sys.exit(f"token refresh failed: HTTP {r.status}")
        return (await r.json())["access_token"]


async def _ws(s: aiohttp.ClientSession, msgs: list[dict]) -> list[dict]:
    token = await _access_token(s)
    out = []
    async with s.ws_connect(f"{BASE}/api/websocket") as ws:
        hello = await ws.receive_json()
        assert hello["type"] == "auth_required", hello
        await ws.send_json({"type": "auth", "access_token": token})
        ok = await ws.receive_json()
        if ok["type"] != "auth_ok":
            sys.exit(f"websocket auth failed: {ok.get('type')}")
        for i, m in enumerate(msgs, start=1):
            await ws.send_json({"id": i, **m})
            while True:
                reply = await ws.receive_json()
                if reply.get("id") == i and reply.get("type") == "result":
                    out.append(reply)
                    break
    return out


async def cmd_wait(secs: int) -> None:
    async with aiohttp.ClientSession() as s:
        await _wait_api(s, secs)
        if not os.path.exists(CRED):
            print("API up (not onboarded yet)")
            return
        end = time.monotonic() + secs
        while time.monotonic() < end:
            try:
                (r,) = await _ws(s, [{"type": "get_config"}])
                state = r["result"].get("state")
                if state == "RUNNING":
                    print(f"HA {r['result'].get('version')} state RUNNING, recovery_mode={r['result'].get('recovery_mode')}")
                    return
            except (aiohttp.ClientError, AssertionError, KeyError, TypeError, ConnectionError, asyncio.TimeoutError):
                pass
            await asyncio.sleep(2)
        sys.exit("HA did not reach RUNNING")


async def cmd_onboard() -> None:
    async with aiohttp.ClientSession() as s:
        await _wait_api(s, 300)
        if os.path.exists(CRED):
            print("owner already created")
            return
        os.makedirs(os.path.dirname(CRED), exist_ok=True)
        pw = secrets.token_urlsafe(24)
        async with s.post(
            f"{BASE}/api/onboarding/users",
            json={"client_id": CLIENT_ID, "name": "Contract Owner", "username": "p1owner", "password": pw, "language": "en"},
        ) as r:
            if r.status != 200:
                sys.exit(f"onboarding user step failed: HTTP {r.status} {await r.text()}")
            code = (await r.json())["auth_code"]
        async with s.post(
            f"{BASE}/auth/token",
            data={"grant_type": "authorization_code", "code": code, "client_id": CLIENT_ID},
        ) as r:
            tok = await r.json()
        fd = os.open(CRED, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"username": "p1owner", "password": pw, "refresh_token": tok["refresh_token"]}, f)
        h = {"Authorization": f"Bearer {tok['access_token']}"}
        for step, body in (
            ("core_config", {}),
            ("analytics", {}),
            ("integration", {"client_id": CLIENT_ID, "redirect_uri": f"{BASE}/?auth_callback=1"}),
        ):
            async with s.post(f"{BASE}/api/onboarding/{step}", json=body, headers=h) as r:
                print(f"onboarding {step}: HTTP {r.status}")
        print("owner created (credentials stored in the test container only)")


async def cmd_ws(raw: str) -> None:
    async with aiohttp.ClientSession() as s:
        (r,) = await _ws(s, [json.loads(raw)])
        print(json.dumps(r, indent=1, default=str))


async def cmd_bind(hosts_csv: str) -> None:
    """Change only server_host: configure replaces the whole config, so start from stable."""
    hosts = [h for h in hosts_csv.split(",") if h]
    async with aiohttp.ClientSession() as s:
        (cur,) = await _ws(s, [{"type": "http/config"}])
        stable = dict(cur["result"]["stable"])
        for k in ("created_at", "error", "error_message"):
            stable.pop(k, None)
        if hosts:
            stable["server_host"] = hosts
        else:
            stable.pop("server_host", None)
        print("sending http/config/configure with server_host =", stable.get("server_host", "(default: all interfaces)"))
        try:
            (r,) = await _ws(s, [{"type": "http/config/configure", "config": stable}])
            print(json.dumps(r, default=str))
        except (aiohttp.ClientError, ConnectionError) as err:
            print(f"connection closed during restart ({type(err).__name__}); expected")


async def cmd_components() -> None:
    async with aiohttp.ClientSession() as s:
        (r,) = await _ws(s, [{"type": "get_config"}])
        comps = set(r["result"]["components"])
        for c in ("http", "frontend", "zeroconf", "sentinel_link", "mqtt"):
            print(f"{c:15} {'LOADED' if c in comps else 'not loaded'}")
        print(f"total components: {len(comps)}; recovery_mode={r['result'].get('recovery_mode')}")


async def cmd_probe() -> None:
    async with aiohttp.ClientSession() as s:
        for p in ("/", "/api/", "/api/websocket", "/auth/authorize", "/manifest.json", "/api/sentinel_link/v1/info"):
            try:
                async with s.get(f"{BASE}{p}", allow_redirects=False) as r:
                    print(f"loopback GET {p:30} HTTP {r.status}")
            except Exception as err:  # noqa: BLE001
                print(f"loopback GET {p:30} {type(err).__name__}")


FAKE_MARKERS = ("tez669-fake-esp", "shellyplus1-02aabbccdd69", "Chromecast-tez669fake")
OWN_MARKER = os.environ.get("OWN_MARKER", "TEZ669")


async def cmd_flow_sentinel(node_id: str) -> None:
    """Config flow over REST, the way the UI does it. Broker = loopback Mosquitto, no TLS."""
    async with aiohttp.ClientSession() as s:
        token = await _access_token(s)
        h = {"Authorization": f"Bearer {token}"}
        (r,) = await _ws(s, [{"type": "config_entries/get", "domain": "sentinel_link"}])
        if r["result"]:
            print("sentinel_link entry exists:", [(e["title"], e["state"]) for e in r["result"]])
            return
        async with s.post(f"{BASE}/api/config/config_entries/flow", json={"handler": "sentinel_link"}, headers=h) as resp:
            step = await resp.json()
        broker = lambda p: {f"{p}_host": "127.0.0.1", f"{p}_port": 1883, f"{p}_username": "", f"{p}_password": "", f"{p}_tls": False}  # noqa: E731
        answers = {"local_broker": broker("local"), "cloud_broker": {**broker("cloud"), "node_id": node_id}, "features": {}}
        while step.get("type") == "form":
            sid = step["step_id"]
            if step.get("errors"):
                sys.exit(f"flow step {sid} errors: {step['errors']}")
            async with s.post(f"{BASE}/api/config/config_entries/flow/{step['flow_id']}", json=answers[sid], headers=h) as resp:
                print(f"flow step {sid}: HTTP {resp.status}")
                step = await resp.json()
        print("flow result:", step.get("type"), step.get("title"), step.get("reason", ""))


async def cmd_zc(secs: float) -> None:
    async with aiohttp.ClientSession() as s:
        token = await _access_token(s)
        seen: dict[str, dict] = {}
        async with s.ws_connect(f"{BASE}/api/websocket") as ws:
            await ws.receive_json()
            await ws.send_json({"type": "auth", "access_token": token})
            if (await ws.receive_json())["type"] != "auth_ok":
                sys.exit("websocket auth failed")
            await ws.send_json({"id": 1, "type": "zeroconf/subscribe_discovery"})
            end = time.monotonic() + secs
            while time.monotonic() < end:
                try:
                    m = await ws.receive_json(timeout=max(0.1, end - time.monotonic()))
                except asyncio.TimeoutError:
                    break
                if m.get("type") == "event":
                    for a in m["event"].get("add", []):
                        seen[a["name"]] = a
                    for rm in m["event"].get("remove", []):
                        seen.pop(rm["name"], None)
        types: dict[str, int] = {}
        for a in seen.values():
            types[a["type"]] = types.get(a["type"], 0) + 1
        print(f"HA zeroconf view: {len(seen)} services, {len(types)} types")
        for t_, n in sorted(types.items()):
            print(f"  {t_:40} {n}")
        for mk in FAKE_MARKERS:
            hit = [a for a in seen.values() if mk in a["name"]]
            print(f"  fake {mk:28} {'SEEN ' + str(hit[0]['ip_addresses']) if hit else 'not seen'}")
        own = [a["name"] for a in seen.values() if OWN_MARKER.lower() in a["name"].lower()]
        print(f"  own instances in HA's view: {own or '-'}")
        print("ZC " + json.dumps({"services": len(seen), "types": types,
                                  "fakes": {mk: any(mk in a["name"] for a in seen.values()) for mk in FAKE_MARKERS},
                                  "own": own}))


async def cmd_flows() -> None:
    async with aiohttp.ClientSession() as s:
        (r,) = await _ws(s, [{"type": "config_entries/flow/progress"}])
        rows = [(f["handler"], f["context"].get("source"), f.get("step_id")) for f in r["result"]]
        print(f"flows in progress: {len(rows)}")
        for row in sorted(rows):
            print("  handler=%s source=%s step=%s" % row)


DISCOVERY_SOURCES = {"zeroconf", "ssdp", "dhcp", "homekit", "bluetooth", "usb", "mqtt", "discovery",
                     "integration_discovery", "hassio"}


async def cmd_lan_cleanup() -> None:
    """Entries HA created by itself from LAN discovery (source is a discovery source) are removed;
    entries made through a user flow (sentinel_link) and HA's own defaults stay."""
    async with aiohttp.ClientSession() as s:
        token = await _access_token(s)
        h = {"Authorization": f"Bearer {token}"}
        (r,) = await _ws(s, [{"type": "config_entries/get"}])
        n = 0
        for e in r["result"]:
            if e.get("source") in DISCOVERY_SOURCES:
                async with s.delete(f"{BASE}/api/config/config_entries/entry/{e['entry_id']}", headers=h) as resp:
                    print(f"removed auto-added entry: {e['domain']} ({e['source']}) HTTP {resp.status}")
                    n += 1
        (r,) = await _ws(s, [{"type": "config_entries/flow/progress"}])
        flows = [f for f in r["result"] if f.get("context", {}).get("source") not in (None, "user")]
        if flows:
            res = await _ws(s, [{"type": "config_entries/ignore_flow", "flow_id": f["flow_id"],
                                 "title": f"contract test ignored {f['handler']}"} for f in flows])
            print("ignored discovery flows:", [(f["handler"], x.get("success")) for f, x in zip(flows, res)])
        print(f"LANCLEAN removed={n} ignored={len(flows)}")


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "wait":
        asyncio.run(cmd_wait(int(sys.argv[2]) if len(sys.argv) > 2 else 300))
    elif cmd == "onboard":
        asyncio.run(cmd_onboard())
    elif cmd == "ws":
        asyncio.run(cmd_ws(sys.argv[2]))
    elif cmd == "bind":
        asyncio.run(cmd_bind(sys.argv[2] if len(sys.argv) > 2 else ""))
    elif cmd == "components":
        asyncio.run(cmd_components())
    elif cmd == "probe":
        asyncio.run(cmd_probe())
    elif cmd == "flow-sentinel":
        asyncio.run(cmd_flow_sentinel(sys.argv[2]))
    elif cmd == "zc":
        asyncio.run(cmd_zc(float(sys.argv[2]) if len(sys.argv) > 2 else 20))
    elif cmd == "flows":
        asyncio.run(cmd_flows())
    elif cmd == "lan-cleanup":
        asyncio.run(cmd_lan_cleanup())
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
