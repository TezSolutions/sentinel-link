"""TEZ-1078: streams and links of the hub that check an account only once, or never, when a person loses access.  Run: python3 -m pytest tests/test_open_streams.py
The real hub, its real camera, event stream and live video, and the real nginx are in tests/lab_open_streams.sh."""
import asyncio
import importlib.util
import os
import pathlib
import re
import sys
import types

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

CC = pathlib.Path(__file__).resolve().parents[1] / "custom_components"
if not CC.exists():         # inside an image: stack/regression next to stack/HA
    CC = pathlib.Path(__file__).resolve().parents[1] / "HA/config/custom_components"
NET, LAN, TAIL = "203.0.113.10", "192.168.1.20", "100.101.102.103"
OLD, OLD2 = "a" * 32, "b" * 32
CONF = f"""ingress:
  frigate:
    work_mode: ingress
    static_token: {OLD}
    require_admin: true
    url: http://127.0.0.1:5000
  music:
    static_token: {OLD2}   # kept
    url: http://127.0.0.1:8095
  pihole:
    url: http://127.0.0.1:8053
other:
  password: {OLD}
"""


@pytest.fixture(scope="module")
def os_mod():
    before = dict(sys.modules)
    for n in ("custom_components", "custom_components.hub_mgmt"):
        m = types.ModuleType(n)
        m.__path__ = []
        sys.modules[n] = m
    for n in ("client_addr", "open_streams"):
        full = f"custom_components.hub_mgmt.{n}"
        sp = importlib.util.spec_from_file_location(full, CC / f"hub_mgmt/{n}.py")
        sys.modules[full] = m = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(m)
    yield m
    sys.modules.clear()
    sys.modules.update(before)


def person(uid, admin=False, local=False, active=True):
    return types.SimpleNamespace(id=uid, is_admin=admin, local_only=local, is_active=active)


class Entity:
    def __init__(self):
        self.access_tokens, self.written = ["old1", "old2"], 0

    def async_update_token(self):
        self.access_tokens.append("new")

    def async_write_ha_state(self):
        self.written += 1


class Store:
    def __init__(self):
        self._configs = {n: types.SimpleNamespace(name=n, static_token=t) for n, t in (("frigate", OLD), ("music", OLD2), ("pihole", ""))}
        self._user_tokens = {"s1": {"user_info": {"id": "ivan"}}, "s2": {"user_info": {"id": "nora"}}}
        self.live = {"t-" + OLD, "t-" + OLD2, "random"}

    def new_token(self, cfg, now):
        self.live = {"t-" + c.static_token for c in self._configs.values() if c.static_token} | {"random"}


class Dash:
    def __init__(self, mode, conf):
        self.mode, self.conf, self.saved = mode, conf, 0

    async def async_load(self, force):
        if self.conf is None:
            raise LookupError
        return self.conf

    async def async_save(self, conf):
        self.conf, self.saved = conf, self.saved + 1


def make_hub(tmp_path, people):
    (tmp_path / "configuration.yaml").write_text(CONF)
    os.chmod(tmp_path / "configuration.yaml", 0o640)
    frame = lambda t: {"views": [{"cards": [{"type": "iframe", "url": f"/api/ingress/t-{t}/"}]}, {"title": t}]}  # noqa: E731
    fired, heard = [], {}

    async def users():
        return list(people.values())

    async def user(uid):
        return people.get(uid)

    async def job(fn, *a):
        return fn(*a)
    hass = types.SimpleNamespace(
        auth=types.SimpleNamespace(async_get_users=users, async_get_user=user), config=types.SimpleNamespace(path=lambda n: str(tmp_path / n)),
        bus=types.SimpleNamespace(async_listen=heard.__setitem__, async_fire=fired.append), async_add_executor_job=job, http=None,
        data={"camera": types.SimpleNamespace(entities=[Entity()]), "image": types.SimpleNamespace(entities=[Entity()]),
              "stream": {"streams": [types.SimpleNamespace(access_token="live")]}, "ingress": {"config": Store()},
              "lovelace": types.SimpleNamespace(dashboards={None: Dash("storage", None), "admin": Dash("storage", frame(OLD)), "own": Dash("storage", frame("c" * 32)), "y": Dash("yaml", frame(OLD))})})

    async def change(uid, event="user_updated"):
        await heard[event](types.SimpleNamespace(data={"user_id": uid}))
    return hass, change, fired


async def with_streams(os_mod, hass, body, may=lambda path: True):
    """A real aiohttp server in front of `body(open_one, state)`; every request that `may` in stays open until the server or the client ends it."""
    async def handler(req):
        if not may(req.path):
            return web.Response(status=403)
        r = web.StreamResponse()
        await r.prepare(req)
        while True:
            await r.write(b"x")
            await asyncio.sleep(.02)
    app = web.Application()
    app.router.add_get("/{p:.*}", handler)
    async with TestServer(app) as srv, TestClient(srv) as c:
        hass.http = types.SimpleNamespace(runner=srv.runner)
        ended, tasks = {}, []

        async def read(key, path, head):
            async with c.get(path, headers=head) as r:
                if r.status != 200:
                    ended[key] = r.status
                    return
                ended[key] = False
                try:
                    while await r.content.readany():
                        pass
                except Exception:  # noqa: BLE001
                    pass
            ended[key] = True

        async def open_one(key, path, ip=None):
            tasks.append(asyncio.create_task(read(key, path, {"X-Forwarded-For": ip} if ip else {})))
            while key not in ended:
                await asyncio.sleep(.01)
        try:
            await body(open_one, ended)
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


def test_only_streams_from_the_internet_are_cut(os_mod, tmp_path):
    ivan = person("ivan")
    hass, change, _ = make_hub(tmp_path, {"ivan": ivan})

    async def body(open_one, ended):
        await os_mod.watch_lost_access(hass)
        for p in ("/api/stream", "/api/camera_proxy_stream/camera.x?token=t", "/api/image_proxy_stream/image.x", "/api/hls/ab/playlist.m3u8", "/api/frigate/f/mse/x", "/api/ingress/t-x/",
                  "/api/%73tream"):
            await open_one(("net", p), p, NET)
        await open_one(("net", "by the site"), "/api/stream", f"{NET}, {LAN}")         # one internet address on the way is enough
        for ip in (LAN, TAIL, None):
            await open_one((ip, "cam"), "/api/camera_proxy_stream/camera.x", ip)
            await open_one((ip, "ev"), "/api/stream", ip)
        await open_one(("other", "ws"), "/api/websocket", NET)
        await open_one(("other", "still"), "/api/camera_proxy/camera.x", NET)
        ivan.name = "Ivan the second"
        await change("ivan")
        await asyncio.sleep(.1)
        assert not any(ended.values())          # another change of the account ends nothing
        ivan.local_only = True
        await change("ivan")
        await asyncio.sleep(.2)
        assert {k: v for k, v in ended.items() if v != (k[0] == "net")} == {}
    asyncio.run(with_streams(os_mod, hass, body))


@pytest.mark.parametrize("delay", [0, .01, .1])
def test_a_service_page_that_comes_back_at_once_is_cut_too(os_mod, tmp_path, delay):
    """The old link works until the configuration is written.  Who comes back in that time must not stay."""
    ivan = person("ivan", True)
    hass, change, _ = make_hub(tmp_path, {"ivan": ivan})
    store = hass.data["ingress"]["config"]

    async def slow(fn, *a):
        await asyncio.sleep(delay)
        return fn(*a)
    hass.async_add_executor_job = slow

    async def body(open_one, ended):
        await os_mod.watch_lost_access(hass)
        tries = []

        async def viewer():
            while not tries or ended[tries[-1]] in (False, True):       # until it is refused
                tries.append(len(tries))
                await open_one(tries[-1], f"/api/ingress/t-{OLD}/", NET)
                while ended[tries[-1]] is False:
                    await asyncio.sleep(.001)
        v = asyncio.create_task(viewer())
        await asyncio.sleep(.1)
        assert ended == {0: False}
        ivan.is_admin = False
        await change("ivan")
        await asyncio.wait([v], timeout=2)
        v.cancel()
        assert ended[tries[-1]] == 403, ended
        assert len(tries) > 2 or delay < .1, "it never came back while the configuration was written, so this checked nothing"
    asyncio.run(with_streams(os_mod, hass, body, may=lambda path: path.split("/")[3] in store.live))


@pytest.mark.parametrize("how", ["local_only", "disabled", "removed", "no longer admin"])
@pytest.mark.parametrize("admin", [True, False])
def test_what_is_renewed(os_mod, tmp_path, how, admin):
    ivan, nora = person("ivan", admin), person("nora", True)
    people = {"ivan": ivan, "nora": nora}
    hass, change, fired = make_hub(tmp_path, people)
    hass.http = types.SimpleNamespace(runner=types.SimpleNamespace(server=types.SimpleNamespace(connections=[])))
    cam, img = hass.data["camera"].entities[0], hass.data["image"].entities[0]
    video, store, dash = hass.data["stream"]["streams"][0], hass.data["ingress"]["config"], hass.data["lovelace"].dashboards

    async def go():
        await os_mod.watch_lost_access(hass)
        await change("nora")
        await change("ivan")
        assert video.access_token == "live" and cam.written == 0
        if how == "local_only":
            ivan.local_only = True
        elif how == "disabled":
            ivan.is_active = False
        elif how == "removed":
            del people["ivan"]
        else:
            ivan.is_admin = False
        await change("ivan", "user_removed" if how == "removed" else "user_updated")
        lost = how != "no longer admin" or admin
        assert (cam.access_tokens, img.access_tokens, cam.written, video.access_token) == ((["new"], ["new"], 1, None) if lost else (["old1", "old2"], ["old1", "old2"], 0, "live"))
        assert set(store._user_tokens) == ({"s2"} if lost else {"s1", "s2"})
        await change("ivan", "user_updated")
        assert cam.written == (1 if lost else 0)        # once per loss, not at every later change
    asyncio.run(go())
    text = (tmp_path / "configuration.yaml").read_text()
    links = re.findall(r"static_token: (\w+)", text)
    if admin and how != "local_only":                   # a "local only" administrator still is one, on the site
        assert OLD not in links and OLD2 not in links and len(set(links)) == 2 and all(re.fullmatch("[0-9a-f]{32}", x) for x in links)
        assert text.replace(links[0], OLD).replace(links[1], OLD2) == CONF      # nothing else in the file, also not the same text elsewhere
        assert os.stat(tmp_path / "configuration.yaml").st_mode & 0o777 == 0o640 and os.listdir(tmp_path) == ["configuration.yaml"]
        assert store.live == {"t-" + links[0], "t-" + links[1], "random"}
        assert dash["admin"].conf["views"] == [{"cards": [{"type": "iframe", "url": f"/api/ingress/t-{links[0]}/"}]}, {"title": OLD}] and dash["admin"].saved == 1
        assert dash["own"].saved == dash["y"].saved == 0 and fired == ["panels_updated"]
    else:
        assert text == CONF and store.live == {"t-" + OLD, "t-" + OLD2, "random"} and dash["admin"].saved == 0


def test_links_stay_when_the_configuration_cannot_be_written(os_mod, tmp_path, monkeypatch):
    ivan = person("ivan", True)
    hass, change, _ = make_hub(tmp_path, {"ivan": ivan})
    hass.http = types.SimpleNamespace(runner=None)      # and the list of connections is gone, as in a later hub: the other steps still run

    def full(*a):
        raise OSError("disk full")
    monkeypatch.setattr(os_mod.os, "replace", full)

    async def go():
        await os_mod.watch_lost_access(hass)
        ivan.is_active = False
        await change("ivan")
    asyncio.run(go())
    assert (tmp_path / "configuration.yaml").read_text() == CONF and os.listdir(tmp_path) == ["configuration.yaml"]
    assert hass.data["lovelace"].dashboards["admin"].saved == 0 and "t-" + OLD in hass.data["ingress"]["config"].live
    assert hass.data["camera"].entities[0].access_tokens == ["new"]


def test_a_hub_without_cameras_or_service_pages(os_mod, tmp_path):
    ivan = person("ivan", True)
    hass, change, fired = make_hub(tmp_path, {"ivan": ivan})
    hass.data, hass.http = {}, types.SimpleNamespace(runner=types.SimpleNamespace(server=types.SimpleNamespace(connections=[])))

    async def go():
        await os_mod.watch_lost_access(hass)
        ivan.is_active = False
        await change("ivan")
    asyncio.run(go())
    assert fired == [] and (tmp_path / "configuration.yaml").read_text() == CONF


def test_it_is_switched_on():
    assert "\n    await watch_lost_access(hass)\n" in (CC / "hub_mgmt/__init__.py").read_text()
