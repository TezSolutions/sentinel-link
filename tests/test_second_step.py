"""From the internet a password alone signs nobody in (TEZ-975): the address rule, and every password door, run against the real code.

  rule    hub_mgmt/client_addr.py
  hub     hub_mgmt/login_service.py, the wrapper on the hub's login flow (Control Tower, phone app, and the portal behind it)
  link    sentinel_link/api/auth.py, authorize and new-token
  portal  stack/portal/portal.py, and the nginx line that makes the visitor's address visible (skipped when the image repo is not there)

No hub needed: the hub modules these files import are small stand-ins; the code under test is the real one."""
import asyncio
import base64
import hashlib
import importlib.util
import pathlib
import re
import sys
import time
import types

import pytest

aiohttp = pytest.importorskip("aiohttp")
from aiohttp import web  # noqa: E402
from aiohttp.test_utils import TestClient, TestServer  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
CC = next((p for p in (ROOT / "custom_components", ROOT / "HA/config/custom_components") if (p / "hub_mgmt").is_dir()), None)
if CC is None:
    pytest.skip("integrations not next to the tests", allow_module_level=True)
STACK = next((p for p in (ROOT, pathlib.Path.home() / "tez-sentinel-image/stack") if (p / "portal/portal.py").is_file()), None)
needs_stack = pytest.mark.skipif(STACK is None, reason="image repo not next to this one")

INTERNET, LAN, TAILNET = "8.8.4.4", "192.168.0.50", "100.101.102.103"
PORTAL_ID, TOWER_ID = "http://127.0.0.1:8123/", "https://node.controltower.example/"


def _mod(name, **attrs):
    m = types.ModuleType(name)
    m.__dict__.update(attrs)
    sys.modules[name] = m
    return m


def _pkg(name):
    m = _mod(name)
    m.__path__ = []
    return m


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


@pytest.fixture(scope="module")
def mods():
    """Load the real modules with stand-ins for the hub, and put sys.modules back afterwards."""
    before = dict(sys.modules)
    for n in ("homeassistant", "homeassistant.helpers", "homeassistant.auth", "homeassistant.components", "custom_components",
              "custom_components.hub_mgmt", "custom_components.sentinel_link", "custom_components.sentinel_link.api"):
        _pkg(n)
    _mod("homeassistant.helpers.storage", Store=lambda *a, **k: None)
    _mod("homeassistant.auth.models", Credentials=object)
    _mod("homeassistant.components.http", HomeAssistantView=object)
    _mod("homeassistant.core", HomeAssistant=object)
    hm, sl = "custom_components.hub_mgmt", "custom_components.sentinel_link.api"
    out = types.SimpleNamespace()
    out.addr = _load(f"{hm}.client_addr", CC / "hub_mgmt/client_addr.py")
    out.log = _load(f"{hm}.login_log", CC / "hub_mgmt/login_log.py")
    sys.modules[hm].login_log = out.log
    out.svc = _load(f"{hm}.login_service", CC / "hub_mgmt/login_service.py")
    out.tok = _load(f"{sl}.tokens", CC / "sentinel_link/api/tokens.py")
    sys.modules[sl].tokens = out.tok
    sys.modules[sl].rbac = _mod(f"{sl}.rbac")
    _mod(f"{sl}.core", API_DATA="sentinel_link_api", ApiState=object)
    _mod(f"{sl}.openapi", BASE="/api/sentinel_link/v1")
    _mod(f"{sl}.views", _JSON_HEADERS={}, _Base=object, _api=lambda hass: hass.data["st"], _bearer=None, _err=None, note_phone_refused=None)
    out.auth = _load(f"{sl}.auth", CC / "sentinel_link/api/auth.py")
    yield out
    for n in set(sys.modules) - set(before):
        del sys.modules[n]
    sys.modules.update(before)


# ------------------------------------------------------------------ the rule
@pytest.mark.parametrize("addr", ["127.0.0.1", "10.1.2.3", "172.16.0.1", "172.18.0.1", "172.31.255.255", "192.168.0.154", "169.254.3.4",
                                  "100.64.0.1", "100.74.137.20", "100.127.255.254", "::1", "fd7a:115c:a1e0::7528:8915", "fe80::1", "fe80::1%eth0",
                                  "::ffff:192.168.1.5", "::ffff:100.74.137.20", " 10.0.0.1 "])
def test_site_and_tailnet_are_local(mods, addr):
    assert mods.addr.from_internet(addr) is False


@pytest.mark.parametrize("addr", ["8.8.8.8", "139.59.54.115", "165.22.220.118", "172.15.0.1", "172.32.0.1", "192.169.0.1", "100.63.255.255",
                                  "100.128.0.1", "11.0.0.1", "203.0.113.7", "2001:4860:4860::8888", "::ffff:8.8.8.8", "64:ff9b::a00:1", "0.0.0.0"])
def test_public_addresses_are_the_internet(mods, addr):
    assert mods.addr.from_internet(addr) is True


@pytest.mark.parametrize("addr", [None, "", "?", "unknown", "localhost", "10.0.0.1, 8.8.8.8", "10.0.0.1:443", "10.0.0", 7.5])
def test_what_cannot_be_read_is_the_internet(mods, addr):
    assert mods.addr.from_internet(addr) is True


def test_the_rule_is_written_once(mods):
    src = "".join((CC / f).read_text() for f in ("hub_mgmt/login_service.py", "sentinel_link/api/auth.py"))
    assert "100.64." not in src and "192.168" not in src
    assert mods.auth.from_internet is mods.addr.from_internet and mods.svc.from_internet is mods.addr.from_internet


# ------------------------------------------------------------------ the hub's login flow, with the real wrapper
class Hub:
    """The parts of the hub core the wrapper touches.  Password "right"; "tina" has an authenticator app (code 123456), "nora" has none."""

    def __init__(self, mods, hooked=True):
        self.mods, self.flows, self.n, self.records, self.codes = mods, {}, 0, [], []
        self.remote = LAN                  # what the hub made of the connection (its trusted proxies already applied)
        self.app = web.Application(middlewares=[self._remote])
        self.app.router.add_post("/auth/login_flow", self.start)
        self.app.router.add_post("/auth/login_flow/{flow_id}", self.step)
        self.app.router.add_post("/auth/token", self.token)
        svc = types.SimpleNamespace(record=self._record, _flow_users={})
        svc.after_flow = types.MethodType(mods.svc.LoginService.after_flow, svc)
        self.views = []
        self.hass = types.SimpleNamespace(http=types.SimpleNamespace(app=self.app, register_view=self.views.append), data={"hub_mgmt": {"logins": svc}},
                                          auth=types.SimpleNamespace(login_flow=types.SimpleNamespace(async_get=self._get)))
        mods.svc._HOOKED["done"] = False
        if hooked:                         # False = the first seconds after a hub start, before the integration has loaded
            assert mods.svc.install_flow_hook(self.hass, svc) is True

    @web.middleware
    async def _remote(self, request, handler):
        xff = request.headers.get("X-Forwarded-For")      # the portal's hop is trusted by the hub, as on a node
        return await handler(request.clone(remote=xff or self.remote))

    async def _record(self, **k):
        self.records.append((k["username"], k["door"], k["outcome"], k["ip"]))

    def _get(self, fid):
        return {"step_id": self.flows[fid]["step"]}       # KeyError = unknown flow

    async def start(self, request):
        self.n += 1
        fid = f"f{self.n}"
        self.flows[fid] = {"step": "init"}
        return web.json_response({"type": "form", "step_id": "init", "flow_id": fid, "errors": {}})

    async def step(self, request):
        fid, d = request.match_info["flow_id"], await request.json()
        fl = self.flows.get(fid)
        if fl is None:
            return web.json_response({"message": "Invalid flow specified"}, status=404)
        form = {"type": "form", "flow_id": fid, "step_id": fl["step"], "errors": {}}
        if fl["step"] == "init":
            if d.get("password") != "right":
                return web.json_response({**form, "errors": {"base": "invalid_auth"}})
            if d["username"] == "tina":
                fl["step"] = "mfa"
                return web.json_response({**form, "step_id": "mfa"})
        elif d.get("code") != "123456":
            return web.json_response({**form, "errors": {"base": "invalid_code"}})
        del self.flows[fid]
        self.codes.append(f"code-{fid}")
        return web.json_response({"type": "create_entry", "flow_id": fid, "result": self.codes[-1]})

    async def token(self, request):
        return web.json_response({}, status=400)


def signin(mods, remote, user, *, password="right", code=None, client_id=TOWER_ID, headers=None, extra=None):
    async def go():
        hub = Hub(mods)
        hub.remote = remote
        async with TestClient(TestServer(hub.app)) as c:
            fid = (await (await c.post("/auth/login_flow", json={"client_id": client_id})).json())["flow_id"]
            r = await c.post(f"/auth/login_flow/{fid}", headers=headers or {},
                             json={"client_id": client_id, "username": user, "password": password, **(extra or {})})
            if code is not None:
                assert (r.status, (await r.json())["step_id"]) == (200, "mfa")
                r = await c.post(f"/auth/login_flow/{fid}", headers=headers or {}, json={"client_id": client_id, "code": code})
            return r.status, await r.json(), await r.text(), hub
    return asyncio.run(go())


@pytest.mark.parametrize("remote", [LAN, TAILNET, "127.0.0.1"])
def test_hub_local_sign_in_is_unchanged(mods, remote):
    st, j, _t, hub = signin(mods, remote, "nora")
    assert (st, j["type"], j["result"]) == (200, "create_entry", "code-f1") and hub.records == [("nora", "hub", "success", remote)]
    st, j, _t, _h = signin(mods, remote, "tina", code="123456")
    assert (st, j["type"]) == (200, "create_entry")


def test_hub_internet_without_two_step_is_refused_and_gets_no_code(mods):
    st, j, text, hub = signin(mods, INTERNET, "nora")
    assert st == 403 and j == {"message": mods.addr.REFUSED_TEXT, "code": "needs_2fa"}
    assert hub.codes and hub.codes[0] not in text
    assert hub.records == [("nora", "hub", "needs_2fa", INTERNET)]


def test_hub_internet_with_two_step(mods):
    st, j, _t, hub = signin(mods, INTERNET, "tina", code="123456")
    assert (st, j["type"]) == (200, "create_entry") and hub.records[-1][2] == "success"
    st, j, _t, hub = signin(mods, INTERNET, "tina", code="000000")
    assert (st, j["type"], j["errors"]) == (200, "form", {"base": "invalid_code"}) and hub.records[-1][2] == "wrong_2fa"


def test_hub_internet_wrong_password_says_nothing_about_two_step(mods):
    st, j, text, hub = signin(mods, INTERNET, "nora", password="wrong")
    assert (st, j["errors"]) == (200, {"base": "invalid_auth"}) and "wo-step" not in text and hub.records[-1][2] == "wrong_password"


@pytest.mark.parametrize("client_id", [TOWER_ID, PORTAL_ID])
@pytest.mark.parametrize("headers", [{"X-Tez-Client-IP": LAN}, {"X-Tez-Client-IP": "127.0.0.1"}, {"X-Sentinel-Client-IP": LAN}, {"X-Real-IP": LAN},
                                     {"Host": "192.168.0.154"}, {"Forwarded": "for=192.168.0.9"}])
def test_hub_visitor_cannot_make_itself_local(mods, client_id, headers):
    assert signin(mods, INTERNET, "nora", client_id=client_id, headers=headers)[0] == 403


def test_hub_extra_fields_do_not_pass_for_the_second_step(mods):
    for extra in ({"code": "123456"}, {"code": "123456", "step_id": "mfa"}, {"multi_factor_auth_module": "totp"}):
        assert signin(mods, INTERNET, "nora", extra=extra)[0] == 403


def test_hub_portal_reports_an_internet_visitor(mods):
    """The hub sees loopback when it does not take the portal's X-Forwarded-For: the portal's own header then decides."""
    assert signin(mods, "127.0.0.1", "nora", client_id=PORTAL_ID, headers={"X-Tez-Client-IP": INTERNET})[0] == 403
    assert signin(mods, "127.0.0.1", "nora", client_id=PORTAL_ID, headers={"X-Tez-Client-IP": "?"})[0] == 403
    assert signin(mods, "127.0.0.1", "nora", client_id=PORTAL_ID, headers={"X-Tez-Client-IP": LAN})[0] == 200


def test_hub_answer_that_cannot_be_read_is_refused_from_outside_only(mods):
    async def go(remote):
        req = types.SimpleNamespace(remote=remote, headers={}, json=lambda: asyncio.sleep(0, {"client_id": TOWER_ID}))
        return [await mods.svc.lacks_second_step(req, step, types.SimpleNamespace(status=st, body=b)) for step, st, b in
                (("init", 200, b"<html>"), (None, 200, b'{"type":"create_entry"}'), ("mfa", 200, b'{"type":"create_entry"}'), ("init", 404, b"{}"))]
    assert asyncio.run(go(INTERNET)) == [True, True, False, False] and asyncio.run(go(LAN)) == [False] * 4


def test_hub_says_that_the_check_is_in_place_only_when_it_is(mods):
    """nginx lets sign-ins from the gateway through on this answer."""
    hub = Hub(mods)
    (view,) = hub.views
    assert (view.url, view.requires_auth) == ("/api/hub_mgmt/signin_guard", False)
    assert asyncio.run(view.get(None)).status == 204
    mods.svc._HOOKED["done"], seen = False, []
    broken = types.SimpleNamespace(http=types.SimpleNamespace(app=web.Application(), register_view=seen.append))
    assert mods.svc.install_flow_hook(broken, None) is False and not seen


def test_sessions_made_while_the_hub_was_starting_are_ended(mods):
    """The hub answers sign-ins before the wrapper is in place."""
    now = time.time()

    def rt(name, ip, age=30, kind="normal"):
        return types.SimpleNamespace(name=name, last_used_ip=ip, token_type=kind, created_at=types.SimpleNamespace(timestamp=lambda: now - age))

    def user(uid, *rts, system=False):
        return types.SimpleNamespace(id=uid, system_generated=system, refresh_tokens={r.name: r for r in rts})
    users = [user("nora", rt("gap", INTERNET), rt("lan", LAN), rt("tailnet", TAILNET), rt("portal", "127.0.0.1"), rt("before", INTERNET, age=3600),
                  rt("never-used", None), rt("long-lived", INTERNET, kind="long_lived_access_token")),
             user("tina", rt("with-code", INTERNET)), user("system", rt("sys", INTERNET), system=True)]
    gone, rec = [], []

    async def get_users():
        return users

    async def mfa(u):
        return {"totp": "x"} if u.id == "tina" else {}

    async def record(**k):
        rec.append((k["user"].id, k["outcome"], k["ip"]))
    hass = types.SimpleNamespace(auth=types.SimpleNamespace(async_get_users=get_users, async_get_enabled_mfa=mfa,
                                                            async_remove_refresh_token=lambda r: gone.append(r.name)))
    assert asyncio.run(mods.svc.end_start_gap_sessions(hass, types.SimpleNamespace(record=record))) == 1
    assert gone == ["gap"] and rec == [("nora", "needs_2fa", INTERNET)]


# ------------------------------------------------------------------ Sentinel Link pages
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(b"v" * 50).digest()).rstrip(b"=").decode()
OAUTH = {"client_id": "app", "redirect_uri": "app://cb", "state": "s", "code_challenge": CHALLENGE, "code_challenge_method": "S256", "response_type": "code"}


class Throttle:
    locked = staticmethod(lambda k: False)
    fail = ok = staticmethod(lambda k: None)


class Book:
    def __init__(self):
        self.clients, self.minted = {"app": {"name": "App"}}, []

    redirect_ok = staticmethod(lambda c, r: True)

    def new_code(self, *a, **k):
        self.minted.append("code")
        return "the-code"

    def create_long_lived(self, uid, name, **k):
        self.minted.append("token")
        return {"id": "t1", "name": name}, "the-secret-token"


def link(mods, monkeypatch, view, form, *, remote, user="nora", headers=None):
    book, records = Book(), []

    async def record(**k):
        records.append((k["door"], k["outcome"], k["ip"]))

    async def check(_h, username, password):
        return (types.SimpleNamespace(id=username, name=username), None) if password == "right" else (None, "bad")

    async def mfa(_h, u):
        return {"totp": "Authenticator app"} if u.id == "tina" else {}

    class Module:
        async def async_validate(self, uid, d):
            return d["code"] == "123456"

    async def get_user(uid):
        return types.SimpleNamespace(id=uid, name=uid)

    monkeypatch.setattr(mods.auth, "check_password", check)
    monkeypatch.setattr(mods.auth, "mfa_modules", mfa)
    st = types.SimpleNamespace(book=book, throttle=Throttle(), pending={"tk": {"user_id": "tina", "client_id": "app", "challenge": CHALLENGE, "module": "totp",
                                                                              "exp": time.time() + 60}},
                               log=lambda *a, **k: None, persist=lambda: None, role_for=lambda u: "manager", may_hold_tokens=lambda u: True)
    hass = types.SimpleNamespace(data={"st": st, "hub_mgmt": {"logins": types.SimpleNamespace(record=record)}},
                                 auth=types.SimpleNamespace(async_get_user=get_user, get_auth_mfa_module=lambda m: Module()))

    async def post():
        return form
    req = types.SimpleNamespace(app={"hass": hass}, remote=remote, headers=headers or {}, content_length=None, content_type="", post=post)

    async def go():
        try:
            r = await view().post(req)
            return r.status, r.text
        except web.HTTPFound as e:
            return 302, e.headers["Location"]
    st_, text = asyncio.run(go())
    return st_, text, book.minted, records


def via_nginx(addr):
    """nginx connects from loopback / the container network and names the visitor in its own header."""
    return {"remote": "127.0.0.1", "headers": {"X-Sentinel-Client-IP": addr}}


def creds(user, **more):
    return {"username": user, "password": "right", **more}


@pytest.mark.parametrize("way", [via_nginx(INTERNET), {"remote": INTERNET}, {"remote": INTERNET, "headers": {"X-Sentinel-Client-IP": LAN}},
                                 {"remote": INTERNET, "headers": {"X-Tez-Client-IP": LAN, "X-Forwarded-For": LAN}}])
def test_link_internet_password_alone_gets_nothing(mods, monkeypatch, way):
    st, text, minted, rec = link(mods, monkeypatch, mods.auth.AuthorizeView, creds("nora", **OAUTH), **way)
    assert st == 403 and minted == [] and mods.addr.REFUSED_TEXT in text and rec == [("link_app", "needs_2fa", INTERNET)]
    st, text, minted, rec = link(mods, monkeypatch, mods.auth.NewTokenView, creds("nora", name="x"), **way)
    assert st == 403 and minted == [] and mods.addr.REFUSED_TEXT in text and rec == [("link_token", "needs_2fa", INTERNET)]
    st, text, minted, _r = link(mods, monkeypatch, mods.auth.NewTokenView, creds("tina", name="x"), **way)
    assert st == 400 and minted == []


@pytest.mark.parametrize("way", [via_nginx(LAN), via_nginx(TAILNET), {"remote": LAN}, {"remote": TAILNET}])
def test_link_local_is_unchanged(mods, monkeypatch, way):
    st, loc, minted, rec = link(mods, monkeypatch, mods.auth.AuthorizeView, creds("nora", **OAUTH), **way)
    assert st == 302 and "code=the-code" in loc and minted == ["code"] and rec[0][1] == "success"
    st, text, minted, _r = link(mods, monkeypatch, mods.auth.NewTokenView, creds("nora", name="x"), **way)
    assert st == 200 and "the-secret-token" in text and minted == ["token"]


def test_link_internet_with_two_step(mods, monkeypatch):
    way = via_nginx(INTERNET)
    st, text, minted, _r = link(mods, monkeypatch, mods.auth.AuthorizeView, creds("tina", **OAUTH), **way)
    assert st == 200 and minted == [] and 'name="code"' in text
    st, _t, minted, rec = link(mods, monkeypatch, mods.auth.AuthorizeView, {**OAUTH, "ticket": "tk", "code": "000000"}, **way)
    assert st == 401 and minted == [] and rec[0][1] == "wrong_2fa"
    st, loc, minted, _r = link(mods, monkeypatch, mods.auth.AuthorizeView, {**OAUTH, "ticket": "tk", "code": "123456"}, **way)
    assert st == 302 and minted == ["code"]


def test_token_refresh_and_api_calls_have_no_new_check():
    src = (CC / "sentinel_link/api/auth.py").read_text()
    body = src[src.index("class TokenView("):src.index("class NewTokenView(")]
    assert "from_internet" not in body and "NEEDS_2FA" not in body


# ------------------------------------------------------------------ history
def test_history_keeps_the_refusal_and_counts_it_as_failed(mods):
    lg = mods.log.LoginLog()
    e = [lg.append(user_id="u", username="nora", name="Nora", role="homeowner", door="portal", outcome="needs_2fa", ip=INTERNET) for _ in range(3)]
    assert e[0]["outcome"] == "needs_2fa" and "failed_burst" in e[2]["flags"] and lg.known_ips == {}
    assert lg.summary("u", "homeowner")["last_24h"]["failed"] == 3 and lg.verify()["ok"]


# ------------------------------------------------------------------ node portal and nginx
@needs_stack
def test_portal_has_the_same_rule(mods):
    portal = _load("portal_under_test", STACK / "portal/portal.py")
    assert portal.LOCAL_NETS == mods.addr.LOCAL_NETS and portal.NEEDS_2FA_TEXT == mods.addr.REFUSED_TEXT
    for a in (None, "", "?", "10.0.0.1, 8.8.8.8", INTERNET, "2001:4860::1", "::ffff:8.8.8.8", "::ffff:192.168.1.5", LAN, TAILNET, "127.0.0.1", "fe80::1%eth0", " 10.0.0.1 "):
        assert portal.from_internet(a) is mods.addr.from_internet(a), a


@needs_stack
@pytest.mark.parametrize("hooked", [True, False], ids=["hub-running", "hub-starting"])
@pytest.mark.parametrize("ip,user,want", [(INTERNET, "nora", 403), (LAN, "nora", 502), (TAILNET, "nora", 502), (INTERNET, "tina", 200), (LAN, "tina", 200)])
def test_portal_login(mods, ip, user, want, hooked):
    """502 = signed in as far as the hub is concerned (this stand-in hub gives no tokens); 200 = asked for the code."""
    portal = _load("portal_under_test", STACK / "portal/portal.py")

    async def go():
        hub = Hub(mods, hooked)
        hub.remote = "127.0.0.1"
        async with TestServer(hub.app) as srv, aiohttp.ClientSession() as http:
            portal.HA = f"http://127.0.0.1:{srv.port}"
            app = web.Application()
            app["http"] = http      # as portal.py does
            app.router.add_post("/portal/login", portal.h_login)
            async with TestClient(TestServer(app)) as c:
                r = await c.post("/portal/login", json={"username": user, "password": "right"}, headers={"X-Requested-With": "portal", "X-Real-IP": ip})
                return r.status, await r.json(), r.cookies
    st, j, cookies = asyncio.run(go())
    assert st == want and not cookies
    if want == 403:
        assert j == {"error": mods.addr.REFUSED_TEXT, "code": "needs_2fa"}
    if want == 200:
        assert j["mfa"] is True


@needs_stack
def test_nginx_shows_the_visitors_address_whatever_the_gateways_address_is():
    """Without this every internet visitor has the gateway's tailnet address, which is local, and nothing is ever refused."""
    conf = re.sub(r"#.*", "", (STACK / "nginx/conf.d/default.conf").read_text())
    tls = conf[conf.index("listen 443 ssl default_server"):]
    for line in ("set_real_ip_from 100.64.0.0/10;", "set_real_ip_from fd7a:115c:a1e0::/48;", "real_ip_header X-Forwarded-For;", "real_ip_recursive off;"):
        assert line in tls, line
    assert not re.search(r"set_real_ip_from\s+(0\.0\.0\.0/0|::/0|10\.|192\.168\.|172\.16\.)", conf)       # the LAN is never believed
    assert "X-Real-IP $remote_addr" in (STACK / "nginx/conf.d/portal-proxy.inc").read_text()
    assert "X-Sentinel-Client-IP $remote_addr" in (STACK / "nginx/conf.d/ha-proxy.inc").read_text()
