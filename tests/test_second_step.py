"""From the internet a password alone signs nobody in (TEZ-975), nor does Google or Apple alone (TEZ-1017): the address rule, and every
door, run against the real code.

  rule    hub_mgmt/client_addr.py
  hub     hub_mgmt/login_service.py, the wrapper on the hub's login flow (Control Tower, phone app, and the portal behind it)
  link    sentinel_link/api/auth.py, authorize, new-token, and the code asked again before a new token or app;
          idtoken.py, the code after Google or Apple
  portal  stack/portal/portal.py, and the nginx line that makes the visitor's address visible (skipped when the image repo is not there)

No hub needed: the hub modules these files import are small stand-ins; the code under test is the real one."""
import asyncio
import base64
import json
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
    _mod("homeassistant.core", HomeAssistant=object, callback=lambda f: f)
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
    _mod(f"{sl}.views", _JSON_HEADERS={}, _Base=object, _api=lambda hass: hass.data["st"], _bearer=None, note_phone_refused=None,
         _err=lambda status, code, message, **k: web.json_response({"error": {"code": code, "message": message}}, status=status))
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


# ------------------------------------------------------------------ a sign-in never creates a person
def test_a_sign_in_never_creates_a_person(mods):
    """Somebody removed while their password is being checked came back as an administrator (live check: e2e_removed_person.py)."""
    class Refused(Exception):
        pass

    made = []

    async def core(credentials):
        made.append(credentials.name)
        return "person"

    cred = lambda name, new, kind="homeassistant": types.SimpleNamespace(name=name, is_new=new, auth_provider_type=kind)  # noqa: E731
    hass = types.SimpleNamespace(auth=types.SimpleNamespace(async_get_or_create_user=core))
    ha_auth = sys.modules["homeassistant.auth"]
    for error in (Refused, None):                    # None: a hub version without that error
        hass.auth.async_get_or_create_user = core
        ha_auth.__dict__.pop("DuplicateCredentialsError", None)
        if error:
            ha_auth.DuplicateCredentialsError = error
        sys.modules["homeassistant"].auth = ha_auth
        mods.svc.only_known_people(hass)
        once = hass.auth.async_get_or_create_user
        mods.svc.only_known_people(hass)
        assert hass.auth.async_get_or_create_user is once
        with pytest.raises(error or ValueError):
            asyncio.run(once(cred("removed", True)))
        assert asyncio.run(once(cred("known", False))) == "person"
        assert asyncio.run(once(cred("other way in", True, "trusted_networks"))) == "person"
    assert made == ["known", "other way in"] * 2


# ------------------------------------------------------------------ the hub's login flow, with the real wrapper
class Hub:
    """The parts of the hub core the wrapper touches.  Password "right"; "tina" has an authenticator app (code 123456), "nora" has none."""

    def __init__(self, mods, hooked=True):
        self.mods, self.flows, self.n, self.records, self.codes = mods, {}, 0, [], []
        self.remote = LAN                  # what the hub made of the connection (its trusted proxies already applied)
        self.blocked = {}                  # username -> why the hub core refuses this account, asked after the last step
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
            fl["user"] = d["username"]
            if d["username"] == "tina":
                fl["step"] = "mfa"
                return web.json_response({**form, "step_id": "mfa"})
        elif d.get("code") != "123456":
            return web.json_response({**form, "errors": {"base": "invalid_code"}})
        del self.flows[fid]
        if fl["user"] in self.blocked:
            return web.json_response({"message": "Login blocked: " + self.blocked[fl["user"]]}, status=403)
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


class OpenSocket:
    """What the hub keeps per open connection: its address, and a bound method that closes it."""

    def __init__(self, auth, rt, remote):
        self.remote, self.open = remote, True
        auth._revoke_callbacks.setdefault(rt.id, set()).add(self.async_auth_revoked)

    def async_auth_revoked(self):
        self.open = False


def test_hub_connections_from_the_internet_end_when_the_account_becomes_local_only(mods):
    """TEZ-1068: judged per connection; one session is open on the site and outside at the same time.  No session is removed."""
    rt = lambda i, ip=LAN: types.SimpleNamespace(id=i, last_used_ip=ip)  # noqa: E731
    phone, idle, other = rt("phone"), rt("idle", INTERNET), rt("other", INTERNET)
    ivan = types.SimpleNamespace(id="ivan", local_only=False, refresh_tokens={r.id: r for r in (phone, idle)})
    nora = types.SimpleNamespace(id="nora", local_only=False, refresh_tokens={"other": other})
    removed, heard = [], {}

    async def get_user(uid):
        return {"ivan": ivan, "nora": nora}.get(uid)
    auth = types.SimpleNamespace(_revoke_callbacks={}, async_get_user=get_user, async_remove_refresh_token=lambda r: removed.append(r.id))
    hass = types.SimpleNamespace(auth=auth, bus=types.SimpleNamespace(async_listen=heard.__setitem__))
    mods.svc.watch_local_only(hass)
    far, site, tailnet, portal, unknown = (OpenSocket(auth, phone, a) for a in (INTERNET, LAN, TAILNET, "172.18.0.5", None))
    noras = OpenSocket(auth, other, INTERNET)
    changed = lambda uid: asyncio.run(heard["user_updated"](types.SimpleNamespace(data={"user_id": uid})))  # noqa: E731
    changed("ivan"); changed("gone")            # another change of the account
    assert all(c.open for c in (far, site, tailnet, portal, unknown, noras))
    ivan.local_only = True
    changed("nora"); assert far.open
    changed("ivan")
    assert not far.open and not unknown.open and all(c.open for c in (site, tailnet, portal, noras)) and removed == []
    del auth._revoke_callbacks                  # a later hub without them: by session, as the next best thing
    assert mods.svc.end_internet_connections(hass, ivan) == 1 and removed == ["idle"]
    src = (CC / "hub_mgmt/__init__.py").read_text()
    assert "\n    watch_local_only(hass)\n" in src


# ------------------------------------------------------------------ Sentinel Link pages
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(b"v" * 50).digest()).rstrip(b"=").decode()
OAUTH = {"client_id": "app", "redirect_uri": "app://cb", "state": "s", "code_challenge": CHALLENGE, "code_challenge_method": "S256", "response_type": "code"}


class Book:
    def __init__(self):
        self.clients, self.minted = {"app": {"name": "App"}}, []

    redirect_ok = staticmethod(lambda c, r: True)

    def new_code(self, *a, **k):
        self.minted.append("code")
        return "the-code"

    def create_long_lived(self, uid, name, **k):
        self.minted.append("token")
        return {"id": "t1", "name": name, "max_role": k["max_role"], "expires": 1.0, "scopes": []}, "the-secret-token"


def link(mods, monkeypatch, view, form, *, remote, user="nora", headers=None, throttle=None, local=()):
    book, records = Book(), []

    async def record(**k):
        if k.get("kind") != "access":
            records.append((k["door"], k["outcome"], k["ip"]))

    async def check(_h, username, password):
        return (await get_user(username), None) if password == "right" else (None, "bad")

    async def mfa(_h, u):
        return {"totp": "Authenticator app"} if u.id == "tina" else {}

    class Module:
        async def async_validate(self, uid, d):
            return d["code"] == "123456"

    async def get_user(uid):
        return types.SimpleNamespace(id=uid, name=uid, is_active=True, local_only=uid in local)

    monkeypatch.setattr(mods.auth, "check_password", check)
    monkeypatch.setattr(mods.auth, "mfa_modules", mfa)
    st = types.SimpleNamespace(book=book, throttle=throttle or mods.tok.Throttle(), pending={"tk": {"user_id": "tina", "client_id": "app", "challenge": CHALLENGE, "module": "totp",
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
    for who in ("nora", "tina"):        # the page that makes tokens is not there at all, so it says nothing about the password either
        for pw in ("right", "wrong"):
            st, text, minted, rec = link(mods, monkeypatch, mods.auth.NewTokenView, {**creds(who, name="x", max_role="viewer"), "password": pw}, **way)
            assert (st, text, minted, rec) == (404, None, [], [])


@pytest.mark.parametrize("way", [via_nginx(LAN), via_nginx(TAILNET), {"remote": LAN}, {"remote": TAILNET}])
def test_link_local_is_unchanged(mods, monkeypatch, way):
    st, loc, minted, rec = link(mods, monkeypatch, mods.auth.AuthorizeView, creds("nora", **OAUTH), **way)
    assert st == 302 and "code=the-code" in loc and minted == ["code"] and rec[0][1] == "success"
    st, text, minted, _r = link(mods, monkeypatch, mods.auth.NewTokenView, creds("nora", name="x", max_role="viewer"), **way)
    assert st == 200 and "the-secret-token" in text and minted == ["token"]


def test_link_internet_with_two_step(mods, monkeypatch):
    way = via_nginx(INTERNET)
    st, text, minted, _r = link(mods, monkeypatch, mods.auth.AuthorizeView, creds("tina", **OAUTH), **way)
    assert st == 200 and minted == [] and 'name="code"' in text
    st, _t, minted, rec = link(mods, monkeypatch, mods.auth.AuthorizeView, {**OAUTH, "ticket": "tk", "code": "000000"}, **way)
    assert st == 401 and minted == [] and rec[0][1] == "wrong_2fa"
    st, loc, minted, _r = link(mods, monkeypatch, mods.auth.AuthorizeView, {**OAUTH, "ticket": "tk", "code": "123456"}, **way)
    assert st == 302 and minted == ["code"]


# ---- "local only" accounts (the installer): the hub's own sign-in keeps them out from the internet, and so must Link's doors (TEZ-971)
@pytest.mark.parametrize("who", ["nora", "tina"])
@pytest.mark.parametrize("way", [via_nginx(INTERNET), {"remote": INTERNET}, {"remote": INTERNET, "headers": {"X-Sentinel-Client-IP": LAN}}])
def test_link_site_only_account_from_the_internet(mods, monkeypatch, who, way):
    st, text, minted, rec = link(mods, monkeypatch, mods.auth.AuthorizeView, creds(who, **OAUTH), local=(who,), **way)
    assert st == 403 and minted == [] and mods.auth.SITE_ONLY_TEXT in text and 'name="code"' not in text and rec == [("link_app", "blocked", INTERNET)]
    st, text, _m, rec = link(mods, monkeypatch, mods.auth.AuthorizeView, {**creds(who, **OAUTH), "password": "wrong"}, local=(who,), **way)
    assert st == 401 and mods.auth.SITE_ONLY_TEXT not in text and rec[0][1] == "wrong_password"      # says nothing to somebody who guesses


@pytest.mark.parametrize("addr", [LAN, TAILNET])
def test_link_site_only_account_on_the_site_is_unchanged(mods, monkeypatch, addr):
    app, both = mods.auth.AuthorizeView, ("nora", "tina")
    assert link(mods, monkeypatch, app, creds("nora", **OAUTH), local=both, **via_nginx(addr))[0] == 302
    assert 'name="code"' in link(mods, monkeypatch, app, creds("tina", **OAUTH), local=both, **via_nginx(addr))[1]
    assert link(mods, monkeypatch, app, {**OAUTH, "ticket": "tk", "code": "123456"}, local=both, **via_nginx(addr))[0] == 302


def test_link_site_only_password_on_the_site_and_code_from_the_internet(mods, monkeypatch):
    st, text, minted, rec = link(mods, monkeypatch, mods.auth.AuthorizeView, {**OAUTH, "ticket": "tk", "code": "123456"}, local=("tina",), **via_nginx(INTERNET))
    assert st == 403 and minted == [] and mods.auth.SITE_ONLY_TEXT in text and rec == [("link_app", "blocked", INTERNET)]


def test_link_site_only_session_is_refused_from_the_internet_and_kept(mods):
    """Refresh and one-time code: refused outside, not used up, and good again on the site."""
    book, person = mods.tok.TokenBook(), types.SimpleNamespace(id="ivan", name="Ivan", is_active=True, local_only=True)
    book.clients["app"] = {"client_id": "app", "name": "App", "redirect_uris": ["app://cb"]}

    async def get_user(uid):
        return person if uid == "ivan" else None
    st = types.SimpleNamespace(book=book, throttle=mods.tok.Throttle(), log=lambda *a, **k: None, persist=lambda: None, role_for=lambda u: "manager")
    hass = types.SimpleNamespace(data={"st": st}, auth=types.SimpleNamespace(async_get_user=get_user))

    def post(addr, **form):
        async def body():
            return {"client_id": "app", **form}
        req = types.SimpleNamespace(app={"hass": hass}, remote="127.0.0.1", headers={"X-Sentinel-Client-IP": addr}, content_length=None, content_type="", post=body)
        r = asyncio.run(mods.auth.TokenView().post(req))
        return r.status, json.loads(r.text)
    first = book.issue_session("ivan", "app")["refresh_token"]
    before = json.dumps(book.to_dict(), sort_keys=True)
    for _ in range(12):
        assert post(INTERNET, grant_type="refresh_token", refresh_token=first)[1]["error"] == "site_only"
    assert json.dumps(book.to_dict(), sort_keys=True) == before
    st_, d = post(LAN, grant_type="refresh_token", refresh_token=first)
    assert st_ == 200 and d["access_token"]
    assert post(INTERNET, grant_type="refresh_token", refresh_token=first[:-3] + "xxx")[1]["error"] == "invalid_grant"      # a guess learns nothing
    verifier = "v" * 50
    code = book.new_code("app", "app://cb", CHALLENGE, "ivan")
    got = post(INTERNET, grant_type="authorization_code", code=code, redirect_uri="app://cb", code_verifier=verifier)
    assert got[1]["error"] == "site_only" and "access_token" not in got[1]
    person.local_only = False
    assert post(INTERNET, grant_type="refresh_token", refresh_token=d["refresh_token"])[0] == 200


def test_new_service_tokens_follow_the_account_and_older_ones_do_not(mods):
    book, t = mods.tok.TokenBook(), mods.tok
    book.clients["app"] = {"client_id": "app", "name": "App", "redirect_uris": ["app://cb"]}
    rec, secret = book.create_long_lived("ivan", "panel", max_role="viewer")
    assert t.follows_site_rule(book.authenticate(secret))
    kept = t.TokenBook()
    kept.load(json.loads(json.dumps(book.to_dict())))           # and after a restart
    assert t.follows_site_rule(kept.authenticate(secret))
    del rec["site_rule"]                                        # as every token made before the rule
    assert not t.follows_site_rule(book.authenticate(secret))
    assert t.follows_site_rule(book.authenticate(book.issue_session("ivan", "app")["access_token"]))
    assert not t.follows_site_rule(book.authenticate(book.issue_relay("ivan", "viewer")))


@pytest.fixture
def core(mods, monkeypatch):
    """The real api/core.py on the same stand-ins."""
    sl = "custom_components.sentinel_link.api"
    for n, attrs in {"homeassistant.const": {"EVENT_STATE_CHANGED": "state_changed"}, "homeassistant.helpers.device_registry": {}, "homeassistant.helpers.entity_registry": {},
                     "homeassistant.helpers.event": {"async_track_time_interval": None}, f"{sl}.commands": {}, f"{sl}.netaddr": {}, f"{sl}.support": {"reset_support_accounts": lambda *_a: asyncio.sleep(0)},
                     f"{sl}.cloud": {"CloudChannel": lambda st: types.SimpleNamespace(check_admin=lambda: asyncio.sleep(0), stop=lambda: None)}}.items():
        m = types.ModuleType(n)
        m.__dict__.update(attrs)
        monkeypatch.setitem(sys.modules, n, m)
        monkeypatch.setattr(sys.modules[n.rpartition(".")[0]], n.rpartition(".")[2], m, raising=False)
    for n in ("Event", "State"):
        monkeypatch.setattr(sys.modules["homeassistant.core"], n, object, raising=False)
    monkeypatch.setattr(sys.modules[f"{sl}.rbac"], "default_exposure", dict, raising=False)
    monkeypatch.setitem(sys.modules, f"{sl}.core_under_test", None)
    return _load(f"{sl}.core_under_test", CC / "sentinel_link/api/core.py")


def test_link_open_connections_end_when_the_account_becomes_local_only(mods, core, monkeypatch):
    """TEZ-1060: the minute check ends what came from the internet; the site, the tailnet and service tokens from before the rule stay."""
    ivan = types.SimpleNamespace(id="ivan", name="Ivan", is_active=True, system_generated=False, local_only=False)
    nora = types.SimpleNamespace(id="nora", name="Nora", is_active=True, system_generated=False, local_only=False)

    async def users():
        return [ivan, nora]

    async def user(uid):
        return {"ivan": ivan, "nora": nora}.get(uid)
    st = core.ApiState(types.SimpleNamespace(data={}, auth=types.SimpleNamespace(async_get_users=users, async_get_user=user)), "e", True, "n", "1")
    monkeypatch.setattr(st, "persist", lambda: None)
    monkeypatch.setattr(st, "role_for", lambda *_: "viewer")
    st.book.clients["app"] = {"client_id": "app", "name": "App", "redirect_uris": ["app://cb"]}
    session = st.book.issue_session("ivan", "app")["access_token"]
    ivans, noras = st.book.authenticate(session), st.book.authenticate(st.book.issue_session("nora", "app")["access_token"])
    (new, new_secret), (old, old_secret) = (st.book.create_long_lived("ivan", n, max_role="viewer") for n in ("new", "old"))
    del old["site_rule"]
    ended = []

    def visit(addr):
        return types.SimpleNamespace(remote="127.0.0.1", headers={"X-Sentinel-Client-IP": addr})

    def join(name, who, rec, addr):
        return st.add_connection(who, rec, visit(addr), lambda: ended.append(name))
    for name, who, rec, addr in (("app", ivan, ivans, INTERNET), ("new token", ivan, new, INTERNET), ("old token", ivan, old, INTERNET), ("app, site", ivan, ivans, LAN),
                                  ("app, tailnet", ivan, ivans, TAILNET), ("new token, site", ivan, new, LAN), ("nora", nora, noras, INTERNET)):
        join(name, who, rec, addr)
    st.remove_connection(join("left", ivan, ivans, INTERNET))
    asyncio.run(st._sweep())
    assert ended == [] and len(st.connections) == 7
    ivan.local_only = True
    asyncio.run(st._sweep()); asyncio.run(st._sweep())
    assert ended == ["app", "new token"]            # once each
    for secret, outside_ok in ((session, False), (new_secret, False), (old_secret, True)):       # and new requests follow the same rule
        assert bool(asyncio.run(st.authenticate(secret, visit(INTERNET)))) is outside_ok and asyncio.run(st.authenticate(secret, visit(LAN)))
    st.close_tokens(st.book.revoke(old["id"]))      # revoking still ends a connection at once, wherever it is
    assert ended[2:] == ["old token"]
    nora.is_active = False
    asyncio.run(st._sweep())
    assert ended[3:] == ["nora"]
    st.book.access[ivans["id"]]["expires"] = 0      # and so does the end of the token, on the site too
    asyncio.run(st._sweep())
    assert ended[4:] == ["app, site", "app, tailnet"] and [c["rec"] for c in st.connections.values()] == [new]
    st.async_stop()
    assert ended[6:] == ["new token, site"] and not st.connections


def test_every_place_that_takes_a_link_token_passes_the_request():
    src = {f: (CC / "sentinel_link" / f).read_text() for f in ("api/auth.py", "api/views.py", "api/idtoken.py", "gateway/views.py", "gateway/session.py")}
    calls = [c for t in src.values() for c in re.findall(r"(?:st|gs\.api)\.authenticate\((.*?)\)(?= if|\n)", t)]
    assert len(calls) == 5 and all(re.search(r"(^|, |\.)request$", c) for c in calls), calls


def test_token_refresh_and_api_calls_have_no_new_check():
    src = (CC / "sentinel_link/api/auth.py").read_text()
    body = src[src.index("class TokenView("):src.index("class TokensView(")]
    assert "from_internet" not in body and "NEEDS_2FA" not in body and "second_step_again" not in body


def test_link_a_stranger_cannot_lock_a_person_out(mods, monkeypatch):
    monkeypatch.setattr(mods.auth.asyncio, "sleep", lambda s: _done())      # the answers get slower; not while testing
    t, app = mods.tok.Throttle(), mods.auth.AuthorizeView
    for i in range(30):
        st = link(mods, monkeypatch, app, {**creds("tina", **OAUTH), "password": f"guess{i}"}, throttle=t, **via_nginx(f"203.0.113.{i // 6}"))[0]
        assert st == (429 if i % 6 == 5 else 401), i
    assert t.delay("tina") == 5.0
    assert link(mods, monkeypatch, app, creds("tina", **OAUTH), throttle=t, **via_nginx(INTERNET))[0] == 200      # asked for the code
    assert link(mods, monkeypatch, app, creds("tina", **OAUTH), throttle=t, **via_nginx(LAN))[0] == 200


async def _done():
    return None


# ------------------------------------------------------------------ the code again, for an app session that hands out access
def again(mods, monkeypatch, *, addr, user="tina", rec=None, body=None, throttle=None):
    async def mfa(_h, u):
        return {"totp": "Authenticator app"} if u.id == "tina" else {}

    async def validate(uid, d):
        return d["code"] == "123456"

    async def record(**k):
        pass
    monkeypatch.setattr(mods.auth, "mfa_modules", mfa)
    st = types.SimpleNamespace(throttle=throttle or mods.tok.Throttle(), log=lambda *a, **k: None, persist=lambda: None)
    hass = types.SimpleNamespace(data={"hub_mgmt": {"logins": types.SimpleNamespace(record=record)}},
                                 auth=types.SimpleNamespace(get_auth_mfa_module=lambda m: types.SimpleNamespace(async_validate=validate)))

    class Req(dict):
        remote, headers, path = "127.0.0.1", {"X-Sentinel-Client-IP": addr}, "/x"
    r = asyncio.run(mods.auth.second_step_again(hass, st, Req(sl_token={"refresh_id": "r1"} if rec is None else rec), types.SimpleNamespace(id=user), body or {}))
    return None if r is None else (r.status, json.loads(r.text)["error"]["code"])


def test_new_token_from_an_app_needs_the_code_from_the_internet_only(mods, monkeypatch):
    assert again(mods, monkeypatch, addr=LAN) is None and again(mods, monkeypatch, addr=TAILNET, user="nora", rec={}) is None
    assert again(mods, monkeypatch, addr=INTERNET) == (403, "second_step_needed")
    assert again(mods, monkeypatch, addr=INTERNET, body={"code": "000000"}) == (403, "wrong_code")
    assert again(mods, monkeypatch, addr=INTERNET, body={"code": "123 456"}) is None
    assert again(mods, monkeypatch, addr=INTERNET, user="nora", body={"code": "123456"}) == (403, "needs_2fa")
    assert again(mods, monkeypatch, addr=INTERNET, rec={"kind": "long_lived"}, body={"code": "123456"}) == (403, "second_step_impossible")
    t = mods.tok.Throttle()
    got = [again(mods, monkeypatch, addr=f"203.0.113.{i}", body={"code": "000000"}, throttle=t) for i in range(11)]
    assert got[-1] == (429, "slow_down") and set(got[:-1]) == {(403, "wrong_code")}


# ------------------------------------------------------------------ Google and Apple stand in for the password only
@pytest.fixture(scope="module")
def idt(mods):
    pytest.importorskip("jwt")
    sl = "custom_components.sentinel_link"
    sys.modules[sl].const = _mod(f"{sl}.const", SIGNIN_GOOGLE_AUDIENCES=[], SIGNIN_APPLE_AUDIENCES=[], SIGNIN_CONFIG_FILE="x.json")
    for n in ("identity", "tez_idtoken"):
        setattr(sys.modules[f"{sl}.api"], n, _load(f"{sl}.api.{n}", CC / f"sentinel_link/api/{n}.py"))
    return _load(f"{sl}.api.idtoken", CC / "sentinel_link/api/idtoken.py")


class GoogleHub:
    """A hub where Google always says yes to the person named in the ID token.  "tina" has an authenticator app, "nora" has none."""

    def __init__(self, mods, idt, monkeypatch):
        async def mfa(_h, u):
            return {"totp": "Authenticator app"} if u.id == "tina" else {}

        async def validate(uid, d):
            return d["code"] == "123456"

        async def record(**k):
            self.records.append(k["outcome"])

        async def get_user(uid):
            return types.SimpleNamespace(id=uid, name=uid, is_active=True, system_generated=False, credentials=[], local_only=uid in self.local)

        async def refresh(user, **k):
            return types.SimpleNamespace(id="rt", token=f"refresh-{user.id}")

        async def check(provider, token, nonce):
            return types.SimpleNamespace(sub=token, email=None, email_verified=False)

        async def yes(_p):
            return True
        monkeypatch.setattr(idt, "mfa_modules", mfa)
        monkeypatch.setattr(idt, "household_role", lambda h, u: "owner")
        self.idt, self.idn, self.records, self.linked, self.local = idt, sys.modules["custom_components.sentinel_link.api.identity"], [], {"tina", "nora"}, set()
        self.st = types.SimpleNamespace(book=Book(), throttle=mods.tok.Throttle(), pending={}, log=lambda *a, **k: None, persist=lambda: None, role_for=lambda u: "manager",
                                        made_by_support=lambda *_a: True)
        store = types.SimpleNamespace(find=lambda p, sub: sub if sub in self.linked else None, bind_pending=lambda *a: None, allowed=lambda uid, role: True, linked_by=lambda *_a: None,
                                      note_portal_session=lambda *a: None)
        self.ids = types.SimpleNamespace(store=store, nonces=self.idn.NonceBook(), enabled=lambda p: True, keys_ok=yes, check=check, persist=lambda: None)
        self.hass = types.SimpleNamespace(data={"st": self.st, idt.DATA: self.ids, "hub_mgmt": {"logins": types.SimpleNamespace(record=record)}},
                                          auth=types.SimpleNamespace(async_get_user=get_user, async_create_refresh_token=refresh, async_create_access_token=lambda *a: "access",
                                                                     get_auth_mfa_module=lambda m: types.SimpleNamespace(async_validate=validate)))

    def post(self, view, form, headers):
        async def go():
            async def body():
                return form
            req = types.SimpleNamespace(app={"hass": self.hass}, remote="127.0.0.1", headers=headers, content_length=None, content_type="", post=body)
            r = await view().post(req)
            return r.status, json.loads(r.text)
        return asyncio.run(go())

    APP = {"client_id": "app", "redirect_uri": "app://cb", "code_challenge": CHALLENGE, "state": "s"}

    def app(self, who, addr):
        nid, _n = self.ids.nonces.issue(self.idn.app_binding("app", CHALLENGE))
        return self.post(self.idt.IdTokenView, {**self.APP, "provider": "google", "id_token": who, "nonce_id": nid}, {"X-Sentinel-Client-IP": addr})

    def app_code(self, ticket, code, addr, **more):
        return self.post(self.idt.IdTokenCodeView, {**self.APP, "ticket": ticket, "code": code, **more}, {"X-Sentinel-Client-IP": addr})

    def portal(self, who, addr):
        nid, _n = self.ids.nonces.issue(self.idn.session_binding("portal:" + hashlib.sha256(b"sec").hexdigest()))
        return self.post(self.idt.PortalIdTokenView, {"secret": "sec", "nonce_id": nid, "provider": "google", "id_token": who, "client_id": PORTAL_ID}, {"X-Tez-Client-IP": addr})

    def portal_code(self, ticket, code, addr, **more):
        return self.post(self.idt.PortalIdTokenCodeView, {"secret": "sec", "client_id": PORTAL_ID, "ticket": ticket, "code": code, **more}, {"X-Tez-Client-IP": addr})


@pytest.fixture
def google(mods, idt, monkeypatch):
    return GoogleHub(mods, idt, monkeypatch)


@pytest.mark.parametrize("door", ["app", "portal"])
def test_google_without_two_step_is_refused_from_the_internet_only(google, door):
    st, j = getattr(google, door)("nora", INTERNET)
    assert (st, j["error"]) == (403, "needs_2fa") and google.st.book.minted == [] and "refresh_token" not in j and google.records[-1] == "needs_2fa"
    for addr in (LAN, TAILNET):
        assert getattr(google, door)("nora", addr)[0] == 200


def test_google_portal_address_that_cannot_be_read_is_the_internet(google):
    assert google.portal("nora", "?")[1]["error"] == "needs_2fa"


@pytest.mark.parametrize("addr", [INTERNET, LAN])
def test_google_with_two_step_asks_for_the_code(google, addr):
    st, j = google.app("tina", addr)
    assert (st, j["error"]) == (403, "mfa_required") and google.st.book.minted == []
    st, w = google.app_code(j["ticket"], "000000", addr)
    assert (st, w["error"]) == (401, "wrong_code") and google.st.book.minted == []
    st, d = google.app_code(j["ticket"], "123456", addr)
    assert (st, d) == (200, {"code": "the-code", "state": "s"})
    assert google.app_code(j["ticket"], "123456", addr)[1]["error"] == "invalid_ticket"       # once
    st, j = google.portal("tina", addr)
    assert (st, j["error"]) == (403, "mfa_required") and "refresh_token" not in j
    st, d = google.portal_code(j["ticket"], "123456", addr)
    assert st == 200 and d["refresh_token"] == "refresh-tina"


@pytest.mark.parametrize("door", ["app", "portal"])
@pytest.mark.parametrize("who", ["nora", "tina"])
def test_google_site_only_account(google, door, who):
    google.local.add(who)
    st, j = getattr(google, door)(who, INTERNET)
    assert (st, j["error"]) == (403, "site_only") and "ticket" not in j and "refresh_token" not in j and google.records[-1] == "blocked" and google.st.book.minted == []
    for addr in (LAN, TAILNET):
        assert getattr(google, door)(who, addr)[0] == (200 if who == "nora" else 403)       # 403: asked for the code
    if who == "tina":                               # Google on the site, the code from the internet
        t = getattr(google, door)(who, LAN)[1]["ticket"]
        st, j = getattr(google, door + "_code")(t, "123456", INTERNET)
        assert (st, j["error"]) == (403, "site_only") and google.st.pending.get(t) is None and google.st.book.minted == []


def test_google_ticket_works_only_where_it_was_made(google):
    a, p = google.app("tina", INTERNET)[1]["ticket"], google.portal("tina", INTERNET)[1]["ticket"]
    for got in (google.app_code(p, "123456", INTERNET), google.portal_code(a, "123456", INTERNET), google.app_code("junk", "123456", INTERNET),
                google.portal_code(p, "123456", INTERNET, secret="other"), google.app_code(a, "123456", INTERNET, code_challenge="B" * 43)):
        assert got[0] in (400, 401) and got[1]["error"] == "invalid_ticket", got
    assert google.st.book.minted == []


def test_google_ticket_ends_after_five_wrong_codes_and_when_the_link_is_gone(google):
    t = google.app("tina", INTERNET)[1]["ticket"]
    assert [google.app_code(t, "000000", INTERNET)[1]["error"] for _ in range(6)] == ["wrong_code"] * 5 + ["invalid_ticket"]
    t = google.app("tina", LAN)[1]["ticket"]
    google.linked.discard("tina")
    assert google.app_code(t, "123456", LAN)[1]["error"] == "not_allowed"


def test_google_ticket_is_no_password_ticket(mods, monkeypatch, google):
    """The password page's code step must not take it."""
    google.app("tina", INTERNET)
    src = (CC / "sentinel_link/api/auth.py").read_text()
    assert 't.get("via")' in src[src.index("step 2: second factor"):src.index("step 1: username")]
    assert all(t["via"] == "idtoken" for t in google.st.pending.values())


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
@pytest.mark.parametrize("ip", [TAILNET, INTERNET])
@pytest.mark.parametrize("why,want", [("User cannot authenticate remotely", "site_only"), ("User is local only", "site_only"), ("User is not active", None)])
def test_portal_says_why_the_hub_refused_an_account(mods, ip, why, want):
    """TEZ-1068: password and code are right and the hub refuses the account: the right message, and no failed try.  A wrong code still counts."""
    p = _load("portal_under_test", STACK / "portal/portal.py")

    async def go():
        hub = Hub(mods)
        hub.blocked = {"tina": why, "nora": why}
        async with TestServer(hub.app) as srv, aiohttp.ClientSession() as http:
            p.HA = f"http://127.0.0.1:{srv.port}"
            app = web.Application()
            app["http"] = http
            app.router.add_post("/portal/login", p.h_login)
            app.router.add_post("/portal/login/mfa", p.h_login_mfa)
            async with TestClient(TestServer(app)) as c:
                async def post(path, **body):
                    r = await c.post(path, json=body, headers={"X-Requested-With": "portal", "X-Real-IP": ip})
                    assert not r.cookies
                    return r.status, await r.json()

                async def sign_in(code):
                    st, j = await post("/portal/login", username="tina", password="right")
                    return *await post("/portal/login/mfa", token=j["token"], code=code), j["token"]
                for _ in range(12):             # more than any limit
                    st, j, token = await sign_in("123456")
                    assert st == 403 and j.get("code") == want and j["restart"] is True and "code is not right" not in j["error"]
                    assert (j["error"] == p.SITE_ONLY_TEXT) is (want == "site_only") and token not in p.MFA_PENDING
                st, j = await post("/portal/login", username="nora", password="right")
                assert (st, j["error"]) == (403, p.SITE_ONLY_TEXT if want else j["error"]) and "does not support" not in j["error"]
                assert not p.FAILS
                st, j, token = await sign_in("000000")
                assert (st, j["error"]) == (401, "That code is not right.") and token in p.MFA_PENDING and p.FAILS
    asyncio.run(go())


@needs_stack
def test_portal_local_only_account(mods, monkeypatch):
    """The analyst's two cases (TEZ-1054): password on the site and code outside, and a session made on the site; and the flag turned on later."""
    p = _load("portal_under_test", STACK / "portal/portal.py")
    assert p.SITE_ONLY_TEXT == mods.auth.SITE_ONLY_TEXT
    assert '"local_only": bool(connection.user.local_only)' in (CC / "hub_mgmt/__init__.py").read_text()
    who, gone, down = {"name": "Ivan", "role": "installer", "caps": [], "local_only": True}, [], []

    async def call(self, http, payload, timeout=120):
        if down:
            raise ConnectionError
        return {"success": True, "result": dict(who)}

    async def revoke(self, http):
        gone.append(self.username)
    monkeypatch.setattr(p.Session, "call", call); monkeypatch.setattr(p.Session, "revoke", revoke)

    def req(addr, cookie="", path="/portal/me"):
        return types.SimpleNamespace(app={"http": None}, headers={"X-Real-IP": addr}, remote="127.0.0.1", cookies={"tez_session": cookie}, path=path, raw_path=path)

    async def go():
        start = lambda ip: p.start_session(req(ip), {"refresh_token": "r", "access_token": "a"}, "ivan", ip, "password", True)  # noqa: E731
        inside = lambda ip: p.get_session(req(ip, tok))[0] is not None  # noqa: E731
        r = await start(INTERNET)
        assert r.status == 403 and json.loads(r.text) == {"error": p.SITE_ONLY_TEXT, "code": "site_only", "restart": True}
        assert not r.cookies and not p.SESSIONS and gone == ["ivan"]
        r = await start(LAN)
        assert r.status == 200
        tok = r.cookies["tez_session"].value
        assert inside(LAN) and inside(TAILNET) and not inside(INTERNET) and not inside("?") and inside(LAN)     # refused outside, kept for the site

        async def handler(rq):
            return web.json_response({}, status=200 if p.get_session(rq)[0] else 401)
        visit = lambda ip: p.closed_list(req(ip, tok), handler)  # noqa: E731
        who["local_only"] = False
        assert (await visit(INTERNET)).status == 401            # asked less than 30 s ago
        p.SESSIONS[tok].role_at = 0
        assert (await visit(INTERNET)).status == 200
        who["local_only"] = True                                # turned on for somebody who is signed in
        p.SESSIONS[tok].role_at = 0
        assert (await visit(INTERNET)).status == 401 and (await visit(LAN)).status == 200
        down.append(1); p.SESSIONS[tok].role_at = 0
        assert (await visit(INTERNET)).status == 401            # hub away: what it said last counts
        down.clear(); del who["local_only"]; p.SESSIONS[tok].role_at = 0        # an answer without the field changes nothing
        assert (await visit(INTERNET)).status == 401
    asyncio.run(go())


@needs_stack
def test_portal_limits_are_the_ones_of_the_link_page(mods):
    p = _load("portal_under_test", STACK / "portal/portal.py")
    for ip in (INTERNET, "2001:db8:1:2::9", LAN, TAILNET, "?"):
        assert set(p.password_keys(ip, "nora")) == set(mods.tok.password_keys(ip, "nora", p.from_internet(ip))), ip
        assert set(p.code_keys(ip, "nora")) == set(mods.tok.code_keys(ip, "nora", p.from_internet(ip))), ip
    for kind, n in mods.tok.Throttle.LIMITS.items():
        assert p.FAIL_LIMITS[kind] == n


@needs_stack
def test_portal_a_stranger_cannot_lock_a_person_out():
    p = _load("portal_under_test", STACK / "portal/portal.py")
    for i in range(30):
        p.note_fail(*p.password_keys(f"203.0.113.{i}", "nora"), *p.password_keys(f"203.0.113.{i}", "nora"), "slow:nora", "slow:nora")
    assert not p.fail_wait(*p.password_keys(INTERNET, "nora")) and not p.fail_wait(*p.password_keys(LAN, "nora"))
    assert p.slow_down("nora") == 5.0 and p.slow_down("tina") == 0
    for _ in range(5):
        p.note_fail(*p.password_keys(INTERNET, "nora"))
    assert p.fail_wait(*p.password_keys(INTERNET, "nora")) and not p.fail_wait(*p.password_keys(INTERNET, "tina"))
    for _ in range(5):                       # the site network, as before: 5 from one address
        p.note_fail(*p.password_keys(LAN, "tina"))
    assert p.fail_wait(*p.password_keys(LAN, "olga")) and not p.fail_wait(*p.password_keys("192.168.0.51", "tina"))


@needs_stack
def test_portal_and_nginx_have_the_same_closed_list():
    """Both lists are written by hand; the running test is tools/nginx-outside-test.sh in the image repo."""
    p = _load("portal_under_test", STACK / "portal/portal.py")
    conf = (STACK / "nginx/conf.d/default.conf").read_text()
    block = conf[conf.index("map $uri $tez_public {"):conf.index("map $request_uri $tez_odd {")]
    rules = [(m.group(1), m.group(2)) for m in re.finditer(r"^\s+(\S+)\s+([01]);", block, re.M) if m.group(1) != "default"]

    def nginx(path):
        if (path, "1") in rules:
            return True
        return next((v == "1" for k, v in rules if k.startswith("~") and re.search(k[1:], path)), False)
    for path in ("/portal/info", "/portal/me", "/portal/ws", "/portal/logout", "/portal/stepup", "/portal/login", "/portal/login/mfa", "/portal/login/google",
                 "/portal/login/google/start", "/portal/backup/abc-1", "/portal/fullbackup/a.tar.gz", "/portal/debug/bundle", "/portal/agent/turn",
                 "/portal/vision/live/ticket", "/portal/vision/media/clip/1.2-a", "/api/net/apply", "/api/backup/list"):
        assert nginx(path) and p.OUTSIDE_OK.fullmatch(path), path
    for path in ("/api/ts/up", "/api/iot/run", "/api/auth", "/api/mqtt/lan", "/api/states", "/api/websocket", "/auth/token", "/portal/agent/a/b", "/portal/new", "/data/basic.json"):
        assert not nginx(path) and not p.OUTSIDE_OK.fullmatch(path), path
    geo = conf[conf.index("geo $tez_outside {"):conf.index("map $uri $tez_public {")]
    assert sorted(re.findall(r"([0-9a-f:.]+/\d+) 0;", geo)) == sorted(str(n) for n in p.LOCAL_NETS)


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
