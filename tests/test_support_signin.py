"""Nobody but Tez support changes or uses the sign-in of the Tez Solutions support account through the Link API (TEZ-1085).

The Link API asked who was calling, never whose sign-in was changed: an administrator could link a Google address to the support account, or
make an access key for it. Several lists and logs also gave its name and id, which is all that took.

Runs the real Link API (state, token book, sign-in links, REST views, WebSocket commands), gateway and hub_mgmt rules. Only the hub core, Google
and the password check are stand-ins."""
import asyncio
import importlib.util
import json
import sys
import time
import types

import pytest
from test_limited_users import CC, GW, HM, m  # noqa: F401 - m is a fixture
from test_phones_people import SL, House, g  # noqa: F401 - g is a fixture

pytest.importorskip("jwt")
N = types.SimpleNamespace
NAME, SHOWN = "Ravi of Tez", "Tez Solutions support"
APP = {"client_id": "app", "redirect_uri": "app://cb", "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}


class Unauthorized(Exception):
    pass


@pytest.fixture(scope="module")
def s(m, g):  # noqa: F811
    """The real Link API on top of what `m` and `g` loaded."""
    def mod(name, **attrs):
        x = sys.modules.setdefault(name, types.ModuleType(name))
        x.__dict__.update(attrs)
        parent, _, leaf = name.rpartition(".")
        setattr(sys.modules[parent], leaf, x)
        return x

    def load(name, path):
        spec = importlib.util.spec_from_file_location(name, CC / path)
        x = sys.modules[name] = importlib.util.module_from_spec(spec)
        parent, _, leaf = name.rpartition(".")
        setattr(sys.modules[parent], leaf, x)
        spec.loader.exec_module(x)
        return x

    def require_admin(fn):
        def inner(hass, connection, msg):
            if not connection.user.is_admin:
                raise Unauthorized
            return fn(hass, connection, msg)
        return inner
    mod("homeassistant.const", EVENT_STATE_CHANGED="state_changed")
    mod("homeassistant.core", Event=object, State=object, Context=object)
    mod("homeassistant.exceptions", HomeAssistantError=Exception, ServiceNotFound=Exception)
    mod("homeassistant.auth.models", Credentials=object)
    mod("homeassistant.components.camera")
    mod("homeassistant.helpers.event", async_track_time_interval=None)
    sys.modules["homeassistant.components"].websocket_api.require_admin = require_admin
    load(HM + ".client_addr", "hub_mgmt/client_addr.py")
    load(SL + ".const", "sentinel_link/const.py")
    out = N(**{n: load(f"{SL}.api.{n}", f"sentinel_link/api/{n}.py") for n in (
        "rbac", "commands", "netaddr", "cloud_rules", "cloud", "core", "openapi", "views", "auth", "identity", "tez_idtoken", "idtoken", "websocket")})
    ent = sys.modules[HM + ".entities"]
    ent._role, ent._audit = m.pkg._role, lambda *a, **k: None
    out.keys_page = load(HM + ".service_tokens_real", "hub_mgmt/service_tokens.py")
    return out


class Req(dict):
    def __init__(self, hass, token=None, body=None, query=None):
        super().__init__()
        self.app, self.query, self.remote, self.path, self.body = {"hass": hass}, query or {}, "192.168.1.20", "/x", body
        self.headers, self.content_length, self.content_type = {"Authorization": f"Bearer {token}"}, None, ""

    async def json(self):
        return self.body

    async def post(self):
        return self.body


class Site(House):
    """An owner, a second administrator `adm`, the support account `vendor`, a home owner and the lower roles; Google on, everybody's password "right"."""

    def __init__(self, m, g, s, monkeypatch):  # noqa: F811
        super().__init__(m, g)
        self.s, self.people["vendor"].name = s, NAME
        self.data["hub_mgmt"]["logins"] = self.svc = m.service.LoginService(self)
        self.svc.store, self.svc._announce = N(async_delay_save=lambda *a: None), lambda _e: None
        self.link = self.gs.api = self.data["sentinel_link_api"] = s.core.ApiState(self, "e", True, "n", "1")
        self.link.book.clients["app"] = {"client_id": "app", "name": "App", "redirect_uris": ["app://cb"]}
        self.ids = self.data[s.idtoken.DATA] = s.idtoken.IdentityState(self)
        self.ids.cfg = {"google_audiences": ["x"]}

        async def google(_provider, token, _nonce):
            return N(sub="sub-" + token, email=token, email_verified=True)

        async def password(_h, uname, pw):
            return (self.people[uname], "") if pw == "right" else (None, "bad")

        async def no_mfa(_h, _u):
            return {}
        self.ids.check = google
        for x in (s.idtoken, s.auth):
            monkeypatch.setattr(x, "check_password", password)
            monkeypatch.setattr(x, "mfa_modules", no_mfa)

    def key(self, who, by=None):
        rec, secret = self.link.book.create_long_lived(who, "Panel", max_role="admin", scopes=["users:write"], created_by=by or who)
        assert rec, secret
        return secret

    async def rest(self, view, who, method="get", body=None, args=(), **query):
        r = await getattr(view(), method)(Req(self, self.key(who), body, query), *args)
        return r.status, json.loads(r.text)

    async def links(self, who, **body):
        return await self.rest(self.s.idtoken.IdentitiesView, who, "post", {"provider": "google", "password": "right", **body})

    async def ws(self, fn, who, **msg):
        out = []
        c = N(user=self.people[who], send_result=lambda _i, r: out.append(r), send_error=lambda _i, code, _t: out.append(code))
        r = fn(self, c, {"id": 1, **msg})
        if asyncio.iscoroutine(r):
            await r
        return out[0]

    async def google(self, email):
        """Sign in to the app with this Google account."""
        nid, _nonce = self.ids.nonces.issue(self.s.identity.app_binding("app", APP["code_challenge"]))
        r = await self.s.idtoken.IdTokenView().post(Req(self, body={**APP, "provider": "google", "id_token": email, "nonce_id": nid}))
        return r.status, json.loads(r.text)

    def kept(self):
        return json.dumps([self.ids.store.links, self.ids.store.allow])


@pytest.fixture
def h(m, g, s, monkeypatch):  # noqa: F811
    return Site(m, g, s, monkeypatch)


def hidden(data):
    text = json.dumps(data)
    return NAME not in text and '"vendor"' not in text and "/vendor" not in text


# ------------------------------------------------------------------ changing it
CHANGES = {"link_email": {"email": "me@example.com"}, "unlink": {}, "allow": {"allowed": True}}


@pytest.mark.parametrize("active", [True, False])
@pytest.mark.parametrize("action", CHANGES)
@pytest.mark.parametrize("who", ["adm", "owner"])
def test_an_administrator_cannot_change_the_support_accounts_sign_in(h, who, action, active):
    async def run():
        h.people["vendor"].is_active = active
        h.ids.store.link_self("vendor", "google", "sub-ravi", "ravi@example.com")
        before = h.kept()
        r = await h.links(who, action=action, user_id="vendor", **CHANGES[action])
        assert r[0] == 404 and h.kept() == before
        assert r == await h.links(who, action=action, user_id="nobody", **CHANGES[action])       # nothing tells that there is such an account
        assert r == await h.links(who, action=action, user_id="vendor", provider="other", password="wrong")
    asyncio.run(run())


@pytest.mark.parametrize("action", CHANGES)
@pytest.mark.parametrize("who,target", [("adm", "owner"), ("owner", "adm"), ("vendor", "adm")])
def test_nor_that_of_another_administrator(h, who, target, action):
    """As in the portal: an administrator's sign-in belongs to that person only."""
    async def run():
        h.ids.store.link_self(target, "google", "sub-x", "x@example.com")
        before = h.kept()
        st, r = await h.links(who, action=action, user_id=target, **CHANGES[action])
        assert (st, r["error"]["code"]) == (403, "forbidden") and h.kept() == before
        assert h.link.audit[0]["result"] == "denied"
    asyncio.run(run())


@pytest.mark.parametrize("who", ["adm", "vendor"])
def test_it_still_works_for_people_one_manages_and_for_oneself(h, who):
    async def run():
        for target in ("home", "installer", "manager", "viewer", "plain"):
            for action in ("link_email", "allow", "unlink"):
                st, r = await h.links(who, action=action, user_id=target, **{**CHANGES[action], "email": target + "@example.com"} if action == "link_email" else CHANGES[action])
                assert st == 200, (target, action, r)
        assert (await h.links(who, action="link_email", email="own@example.com"))[0] == 200
        assert (await h.links(who, action="unlink"))[0] == 200
    asyncio.run(run())


def test_reading_the_links(h):
    async def run():
        v = h.s.idtoken.IdentitiesView
        h.ids.store.link_self("vendor", "google", "sub-ravi", "ravi@example.com")
        assert await h.rest(v, "adm", user_id="vendor") == await h.rest(v, "adm", user_id="nobody") and (await h.rest(v, "adm", user_id="vendor"))[0] == 404
        assert (await h.rest(v, "adm", user_id="owner"))[0] == 200 and (await h.rest(v, "adm", user_id="viewer"))[0] == 200
        assert (await h.rest(v, "vendor"))[1]["links"] and (await h.rest(v, "vendor", user_id="vendor"))[1]["links"]
    asyncio.run(run())


def make_key(h, who, target):
    return h.ws(h.s.websocket.ws_token_create, who, user_id=target, name="Panel", max_role="viewer")


def test_access_keys_for_somebody_else(h):
    async def run():
        assert await make_key(h, "adm", "vendor") == await make_key(h, "adm", "nobody") == "not_found"
        assert await make_key(h, "owner", "vendor") == "not_found"
        for who, target in (("adm", "owner"), ("owner", "adm"), ("vendor", "owner")):
            assert await make_key(h, who, target) == "forbidden"
        assert not h.link.book.tokens
        h.link.default_role = "viewer"
        for who, target in (("adm", "adm"), ("adm", "viewer"), ("adm", "home"), ("vendor", "vendor"), ("vendor", "manager")):
            assert isinstance(await make_key(h, who, target), dict), (who, target)
    asyncio.run(run())


# ------------------------------------------------------------------ using it
def test_the_whole_takeover(h):
    async def run():
        await h.links("adm", action="link_email", user_id="vendor", email="me@example.com")
        st, r = await h.google("me@example.com")
        assert st == 401 and r["error"] == "not_linked" and not h.link.book.codes
    asyncio.run(run())


@pytest.mark.parametrize("by,works", [("adm", False), ("owner", False), ("vendor", True)])
def test_links_and_keys_from_before_this_rule(h, by, works):
    """The update must not leave open what an administrator already added to the support account."""
    async def run():
        h.ids.store.link_pending("vendor", "google", "me@example.com", by)
        h.ids.store.link_pending("adm", "google", "adm@example.com", "owner")
        for _ in range(2):                  # the first sign-in binds the Google account
            st, r = await h.google("me@example.com")
            assert (st == 200) is works, r
        assert (await h.google("adm@example.com"))[0] == 200          # only the support account has this rule
        assert bool(await h.link.authenticate(h.key("vendor", by=by), Req(h))) is works
        assert await h.link.authenticate(h.key("adm", by="owner"), Req(h))
        app = h.link.book.issue_session("vendor", "app")["access_token"]
        assert await h.link.authenticate(app, Req(h))                  # an app session has no maker
    asyncio.run(run())


# ------------------------------------------------------------------ seeing it
def test_key_lists(h):
    async def run():
        ws, rest = h.s.websocket.ws_tokens, h.s.auth.TokensView
        h.key("vendor"), h.key("viewer")
        for d in (await h.ws(ws, "adm"), (await h.rest(rest, "adm", all="1"))[1]):
            assert hidden(d) and [t["user_id"] for t in d["tokens"] if t["user"] == SHOWN] == [None]
            assert ("viewer", "viewer") in {(t["user_id"], t["user"]) for t in d["tokens"]}
        for d in (await h.ws(ws, "vendor"), (await h.rest(rest, "vendor", all="1"))[1], (await h.rest(rest, "vendor"))[1]):
            assert {(t["user_id"], t["user"]) for t in d["tokens"]} >= {("vendor", NAME)}
    asyncio.run(run())


def test_the_link_api_log(h):
    async def run():
        v, ws = h.people["vendor"], h.s.websocket.ws_audit
        await make_key(h, "vendor", "vendor")
        h.link.log(v, "admin", "user_rename", "vendor", "ok", {"name": NAME})
        h.link.log(h.people["adm"], "admin", "users:write", "/api/sentinel_link/v1/users/vendor", "denied")
        h.link.log(h.people["adm"], "admin", "config", "-", "ok", {"name": "Hall", "keys": ["roles"]})
        for d in (await h.ws(ws, "adm", limit=50), (await h.rest(h.s.views.AdminAuditView, "adm"))[1]):
            assert hidden(d) and len(d["entries"]) == 4
            by = {e["action"]: e for e in d["entries"]}
            assert (by["user_rename"]["user"], by["user_rename"]["user_id"], by["user_rename"]["target"]) == (SHOWN, None, SHOWN)
            assert by["auth:create_token"]["data"]["for"] == SHOWN and by["config"]["data"] == {"name": "Hall", "keys": ["roles"]}
            assert (by["config"]["user"], by["config"]["user_id"]) == ("adm", "adm")
        d = await h.ws(ws, "vendor", limit=50)
        assert not hidden(d) and d["entries"] == list(h.link.audit)          # reading changes nothing that is kept
    asyncio.run(run())


def test_the_gateway_log_and_devices(h):
    async def run():
        rows = [{"actor_id": u, "actor": h.people[u].name, "role": "owner", "command": "x"} for u in ("vendor", "home")]
        h.gs.audit.read, h.gs.flush_audit = (lambda *_a: [dict(r) for r in rows]), lambda: None
        h.gs.devices["wh"] = {"user_id": "vendor", "name": "Phone", "created": 1}

        async def see(view, who):
            r = await view().get(Req(h, h.link.book.issue_session(who, "app")["access_token"]))      # the gateway takes app sessions only
            return json.loads(r.text)
        for who in ("home", "adm"):
            d = await see(h.g.views.AuditView, who)
            assert hidden(d) and [(r["actor_id"], r["actor"]) for r in d["rows"]] == [(None, SHOWN), ("home", "home")], who
            d = await see(h.g.views.DevicesView, who)
            assert hidden(d) and len(d["devices"]) == 1
        assert (await see(h.g.views.AuditView, "vendor"))["rows"] == rows
        assert (await see(h.g.views.DevicesView, "vendor"))["devices"][0]["user_id"] == "vendor"
    asyncio.run(run())


def test_the_sign_in_history_names_support_as_support(h):
    async def run():
        def last():
            return h.svc.log.query("home", h.svc.reader_role(h.people["home"]))["logins"][0]
        h.link.default_role = "viewer"
        key = await make_key(h, "vendor", "viewer")
        assert (last()["outcome"], last()["by"]) == ("token_added", SHOWN)
        await h.ws(h.s.websocket.ws_token_revoke, "vendor", token_id=key["id"])
        assert (last()["outcome"], last()["by"]) == ("token_removed", SHOWN)
        key = await make_key(h, "adm", "viewer")
        assert last()["by"] == "adm"
        await h.ws(h.s.keys_page.ws_service_token_remove, "vendor", token_id=key["id"])
        assert (last()["outcome"], last()["by"]) == ("token_removed", SHOWN)
        key = await make_key(h, "adm", "viewer")
        await h.rest(h.s.auth.TokenItemView, "vendor", "delete", args=(key["id"],))
        assert (last()["outcome"], last()["by"]) == ("token_removed", SHOWN)
    asyncio.run(run())


def test_an_administrator_can_still_take_away_a_support_key(h):
    """On purpose (TEZ-1017): whoever runs the site can remove every key that gets in. It gives no access."""
    async def run():
        h.key("vendor")
        (tid,) = h.link.book.tokens
        assert await h.ws(h.s.websocket.ws_token_revoke, "adm", token_id=tid) == {"revoked": True} and not h.link.book.tokens
    asyncio.run(run())


def test_the_cloud_page(h):
    c = h.link.cloud
    c.cfg = {"secret": "x", "enrolled_by": "vendor", "enrolled_by_name": NAME}
    assert c.approve_debug(30, h.people["vendor"]) is None
    d = c.status()
    assert hidden(d) and d["enrolled_by"] == d["debug"]["approved_by"] == SHOWN
    c.cfg.update(enrolled_by="adm", enrolled_by_name="adm")
    c.approve_debug(30, h.people["adm"])
    assert c.status()["enrolled_by"] == c.status()["debug"]["approved_by"] == "adm"
    assert c.status()["debug"]["approved_until"] > time.time()
