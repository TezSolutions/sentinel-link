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
from datetime import datetime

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
        "rbac", "commands", "netaddr", "cloud_rules", "cloud", "support", "core", "openapi", "views", "auth", "identity", "tez_idtoken", "idtoken", "websocket")})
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


# ------------------------------------------------------------------ what was opened that way before the update
class Used(Site):
    """The administrator used the gap: `mine` is what they hold. Support and `adm` also have things of their own."""

    def __init__(self, *a):
        super().__init__(*a)
        self.saved = []
        self.entries = [N(entry_id=e, data={"user_id": u, "webhook_id": w}) for e, u, w in (
            ("e1", "vendor", "wh-vendor"), ("e2", "vendor", "wh-hub-only"), ("e3", "adm", "wh-adm"))]
        self.config_entries = N(async_entries=lambda _d: list(self.entries), async_remove=self.drop_entry)
        for uid in ("vendor", "adm"):
            self.add_phone(uid)
            for tid, kind in ((uid + "-portal", "normal"), (uid + "-core", "long_lived_access_token")):
                self.people[uid].refresh_tokens[tid] = self.hub_sessions[tid] = N(id=tid, token_type=kind)
        self.gs.save = lambda: self.saved.append("gateway")
        self.ids.persist = lambda: self.saved.append("links")
        self.link.persist = lambda: self.saved.append("api")

    async def drop_entry(self, eid):
        self.entries = [e for e in self.entries if e.entry_id != eid]

    def async_remove_refresh_token(self, rt):
        super().async_remove_refresh_token(rt)
        for u in self.people.values():
            u.refresh_tokens.pop(rt.id, None)

    async def works(self, token):
        return bool(await self.link.authenticate(token, Req(self)))

    def reset(self):
        return self.s.support.reset_support_accounts(self, self.link)


@pytest.fixture
def used(m, g, s, monkeypatch):  # noqa: F811
    return Used(m, g, s, monkeypatch)


def test_what_was_opened_through_the_gap_ends_with_the_update(used):
    """An access key made with the wrong key names support as its maker, and a session names nobody: only a fresh start ends them."""
    async def run():
        h, book = used, used.link.book
        h.ids.store.link_pending("vendor", "google", "me@example.com", "adm")
        h.ids.store.note_portal_session("vendor", "google", "vendor-portal")
        key, app = h.key("vendor", by="vendor"), book.issue_session("vendor", "app", method="google")
        others = [h.key("adm"), h.key("viewer", by="vendor"), book.issue_session("adm", "app")["access_token"]]
        code, invite = book.new_code("app", "app://cb", "x" * 43, "vendor"), book.new_invite("vendor", "vendor")[0]
        h.link.pending["t"] = {"user_id": "vendor", "exp": time.time() + 99}
        closed = []
        h.link.token_listeners.append(closed.extend)
        assert await h.works(key) and await h.works(app["access_token"])
        await h.reset()
        assert not await h.works(key) and not await h.works(app["access_token"]) and book.refresh(app["refresh_token"], "app") is None
        assert not [t for t in (*book.tokens.values(), *book.access.values()) if t["user_id"] == "vendor"] and app["refresh_id"] in closed
        assert book.redeem_code(code, "app", "app://cb", "x") is None and book.peek_invite(invite) is None and not h.link.pending
        assert "vendor" not in h.ids.store.links and "vendor" not in h.ids.store.portal and not h.gs.devices.get("wh-vendor")
        assert "hook-vendor" not in h.gs.hooks and [e.entry_id for e in h.entries] == ["e3"]
        assert set(h.hub_sessions) == {"vendor-core", "adm-portal", "adm-core"}        # nobody gets a token of the hub core this way
        assert all([await h.works(k) for k in others]) and h.gs.devices["wh-adm"] and h.gs.hooks["hook-adm"]
        assert h.saved[-1] == "api"                                                    # "done" is written last
        e, found = h.link.audit_rows(h.people["adm"], list(h.people.values()), 9)
        assert e["action"] == "support_reset" and e["data"] == {"app_sessions": 1, "portal_sessions": 1, "phones": 1, "hub_tokens_left": 1}
        assert found["action"] == "support_reset_found" and hidden([e, found])
    asyncio.run(run())


def test_who_made_what_is_written_down_before_it_goes(used, caplog):
    """Afterwards nobody could tell whether the gap was used (TEZ-1187). In both logs, without an e-mail address, a key or support's id."""
    async def run():
        h, now = used, time.time()
        h.ids.store.link_pending("vendor", "google", "me@example.com", "adm", now=now - 9 * 86400 + 10 ** 6)
        h.ids.store.links["vendor"]["google"].update(created=now - 9 * 86400, linked_at=now - 8 * 86400, status="active")
        h.ids.store.links["vendor"]["apple"] = {"provider": "apple", "sub": "s", "status": "active"}           # no known maker
        secrets = [h.key("vendor", by=by) for by in ("vendor", "adm")]
        h.link.persist = h.gs.save = lambda: None
        await h.reset()
        (found,) = [e["data"] for e in h.link.audit if e["action"] == "support_reset_found"]
        assert [(x["provider"], x["made_by"]) for x in found["links"]] == [("google", "adm"), ("apple", "unknown")]
        assert [(x["name"], x["made_by"]) for x in found["keys"]] == [("Panel", "support"), ("Panel", "adm")]
        day = [datetime.fromisoformat(found["links"][0][k]).timestamp() for k in ("made", "first_used")]
        assert [round((now - d) / 86400) for d in day] == [9, 8] and found["links"][1]["made"] is None
        assert all(x["made"] and x["last_used"] is None for x in found["keys"])
        assert str(found) in caplog.text and "vendor" not in caplog.text
        for text in (caplog.text, json.dumps(found)):
            assert "example" not in text and not [k for k in secrets if k in text]
    asyncio.run(run())


def test_nothing_found_is_not_written_down(used):
    asyncio.run(used.reset())
    assert [e["action"] for e in used.link.audit] == ["support_reset"]


def test_a_phone_that_cannot_be_removed_holds_up_nothing_else(used):
    async def run():
        h = used
        key, stuck = h.key("vendor", by="adm"), h.drop_entry

        async def broken(eid):
            if eid == "e1":
                raise RuntimeError
            await stuck(eid)
        h.config_entries.async_remove = broken
        await h.reset()
        assert not await h.works(key) and "vendor-portal" not in h.hub_sessions and "wh-vendor" not in h.gs.devices
        assert [e.entry_id for e in h.entries] == ["e1", "e3"] and not h.link.support_reset and set(h.saved) == {"gateway", "links", "api"}
        h.config_entries.async_remove = stuck
        await h.reset()
        assert [e.entry_id for e in h.entries] == ["e3"] and h.link.support_reset == {"vendor"}
        assert [e["action"] for e in h.link.audit] == ["support_reset", "support_reset_found"]         # what was found is said once
    asyncio.run(run())


def test_it_happens_once_and_also_after_a_restart(used):
    async def run():
        h = used
        h.ids.store.link_self("vendor", "google", "sub-ravi", "ravi@example.com")
        await h.reset()
        assert h.ids.store.links["vendor"]["google"]["status"] == "active"             # support's own link takes its password: it stays
        key = h.key("vendor")
        await h.reset()
        assert await h.works(key)
        kept = json.loads(json.dumps(h.link._data_to_save()))
        again = h.link = h.data["sentinel_link_api"] = h.s.core.ApiState(h, "e", True, "n", "1")
        again.store = N(async_load=lambda: asyncio.sleep(0, kept), async_delay_save=lambda *a: None)
        await again.async_load()
        await h.s.support.reset_support_accounts(h, again)
        assert await h.works(key)
    asyncio.run(run())


def test_it_waits_until_the_support_account_is_known(used):
    """hub_mgmt names it and may load later; the minute sweep comes back to it. A failure must not stop the hub, nor count as done."""
    async def run():
        h, hm = used, used.data["hub_mgmt"]
        key = h.key("vendor")
        hm["superadmins"] = []
        await h.reset()
        assert not h.link.support_reset and await h.works(key)
        hm["superadmins"] = ["vendor", "not-there"]

        async def broken(_eid):
            raise RuntimeError
        h.config_entries.async_remove = broken
        await h.reset()
        assert not h.link.support_reset
        h.config_entries.async_remove = h.drop_entry
        h.link._end_idle_phones = h.link.cloud.check_admin = lambda: asyncio.sleep(0)
        await h.link._sweep()
        assert h.link.support_reset == {"vendor"} and not await h.works(key)
    asyncio.run(run())


# ------------------------------------------------------------------ smaller findings of the security check (TEZ-1186)
def test_a_link_does_not_say_who_made_it(h):
    async def run():
        await h.links("vendor", action="link_email", user_id="viewer", email="v@example.com")
        st, r = await h.rest(h.s.idtoken.IdentitiesView, "adm", user_id="viewer")
        assert st == 200 and r["links"][0]["email_hint"] and hidden(r)
        assert h.ids.store.linked_by("viewer", "google") == "vendor"
    asyncio.run(run())


def test_a_wrong_password_for_support_in_the_log(h):
    for typed in ("Vendor", "viewer"):
        h.link.log(None, None, "auth:login", "app", "failed", {"username": typed})
    users = list(h.people.values())
    assert [e["data"]["username"] for e in h.link.audit_rows(h.people["adm"], users, 9)] == ["viewer", SHOWN]
    assert [e["data"]["username"] for e in h.link.audit_rows(h.people["vendor"], users, 9)] == ["viewer", "Vendor"]


def test_removing_a_link_ends_the_portal_sessions_started_with_it(h):
    async def run():
        h.ids.store.link_self("viewer", "google", "s", "v@example.com")
        for tid in ("google-1", "password-1"):
            h.hub_sessions[tid] = N(id=tid)
        for tid in ("google-1", "gone-already"):
            h.ids.store.note_portal_session("viewer", "google", tid)
        assert (await h.links("adm", action="unlink", user_id="viewer"))[0] == 200
        assert set(h.hub_sessions) == {"password-1"} and not h.ids.store.portal
    asyncio.run(run())


def test_the_hubs_lists_of_people_through_the_gateway(h, monkeypatch):
    """`config/auth/list` and `person/list` are the hub core's own commands: they know no support account."""
    async def run():
        class Core:                                  # the hub core's connection: answers with everybody
            def __init__(self, _logger, _hass, send, *_a):
                self.send = send

            def async_handle(self, msg):
                users = [{"id": u.id, "name": u.name} for u in h.people.values()]
                persons = [{"id": "p-" + str(i), "name": u["name"], "user_id": u["id"]} for i, u in enumerate(users)] + [{"id": "p-guest", "name": "Guest"}]
                r = users if msg["type"] == "config/auth/list" else {"storage": persons, "config": persons[:]}
                self.send({"id": msg["id"], "type": "result", "success": True, "result": r})

            def async_handle_close(self):
                pass
        ha = "homeassistant."
        for name, attrs in ((ha + "components.websocket_api", {"messages": N()}), (ha + "components.websocket_api.connection", {"ActiveConnection": Core, "current_connection": N(set=lambda _c: None)}),
                            (ha + "components.websocket_api.http", {"WebSocketAdapter": object}), (ha + "helpers.json", {"json_bytes": None}), (ha + "util.json", {"json_loads": json.loads}),
                            (ha + "helpers.target", {"TargetSelection": object, "async_extract_referenced_entity_ids": None})):
            x = types.ModuleType(name)
            x.__dict__.update(attrs)
            monkeypatch.setitem(sys.modules, name, x)
        spec = importlib.util.spec_from_file_location(GW + ".session_real", CC / "sentinel_link/gateway/session.py")
        real = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(real)
        for who, sees in (("adm", False), ("owner", False), ("viewer", False), ("vendor", True)):
            for cmd in ("config/auth/list", "person/list"):
                got = []
                sess = N(gs=h.gs, hass=N(loop=N(call_later=lambda *_a: None)), user_id=who, conn=N(user=h.people[who]), logger=None, remote=None, send=got.append)
                msg = {"id": 7, "type": cmd}
                if real.GatewaySession._cls_admin_read(sess, msg, 7, cmd) == real.PASS:
                    Core(None, None, got.append).async_handle(msg)
                r = got[0]["result"]
                for people, key in ((r, "id"),) if cmd == "config/auth/list" else ((r["storage"], "user_id"), (r["config"], "user_id")):
                    assert {"adm", "home"} <= {p.get(key) for p in people} and ("vendor" in {p.get(key) for p in people}) is sees, (who, cmd)
                    assert cmd == "config/auth/list" or people[-1]["name"] == "Guest"           # a person without an account
                assert got[0]["id"] == 7 and hidden(got) is not sees, (who, cmd)
        assert real.GatewaySession._cls_admin_read(sess, {}, 8, "zone/list") == real.PASS
    asyncio.run(run())
