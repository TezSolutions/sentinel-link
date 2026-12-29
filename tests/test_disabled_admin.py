"""A disabled administrator or Tez Solutions support account stays what it is (TEZ-1083).

The hub core's `is_admin` is False while an account is disabled. The portal then took it for an ordinary account, so a home owner could set a
new password for it, enable it and sign in as administrator. The other half: a disabled account gets no rights from its role either.

Runs the real role table, user_api.py, users.py, signin.py, service_tokens.py, places.py, agent.py, sign-in history and gateway. Only the hub
core is a stand-in; its people compute `is_admin` as the core does (test_limited_users.Person)."""
import asyncio
import importlib.util
import json
import sys
import types

import pytest
from test_limited_users import CC, GW, HM, PW, m  # noqa: F401 - m is a fixture
from test_phones_people import House, g  # noqa: F401 - g is a fixture

N = types.SimpleNamespace
OFF = {"adm": "forbidden", "vendor": "not_found"}       # the disabled account -> what a home owner is told
CHANGES = {
    "password": lambda a, c, t: a.set_password(c, t, PW),
    "enable": lambda a, c, t: a.set_active(c, t, True),
    "role": lambda a, c, t: a.set_role(c, t, "viewer"),
    "rename": lambda a, c, t: a.rename(c, t, "Other"),
    "remove": lambda a, c, t: a.remove(c, t),
}


@pytest.fixture(scope="module")
def cmd(m, g):  # noqa: F811
    """The real command modules, with the real role lookup behind them."""
    ent = sys.modules[HM + ".entities"]
    ent._role, ent._audit, ent._sees = m.pkg._role, lambda *a, **k: None, lambda *a: (lambda _e: True)

    def load(name):
        spec = importlib.util.spec_from_file_location(f"{HM}.{name}_real", CC / f"hub_mgmt/{name}.py")
        x = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(x)
        return x
    out = N(**{n: load(n) for n in ("users", "signin", "service_tokens", "places", "agent")})
    out.signin.IDS = "sentinel_link_identity_test"
    return out


class Site(House):
    """The house with `off` disabled in the hub core's own settings."""

    def __init__(self, m, g, off):  # noqa: F811
        super().__init__(m, g)
        self.people[off].is_active = False
        self.people["vendor"].name = "Ravi of Tez"
        self.mfa_off, self.linked = [], []
        self.data["sentinel_link_identity_test"] = N(
            store=N(link_pending=lambda *a: self.linked.append(a), set_allowed=lambda *a: self.linked.append(a), for_user=lambda _u: [],
                    allowed=lambda *_a: False),
            household_role=lambda _u: None, role_rules=lambda: ((), ()), enabled=lambda _p: True, persist=lambda: None)

    async def async_get_enabled_mfa(self, _user):
        return {}

    def get_auth_mfa_module(self, _name):
        async def on(_uid):
            return True

        async def depose(uid):
            self.mfa_off.append(uid)
        return N(async_is_user_setup=on, async_depose_user=depose)

    async def ask(self, fn, who, **msg):
        out = []
        c = N(user=self.people[who], refresh_token_id=None, send_result=lambda _i, r: out.append(r), send_error=lambda _i, code, _t: out.append(code))
        await fn(self, c, {"id": 1, **msg})
        return out[0]


# ------------------------------------------------------------------ the takeover
@pytest.mark.parametrize("what", CHANGES)
@pytest.mark.parametrize("off", OFF)
def test_a_home_owner_cannot_change_it(m, g, off, what):  # noqa: F811
    async def run():
        h = Site(m, g, off)
        before, roles, fired = dict(vars(h.people[off])), dict(h.data["hub_mgmt"]["user_roles"]), []
        h.listen(m.api.EVENT, fired.append)
        with pytest.raises(m.api.ApiError) as e:
            await CHANGES[what](h.api, h.people["home"], off)
        assert e.value.code == OFF[off]
        assert vars(h.people[off]) == before and h.data["hub_mgmt"]["user_roles"] == roles and not h.did and not fired
    asyncio.run(run())


@pytest.mark.parametrize("what", CHANGES)
def test_it_still_can_for_an_ordinary_disabled_account(m, g, what):  # noqa: F811
    async def run():
        h = Site(m, g, "manager")
        await CHANGES[what](h.api, h.people["home"], "manager")
    asyncio.run(run())


@pytest.mark.parametrize("off", OFF)
def test_two_step_sessions_and_sign_in_links(m, g, cmd, off):  # noqa: F811
    async def run():
        h = Site(m, g, off)

        async def right_password(*_a):
            return True
        sys.modules[HM + ".users"]._check_current_password = right_password
        u, s = cmd.users, cmd.signin
        refused = {"forbidden", "not_found"}
        assert await h.ask(u.ws_user_mfa_reset, "home", user_id=off) in refused and not h.mfa_off
        assert await h.ask(u.ws_user_signout, "home", user_id=off) in refused
        assert await h.ask(u.ws_user_session_revoke, "home", user_id=off, session_id="x") in refused
        assert await h.ask(s.ws_signin_link_email, "home", user_id=off, email="me@example.com", current_password="x") == OFF[off]
        assert await h.ask(s.ws_signin_allow, "home", user_id=off, allowed=True, current_password="x") == OFF[off]
        assert not h.linked
        assert isinstance(await h.ask(s.ws_signin_link_email, "home", user_id="manager", email="me@example.com", current_password="x"), dict) and h.linked
    asyncio.run(run())


# ------------------------------------------------------------------ what a home owner sees
@pytest.mark.parametrize("who", ["home", "adm"])
def test_the_support_account_is_not_seen(m, g, cmd, who):  # noqa: F811
    async def run():
        h = Site(m, g, "vendor")
        me, v = h.people[who], h.people["vendor"]
        rows = await h.api.list(me)
        assert "vendor" not in {r["id"] for r in rows["users"]} and "Ravi" not in json.dumps(rows)
        with pytest.raises(m.api.ApiError) as e:
            await h.api.get("vendor", me)
        assert e.value.code == "not_found"
        assert await h.ask(cmd.users.ws_user_detail, who, user_id="vendor") == "not_found"
        assert await h.ask(cmd.signin.ws_signin_methods, who, user_id="vendor") == "not_found"
        assert not cmd.places._user_visible(h, me, v) and cmd.places._user_visible(h, me, h.people["manager"])
        rec, why = h.link.book.create_long_lived("vendor", "Wall panel", max_role="viewer", own_role="admin", created_by="vendor")
        h.data["sentinel_link_api"] = h.link
        page = await h.ask(cmd.service_tokens.ws_service_tokens, who)
        assert [t["user"] for t in page["tokens"]] == ["Tez Solutions support"], (rec, why)
    asyncio.run(run())


def test_the_administrator_is_shown_as_one(m, g, cmd):  # noqa: F811
    async def run():
        h = Site(m, g, "adm")
        row = next(r for r in (await h.api.list(h.people["home"]))["users"] if r["id"] == "adm")
        assert (row["role"], row["active"], row["removable"], row["resettable"], row["assignable"]) == ("admin", False, False, False, False)
        d = await h.ask(cmd.users.ws_user_detail, "home", user_id="adm")
        assert d["role"] == "admin" and d["manageable"] is False and d["sessions"] == []
    asyncio.run(run())


@pytest.mark.parametrize("active", [True, False])
def test_the_member_list_leaves_the_support_account_out(m, g, active):  # noqa: F811
    """It also showed the account while it was active."""
    async def run():
        h = Site(m, g, "vendor")
        h.people["vendor"].is_active = active

        async def ids(who):
            r = await g.views.MembersView().get(h.req(who))
            return {x["user_id"] for x in json.loads(r.body)["members"]}
        everybody = set(h.people)
        assert await ids("home") == await ids("adm") == everybody - {"vendor"}
        if active:
            assert await ids("vendor") == everybody
    asyncio.run(run())


def test_a_refused_sign_in_does_not_name_the_support_account(m, g):  # noqa: F811
    async def run():
        h = Site(m, g, "vendor")
        svc = m.service.LoginService(h)
        svc.store, svc._announce = N(async_delay_save=lambda *a: None), lambda _e: None
        await svc.record(username="vendor", door="portal", outcome="wrong_password", ip="203.0.113.9")
        seen = svc.log.query("home", svc.reader_role(h.people["home"]))["logins"]
        assert len(seen) == 1 and seen[0]["role"] == "support" and seen[0]["user_id"] is None and "Ravi" not in json.dumps(seen)
    asyncio.run(run())


# ------------------------------------------------------------------ the other half: no rights while disabled
@pytest.mark.parametrize("off", ["adm", "vendor", "home", "installer"])
def test_a_disabled_account_has_no_rights(m, g, cmd, off):  # noqa: F811
    async def run():
        h = Site(m, g, off)
        u = h.people[off]
        assert m.pkg._caps_of(h, u) == frozenset() and not m.pkg._manageable_roles(h, u)
        assert not h.api.may_manage(u) and not h.api.manages_account(u, h.people["viewer"])
        assert not m.pkg.vision.manages_people(h, u) and not cmd.agent._is_admin(h, u)
        svc = m.service.LoginService(h)         # a live stream of the Link API asks this until the sweep ends it
        assert svc.log.scope_for(svc.reader_role(u)) == "own"
        S = N(P=g.policy, speaker_member=lambda explicit, role: explicit or role)
        assert cmd.agent._speaker(h, S, u) is None
        u.is_active = True
        assert m.pkg._caps_of(h, u) and cmd.agent._speaker(h, S, u) is not None
    asyncio.run(run())
