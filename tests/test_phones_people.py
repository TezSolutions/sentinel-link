"""Phones of people who are disabled or removed, and who may make a setup code or change a home role (TEZ-1075). Names that a phone
gave up, and alerts that are withdrawn (TEZ-1102).

Runs the real gateway (state, views, phones, policy, push), the real token book, and the real hub_mgmt/phones.py and user_api.py, each
through the door that people use. Only the hub core is a stand-in."""
import asyncio
import importlib.util
import json
import re
import sys
import types

import pytest
from test_limited_users import CC, GW, HM, Hub, m, person  # noqa: F401 - m is a fixture

SL = "custom_components.sentinel_link"
RELAY = "https://push.tezsolutions.in/push/v1/send"
N = types.SimpleNamespace


@pytest.fixture(scope="module")
def g(m):  # noqa: F811
    """The real gateway package on top of what `m` loaded."""
    def mod(name, **attrs):
        x = sys.modules.setdefault(name, types.ModuleType(name))
        x.__dict__.update(attrs)
        return x

    def load(name, path, pkg=False):
        spec = importlib.util.spec_from_file_location(name, path, submodule_search_locations=[str(path.parent)] if pkg else None)
        x = sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(x)
        return x

    class Store:
        def __init__(self, *a, **k):
            self.saved = None

        def async_delay_save(self, fn, _delay):
            self.saved = json.dumps(fn())

        async def async_save(self, data):
            self.saved = json.dumps(data)

        async def async_load(self):
            return json.loads(self.saved) if self.saved else None

    mod("homeassistant.const", __version__="2026.12.1")
    mod("homeassistant.core", HomeAssistant=object, callback=lambda f: f)
    mod("homeassistant.helpers.storage", Store=Store)
    mod("homeassistant.config_entries", SIGNAL_CONFIG_ENTRY_CHANGED="config_entry_changed")
    mod("homeassistant.helpers.dispatcher", async_dispatcher_connect=lambda hass, sig, fn: hass.listen(sig, fn))
    mod("homeassistant.helpers.aiohttp_client", async_get_clientsession=lambda hass: hass.relay)
    mod("homeassistant.components.http", KEY_HASS="hass", HomeAssistantView=object)
    mod("homeassistant.util", __path__=[], slugify=lambda t: re.sub(r"[^a-z0-9]+", "_", t.lower()).strip("_"))
    mod("homeassistant.util.aiohttp", MockRequest=object)
    mod("homeassistant.auth.mfa_modules", __path__=[], totp=mod("homeassistant.auth.mfa_modules.totp", _generate_qr_code=lambda _t: "<svg/>"))
    api = mod(SL + ".api", __path__=[])
    tokens = load(SL + ".api.tokens", CC / "sentinel_link/api/tokens.py")
    mod(SL + ".api.core", API_DATA="sentinel_link_api", ApiState=object)
    mod(SL + ".api.views", PHONE_TOKEN_TEXT="no")
    api.discovery = mod(SL + ".api.discovery", _DATA_KEY="ad", PORT=443, short_pin=lambda _fp: "pin")
    gw = load(GW, CC / "sentinel_link/gateway/__init__.py", pkg=True)
    mod(GW + ".session", GatewaySession=object)
    return N(gw=gw, tokens=tokens, views=importlib.import_module(GW + ".views"), phones=importlib.import_module(GW + ".phones"),
             policy=importlib.import_module(GW + ".policy"), portal=importlib.import_module(HM + ".phones"))


class Socket:
    def __init__(self, user_id):
        self.user_id, self.session_id, self.closed = user_id, "none", None

    def close(self, reason):
        self.closed = reason


class Api:
    """The parts of ApiState that the gateway uses, around the real token book."""
    enabled = True

    def __init__(self, g, hub):
        self.hub, self.book, self.token_listeners, self.closed, self.saves = hub, g.tokens.TokenBook(), [], [], 0

    async def authenticate(self, token, _request):
        return self.hub.people[token], {"id": "s-" + token}, None

    def close_tokens(self, ids):
        self.closed += ids

    async def save_now(self):
        self.saves += 1

    def persist(self):
        pass


class House(Hub):
    """Hub with the real gateway: home owners `home` and `home2`, an installer, a manager, administrators, the vendor; everyone with a home role."""

    def __init__(self, m, g, members=None, phones=()):  # noqa: F811
        super().__init__(m, gateway=False)
        self.g, self.people["home2"] = g, person("home2")
        hm = self.data["hub_mgmt"]
        hm["user_roles"]["home2"], hm["user_api"] = "homeowner", self.api
        self.listeners, self.tasks, self.relay, self.sent = {}, [], self, []
        self.hub_sessions = {}
        self.bus = N(async_fire=self.fire, async_listen=self.listen)
        self.config = N(path=lambda *a: "/nonexistent/" + "/".join(a), components=set())
        self.loop = N(call_soon=lambda f: None)
        self.data["ad"] = N(addrs=["192.168.1.2"], fp="sha256/x", node_id="n")
        self.entries = []                       # the hub's phone registrations
        self.config_entries = N(async_entries=lambda _d: list(self.entries))
        self.link = Api(g, self)
        gs = self.gs = g.gw.GatewayState(self, self.link, g.policy.Allowlist.load())
        gs.members = members if members is not None else {"home": {"role": "owner"}, "home2": {"role": "owner"}, "installer": {"role": "adult"},
                                                          "manager": {"role": "adult"}, "viewer": {"role": "child"}}
        gs.relay_credential = "node.secret-value"
        self.data["sentinel_link_gateway"], self.data["sentinel_link_api"] = gs, self.link
        for uid in phones:
            self.add_phone(uid)

    def add_phone(self, uid):
        ses = self.link.book.issue_session(uid, self.g.phones.HS_CLIENT_ID)
        rid = self.link.book.authenticate(ses["access_token"])["refresh_id"]
        self.gs.devices["wh-" + uid] = {"user_id": uid, "session": rid, "hook": "hook-" + uid, "relay_url": RELAY, "key": None, "name": uid, "created": 1}
        self.gs.hooks["hook-" + uid] = "wh-" + uid
        return ses

    # -- the hub core
    def listen(self, ev, fn):
        self.listeners.setdefault(ev, []).append(fn)
        return lambda: self.listeners[ev].remove(fn)

    def fire(self, ev, data):
        for fn in self.listeners.get(ev, []):
            c = fn(N(data=data))
            try:                                # like the core: at once, up to the first real wait
                c.send(None)
            except StopIteration:
                continue
            raise AssertionError("a listener waited")

    async def async_get_users(self):
        return list(self.people.values())

    async def async_remove_user(self, user):
        del self.people[user.id]
        self.fire("user_removed", {"user_id": user.id})

    def async_get_refresh_token(self, tid):
        return self.hub_sessions.get(tid)

    def async_remove_refresh_token(self, rt):
        del self.hub_sessions[rt.id]

    async def async_update_user(self, user, name=None, is_active=None):     # like the core: the change, then the event
        if is_active is not None:
            user.is_active = is_active
        self.fire("user_updated", {"user_id": user.id})

    def async_add_executor_job(self, fn, *a):
        f = asyncio.get_running_loop().create_future()
        f.set_result(fn(*a) if fn != self.gs.audit.write else None)
        return f

    def async_create_background_task(self, coro, _name):
        coro.close()
        return N(cancel=lambda: None)

    def entry(self, how, uid=None, name=None, did=None, e=None):
        """The hub adds, changes or removes a registration and tells it at once."""
        if how == "added":
            e = N(domain="mobile_app", unique_id=f"app-{did}", data={"user_id": uid, "device_name": name, "device_id": did, "app_id": "app"})
            self.entries.append(e)
        elif how == "updated":
            e.data = {**e.data, "device_name": name}
        else:
            self.entries.remove(e)
        for fn in self.listeners.get("config_entry_changed", []):
            fn(how, e)
        return e

    def free_name(self, uid, name, e=None):
        return self.g.views._free_name(self, self.gs, uid, name, lambda d: e is not None and d is e.data)

    def foreign_id(self, uid, did):
        return self.g.views._foreign_id(self, self.gs, uid, "app", did, self.g.views._own_entry(uid, "app", did))

    # -- doors
    def start(self):
        sys.modules[GW + ".migrate"].start_targets = lambda *_a: (lambda: None)
        self.gs.start()
        return self

    def req(self, who=None, body=None, remote="127.0.0.1"):
        raw = json.dumps(body).encode()

        async def js():
            return body

        async def chunks(_n):
            yield raw
        return N(app={"hass": self}, headers={"Authorization": "Bearer " + str(who)}, remote=remote, content_length=len(raw), json=js,
                 content=N(iter_chunked=chunks))

    async def alert(self, uid, message="Door", **data):
        body = {"message": message, "push_token": "t", **({"data": data} if data else {})}
        return (await self.g.views.PushHookView().post(self.req(body=body), "hook-" + uid)).status

    async def role(self, who, target, body):
        v = self.g.views.MemberView()
        r = await (v.put(self.req(who, body), target) if body else v.delete(self.req(who), target))
        return r.status

    async def code_gateway(self, who, target):
        view = next(v for v in self.g.views.GATEWAY_VIEWS if v.__name__ == "PhoneInvitesView")
        r = await view().post(self.req(who, {"user_id": target}))
        return r.status == 200

    async def portal_in_app(self, who, session, phone=None):
        """`who` signs in to the portal in the app of `phone`; None: an app that does not say which phone it is."""
        self.hub_sessions[session] = N(id=session)
        mark = {"mark": self.g.phones.portal_mark(phone)} if phone else {}
        assert await self.portal("phone_session", who, session, **mark) == {"ok": True}

    async def portal(self, command, who, session=None, **msg):
        out = []
        c = N(user=self.people[who], refresh_token_id=session, send_result=lambda _i, r: out.append(r), send_error=lambda _i, code, _t: out.append(code))
        await getattr(self.g.portal, "ws_" + command)(self, c, {"id": 1, **msg})
        return out[0]

    def results(self):
        return [r["result"] for r in self.gs._pending_audit]


# ------------------------------------------------------------------ 1: no alerts for a disabled person
def test_alerts_go_to_an_active_person_only(m, g):  # noqa: F811
    async def run():
        h = House(m, g, phones=("manager", "viewer")).start()
        assert await h.alert("manager") == 201 and h.gs.push_queue.qsize() == 1
        await h.api.set_active(h.people["home"], "manager", False)
        assert await h.alert("manager") == 201                 # taken, so the automation goes on to the next phone
        assert h.gs.push_queue.qsize() == 1 and h.gs.metrics["push_dropped"] == 1 and h.results()[-1] == "person_inactive"
        assert await h.alert("viewer") == 201 and h.gs.push_queue.qsize() == 2
        await h.api.set_active(h.people["home"], "manager", True)
        assert await h.alert("manager") == 201 and h.gs.push_queue.qsize() == 3
        del h.people["viewer"]                                  # gone without an event
        assert await h.alert("viewer") == 201 and h.gs.push_queue.qsize() == 3
    asyncio.run(run())


def test_an_alert_that_waits_is_dropped_too(m, g):  # noqa: F811
    async def run():
        h = House(m, g, phones=("manager", "viewer"))
        posted, done = [], asyncio.Event()

        class Answer:
            status = 200

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_a):
                return False

            async def read(self):
                done.set()
        h.post = lambda url, data, **_k: posted.append(json.loads(data)["registration_info"]["webhook_id"]) or Answer()
        assert await h.alert("manager") == await h.alert("viewer") == 201
        h.people["manager"].is_active = False
        t = asyncio.create_task(h.gs._push_worker())
        await asyncio.wait_for(done.wait(), 5)
        t.cancel()
        assert posted == ["wh-viewer"]
    asyncio.run(run())


@pytest.mark.parametrize("how", ["portal", "core", "removed"])
def test_the_direct_channel_closes_at_once(m, g, how):  # noqa: F811
    async def run():
        h = House(m, g, phones=("manager",)).start()
        mine, other = Socket("manager"), Socket("viewer")
        h.gs.sessions |= {mine, other}
        await h.api.rename(h.people["home"], "manager", "New name")
        h.fire("user_updated", {"user_id": "manager"})
        assert mine.closed is None                              # any other change leaves it open
        if how == "portal":
            await h.api.set_active(h.people["home"], "manager", False)
        elif how == "core":
            h.people["manager"].is_active = False
            h.fire("user_updated", {"user_id": "manager"})
        else:
            await h.api.remove(h.people["home"], "manager")
        assert mine.closed and other.closed is None
    asyncio.run(run())


# ------------------------------------------------------------------ 2 and 3: whose phone may one add
WHO = ("owner", "adm", "home")
MAY = {     # caller -> people they can make a setup code for
    "owner": {"owner", "adm", "home", "home2", "installer", "manager", "viewer"},
    "adm": {"owner", "adm", "home", "home2", "installer", "manager", "viewer"},
    "home": {"home", "manager", "viewer"},
}


@pytest.mark.parametrize("who", WHO)
def test_setup_codes_at_both_doors(m, g, who):  # noqa: F811
    async def run():
        h = House(m, g)
        people = {"owner", "adm", "vendor", "home", "home2", "installer", "manager", "viewer"}
        assert {t for t in people if await h.code_gateway(who, t)} == MAY[who]
        assert {t for t in people if isinstance(await h.portal("phone_invite", who, user_id=t), dict)} == MAY[who]
        assert {p["id"] for p in (await h.portal("phones_list", who))["people"] if p["home_role"]} == MAY[who]
    asyncio.run(run())


def test_a_home_role_alone_does_not_open_other_peoples_phones(m, g):  # noqa: F811
    """`owner` in the home, but no right to manage accounts in the portal: the own phone only."""
    async def run():
        h = House(m, g, members={"operator": {"role": "owner"}, "viewer": {"role": "adult"}})
        assert await h.code_gateway("operator", "operator") and not await h.code_gateway("operator", "viewer")
        del h.data["hub_mgmt"]["user_api"]                      # an older hub_mgmt: administrators only
        assert not await h.code_gateway("operator", "viewer") and await h.code_gateway("adm", "viewer")
    asyncio.run(run())


# ------------------------------------------------------------------ 4: home roles of administrators
def test_only_an_administrator_changes_an_administrators_home_role(m, g):  # noqa: F811
    child = {"role": "child", "areas": []}

    async def run():
        for target in ("owner", "adm", "vendor"):
            h = House(m, g)
            assert await h.role("home", target, child) == 403 and target not in h.gs.members and h.results()[-1] == "denied:unauthorized"
            assert m.pkg._has_cap(h, h.people["adm"], "users") and m.pkg._has_cap(h, h.people["adm"], "phones")
            by = "adm" if target != "adm" else "owner"
            assert await h.role(by, target, child) == 200 and h.gs.members[target]["role"] == "child"
            assert await h.role("home", target, None) == 403 and target in h.gs.members
            assert await h.role(by, target, None) == 200 and target not in h.gs.members
        h = House(m, g)
        for target in ("home2", "installer", "viewer", "plain"):
            assert await h.role("home", target, child) == 200 and await h.role("home", target, None) == 200
        h.gs.members["gone"] = child
        assert await h.role("home", "gone", None) == 200        # what is left of a removed person can be cleaned up
    asyncio.run(run())


@pytest.mark.parametrize("target", ["adm", "vendor"])
def test_nor_while_that_administrator_is_disabled(m, g, target):  # noqa: F811
    """The hub's `is_admin` is False for a disabled administrator; the role would wait for the day the account comes back."""
    async def run():
        h = House(m, g)
        h.people[target].is_active = False
        assert await h.role("home", target, {"role": "child"}) == 403 and target not in h.gs.members
    asyncio.run(run())


# ------------------------------------------------------------------ 5: a removed person's phones
def test_a_removed_persons_phones_leave_the_list(m, g):  # noqa: F811
    async def run():
        h = House(m, g, phones=("manager", "viewer")).start()
        ses = h.add_phone("operator")
        await h.api.remove(h.people["home"], "operator")
        assert {p["user_id"] for p in (await h.portal("phones_list", "home"))["phones"]} == {"manager", "viewer"}
        assert "hook-operator" not in h.gs.hooks and await h.alert("operator") == 404
        assert set(json.loads(h.gs.store.saved)["devices"]) == {"wh-manager", "wh-viewer"} and h.link.saves == 1       # written at once
        assert h.link.book.authenticate(ses["access_token"]) is None and h.link.closed
        assert h.link.book.phone_removed(ses["refresh_token"], g.phones.HS_CLIENT_ID)        # the phone is told why
        await h.api.set_active(h.people["home"], "manager", False)                           # disabled is not removed
        assert "wh-manager" in h.gs.devices
        await h.gs.async_stop()
        assert not any(h.listeners.values())
    asyncio.run(run())


def test_phones_left_by_people_removed_earlier_go_at_start(m, g):  # noqa: F811
    async def run():
        h = House(m, g, phones=("manager", "viewer"))
        del h.people["viewer"]
        assert await h.gs.drop_removed_people() == 1 and set(h.gs.devices) == {"wh-manager"}
        assert await h.gs.drop_removed_people() == 0
        src = (CC / "sentinel_link/gateway/__init__.py").read_text()
        assert "await gs.drop_removed_people()" in src[src.index("async def async_setup_gateway"):]
    asyncio.run(run())


@pytest.mark.parametrize("when", ["removal", "start"])
def test_portal_sessions_in_a_removed_persons_app_end(m, g, when):  # noqa: F811
    """Also somebody else's (TEZ-1082, finding A): the phone is not in the list any more, so nobody could end them there."""
    async def run():
        h = House(m, g, phones=("manager", "viewer"))
        h.gs.devices["wh-tablet"] = {**h.gs.devices["wh-viewer"], "hook": "hook-tablet"}
        await h.portal_in_app("home", "home-in-viewers-app", "wh-viewer")
        await h.portal_in_app("home2", "home2-in-viewers-tablet", "wh-tablet")
        await h.portal_in_app("home", "home-in-managers-app", "wh-manager")
        h.hub_sessions["home-in-a-browser"] = N(id="home-in-a-browser")
        if when == "removal":
            h.start()
            await h.api.remove(h.people["home"], "viewer")
        else:
            del h.people["viewer"]
            assert await h.gs.drop_removed_people() == 2
        assert set(h.hub_sessions) == {"home-in-managers-app", "home-in-a-browser"}
        saved = json.loads(h.gs.store.saved)        # a hub that is killed now ends them again at its next start
        assert set(saved["devices"]) == {"wh-manager"} and set(saved["ended"]) == {"home-in-viewers-app", "home2-in-viewers-tablet"}
        await h.portal_in_app("home", "older-app")
        h.add_phone("operator")
        del h.people["operator"]
        assert await h.gs.drop_removed_people() == 1 and "older-app" not in h.hub_sessions      # as when a phone is removed
    asyncio.run(run())


def test_two_events_for_one_removed_person(m, g):  # noqa: F811
    """The hub core and the portal both report a removal; the second comes while the first still saves."""
    async def run():
        h = House(m, g, phones=("manager", "viewer"))
        h.gs.devices["wh-tablet"] = {**h.gs.devices["wh-viewer"], "hook": "hook-tablet"}
        save = h.gs.store.async_save

        async def slow(data):
            await asyncio.sleep(0)
            await save(data)
        h.gs.store.async_save = slow
        del h.people["viewer"]
        assert sorted(await asyncio.gather(h.gs.drop_phones_of("viewer"), h.gs.drop_phones_of("viewer"))) == [0, 2]
        assert set(h.gs.devices) == {"wh-manager"}
    asyncio.run(run())


# ------------------------------------------------------------------ names and ids that a phone gave up (TEZ-1102)
@pytest.mark.parametrize("how", ["renamed", "removed", "registered again"])
@pytest.mark.parametrize("known", ["at start", "added later"])
def test_a_name_that_was_given_up_is_not_for_somebody_else(m, g, how, known):  # noqa: F811
    async def run():
        h = House(m, g)
        if known == "added later":
            h.start()
        e = h.entry("added", "home", "Moms Phone", "did-1")
        if known == "at start":
            h.start()
        if how == "renamed":
            h.entry("updated", name="New name", e=e)
        else:
            h.entry("removed", e=e)
            if how == "registered again":
                h.entry("added", "home", "New name", "did-2")
        assert h.free_name("viewer", "moms-phone") == "moms-phone (2)"
        assert h.free_name("home", "Moms Phone") == "Moms Phone"           # the same person gets it back
        assert h.free_name("viewer", "Another") == "Another"
        assert h.foreign_id("viewer", "did-1") and not h.foreign_id("home", "did-1") and not h.foreign_id("viewer", "did-9")
        # after a restart of the hub too
        again = House(m, g)
        again.gs.store.saved = h.gs.store.saved
        await again.gs.async_load()
        again.start()
        assert again.free_name("viewer", "Moms Phone") == "Moms Phone (2)" and again.free_name("home", "Moms Phone") == "Moms Phone"
        assert again.foreign_id("viewer", "did-1") and not again.foreign_id("home", "did-1")
        await h.gs.async_stop()
        assert not any(h.listeners.values())
    asyncio.run(run())


def test_the_name_of_a_removed_person_stays_out_of_reach(m, g):  # noqa: F811
    h = House(m, g).start()
    h.entry("removed", e=h.entry("added", "operator", "Pixel", "did-1"))
    del h.people["operator"]
    assert h.free_name("viewer", "Pixel") == "Pixel (2)" and h.foreign_id("viewer", "did-1")


def test_a_phone_with_a_number_does_not_move_up_into_somebody_elses_name(m, g):  # noqa: F811
    h = House(m, g).start()
    h.entry("added", "home", "Pixel", "a")
    b = h.entry("added", "manager", h.free_name("manager", "Pixel"), "b")
    c = h.entry("added", "viewer", h.free_name("viewer", "Pixel"), "c")
    assert (b.data["device_name"], c.data["device_name"]) == ("Pixel (2)", "Pixel (3)")
    h.entry("removed", e=b)
    assert h.free_name("viewer", "Pixel", c) == "Pixel (3)"


def test_other_registrations_on_the_hub_are_left_alone(m, g):  # noqa: F811
    h = House(m, g).start()
    for fn in h.listeners["config_entry_changed"]:
        fn("added", N(domain="hue", data={}))
    assert h.gs.phone_names == {} and h.gs.phone_ids == {}


# ------------------------------------------------------------------ a withdrawn alert whose withdrawal can't reach the phone (TEZ-1102)
@pytest.mark.parametrize("why, status", [("no relay address", 400), ("no relay credential", 503), ("queue full", 429), ("too large", 413), ("person disabled", 201)])
def test_a_withdrawn_alerts_button_ends_even_when_the_phone_is_not_told(m, g, why, status):  # noqa: F811
    async def run():
        h = House(m, g, phones=("manager",))
        dev = h.gs.devices["wh-manager"]
        buttons = {"tag": "gate", "actions": [{"action": "OPEN", "title": "Open"}]}
        assert await h.alert("manager", **buttons) == 201 and len(dev["alerts"]) == 1
        extra = {}
        if why == "no relay address":
            dev["relay_url"] = None
        elif why == "no relay credential":
            h.gs.relay_credential = None
        elif why == "queue full":
            while not h.gs.push_queue.full():
                h.gs.push_queue.put_nowait(None)
        elif why == "too large":
            extra = {"x": "x" * 5000}
        else:
            h.people["manager"].is_active = False
        assert await h.alert("manager", "Another alert", tag="gate", **extra) == status and len(dev["alerts"]) == 1      # not delivered: the first alert is still there
        assert await h.alert("manager", "clear_notification", tag="other", **extra) == status and len(dev["alerts"]) == 1
        assert await h.alert("manager", "clear_notification", tag="gate", **extra) == status and dev["alerts"] == []
    asyncio.run(run())
