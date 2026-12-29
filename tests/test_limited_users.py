"""Whoever has household limits cannot manage people (TEZ-1039): a new account has no limits, so they would undo their own.

Runs the real rule (gateway/policy.py), the real portal half (hub_mgmt/vision.py), the real role table and rights (cut out of
hub_mgmt/__init__.py) and the real user_api.py, which the portal and the Link API share. Only the hub core is a stand-in."""
import asyncio
import importlib
import importlib.util
import pathlib
import re
import sys
import types

import pytest

CC = pathlib.Path(__file__).resolve().parents[1] / "custom_components"
HM, GW = "custom_components.hub_mgmt", "custom_components.sentinel_link.gateway"
PW = "Tmp-4f1c9a7be2-Aa1"


@pytest.fixture(scope="module")
def m():
    before = dict(sys.modules)

    def mod(name, pkg=False, **attrs):
        x = types.ModuleType(name)
        x.__dict__.update(attrs)
        if pkg:
            x.__path__ = []
        sys.modules[name] = x
        return x

    def load(name, path):
        spec = importlib.util.spec_from_file_location(name, path)
        x = sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(x)
        return x

    plain = lambda *a, **k: (lambda f: f)  # noqa: E731
    for n in ("homeassistant", "homeassistant.auth", "homeassistant.auth.providers", "homeassistant.components", "homeassistant.helpers",
              "custom_components", "custom_components.sentinel_link", GW):
        mod(n, pkg=True)
    mod("voluptuous", Required=lambda *a, **k: a[0], Optional=lambda *a, **k: a[0], __getattr__=lambda _n: lambda *a, **k: str)
    mod("homeassistant.auth.const", GROUP_ID_ADMIN="system-admin", GROUP_ID_USER="system-users")

    class InvalidUser(Exception):
        pass

    ha = mod("homeassistant.auth.providers.homeassistant", InvalidUser=InvalidUser, async_get_provider=lambda hass: hass.provider)
    sys.modules["homeassistant.auth.providers"].homeassistant = ha
    sys.modules["homeassistant.components"].websocket_api = mod(
        "homeassistant.components.websocket_api", websocket_command=plain, async_response=lambda f: f)
    sys.modules["homeassistant.components"].http = mod("homeassistant.components.http", HomeAssistantView=object)
    mod("homeassistant.helpers.storage", Store=lambda *a: None)
    for n in ("area_registry", "device_registry", "entity_registry", "floor_registry", "label_registry"):
        setattr(sys.modules["homeassistant.helpers"], n, mod("homeassistant.helpers." + n))
    out = types.SimpleNamespace(policy=load(GW + ".policy", CC / "sentinel_link/gateway/policy.py"))
    pkg = mod(HM, pkg=True)
    pkg.__path__ = [str(CC / "hub_mgmt")]       # what is not a stand-in below is the real file
    mod(HM + ".entities", _audit=None, _cap=plain)
    mod(HM + ".users", _drop_other_sessions=lambda *a: 0)
    src = (CC / "hub_mgmt/__init__.py").read_text()
    code = 'from __future__ import annotations\nimport re\nfrom homeassistant.auth.const import GROUP_ID_ADMIN\nDOMAIN = "hub_mgmt"\n' + "\n".join(
        src[src.index(a):src.index(b, src.index(a))] for a, b in (
            ("STORED_ROLES = (", "def _guard("), ("USERNAME_RE = ", '@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/users_list"})')))
    pkg.vision = load(HM + ".vision", CC / "hub_mgmt/vision.py")
    exec(compile(code, "hub_mgmt/__init__.py (cut)", "exec"), pkg.__dict__)

    async def saved(_hass):
        return None
    pkg._save = saved
    pkg.user_util = importlib.import_module(HM + ".user_util")
    out.service = load(HM + ".login_service", CC / "hub_mgmt/login_service.py")
    out.logins = load(HM + ".logins", CC / "hub_mgmt/logins.py")
    out.api, out.pkg = load(HM + ".user_api", CC / "hub_mgmt/user_api.py"), pkg
    yield out
    for n in set(sys.modules) - set(before):
        del sys.modules[n]
    sys.modules.update(before)


class Person(types.SimpleNamespace):
    @property
    def is_admin(self):
        """As in the hub core (homeassistant/auth/models.py): no, for a disabled administrator (TEZ-1083)."""
        return self.is_owner or (self.is_active and any(g.id == "system-admin" for g in self.groups))


def person(uid, admin=False, owner=False):
    return Person(id=uid, name=uid, is_owner=owner, system_generated=False, is_active=True,
                  groups=[types.SimpleNamespace(id="system-admin" if admin or owner else "system-users")],
                  credentials=[types.SimpleNamespace(auth_provider_type="homeassistant", data={"username": uid})], refresh_tokens={})


class Hub:
    """A hub with an owner, a second administrator, the vendor, a home owner `home` and one account of every lower role."""

    def __init__(self, m, members=None, invalid=(), gateway=True):
        self.did = []
        self.people = {p.id: p for p in (person("owner", owner=True), person("adm", admin=True), person("vendor", admin=True), person("home"),
                                         person("manager"), person("operator"), person("viewer"), person("plain"), person("installer"))}
        self.data = {"hub_mgmt": {"superadmins": ["vendor"], "user_roles": {
            "home": "homeowner", **{r: r for r in ("manager", "operator", "viewer", "installer")}}}}
        if gateway:
            gs = type("GatewayState", (), {"__module__": GW})()
            gs.members, gs.invalid_members = dict(members or {}), frozenset(invalid)
            self.data["sentinel_link_gateway"] = gs
        self.bus = types.SimpleNamespace(async_fire=lambda *a: None)
        self.auth = self.provider = self
        self.api = m.api.UserApi(self)

    async def async_get_user(self, uid):
        return self.people.get(uid)

    async def async_create_user(self, name, group_ids):
        u = self.people["new"] = person("new")
        return u

    async def async_get_or_create_credentials(self, d):
        return d

    def __getattr__(self, name):            # every change the hub core is asked for is written down
        if not name.startswith("async_"):
            raise AttributeError(name)

        async def rec(*a, **k):
            self.did.append(name)
        return rec


CHANGES = {
    "create": lambda a, c: a.create(c, name="New", username="newone", password=PW, role="manager"),
    "remove": lambda a, c: a.remove(c, "viewer"),
    "set_password": lambda a, c: a.set_password(c, "manager", PW),
    "set_role": lambda a, c: a.set_role(c, "viewer", "manager"),
    "set_active": lambda a, c: a.set_active(c, "operator", False),
    "rename": lambda a, c: a.rename(c, "viewer", "Other"),
}
LIMITED = {
    "child": {"role": "child"}, "child with a room": {"role": "child", "areas": ["hall"]}, "guest": {"role": "guest", "areas": ["hall"]},
    "agent": {"role": "agent"}, "adult, some rooms": {"role": "adult", "areas": ["hall"]}, "adult, no rooms": {"role": "adult", "areas": []},
    "adult, hidden camera": {"role": "adult", "deny_entities": ["camera.bay"]}, "adult, refused command": {"role": "adult", "deny_commands": ["call_service"]},
    "support, some rooms": {"role": "support", "areas": ["hall"]},
}
FREE = {"no assignment": None, "adult": {"role": "adult"}, "adult, extra device": {"role": "adult", "entities": ["light.gate"]},
        "adult, empty lists": {"role": "adult", "deny_entities": [], "deny_commands": []}, "support": {"role": "support"},
        "owner": {"role": "owner"}, "owner, hidden device": {"role": "owner", "deny_entities": ["light.gate"]}}


def refused(m, hub, who):
    """Every change is refused before the hub core is asked for anything, and nothing else gives the right back."""
    u, roles = hub.people[who], dict(hub.data["hub_mgmt"]["user_roles"])
    for name, change in CHANGES.items():
        with pytest.raises(m.api.ApiError) as e:
            asyncio.run(change(hub.api, u))
        assert (e.value.status, e.value.code) == (403, "forbidden"), name
    assert hub.did == [] and hub.data["hub_mgmt"]["user_roles"] == roles
    assert not hub.api.may_manage(u) and not m.pkg._has_cap(hub, u, "users") and "users" not in m.pkg._caps_of(hub, u)
    assert not m.pkg._has_cap(hub, u, "phones") and "phones" not in m.pkg._caps_of(hub, u)
    assert m.pkg._manageable_roles(hub, u) == set()
    assert not any(m.pkg._removable_user(hub, t, u) for t in hub.people.values())


def allowed(m, make, who):
    for name, change in CHANGES.items():
        hub = make()
        asyncio.run(change(hub.api, hub.people[who]))
        assert hub.did or name == "set_role", name
    assert hub.api.may_manage(hub.people[who]) and m.pkg._has_cap(hub, hub.people[who], "users") and m.pkg._has_cap(hub, hub.people[who], "phones")


@pytest.mark.parametrize("who", ["home", "adm"])
@pytest.mark.parametrize("kind", LIMITED)
def test_limited_people_change_nothing(m, kind, who):
    refused(m, Hub(m, {who: LIMITED[kind]}), who)


@pytest.mark.parametrize("who", ["home", "adm"])
@pytest.mark.parametrize("kind", FREE)
def test_people_without_limits_still_manage(m, kind, who):
    allowed(m, lambda: Hub(m, {who: FREE[kind]} if FREE[kind] else {}), who)


@pytest.mark.parametrize("who", ["home", "adm"])
def test_unreadable_assignment_refuses(m, who):
    refused(m, Hub(m, invalid=[who]), who)
    refused(m, Hub(m, {who: {"role": "king"}}), who)


def test_without_the_gateway_only_administrators(m):
    refused(m, Hub(m, gateway=False), "home")
    allowed(m, lambda: Hub(m, gateway=False), "adm")


@pytest.mark.parametrize("who", ["owner", "vendor"])
def test_hub_owner_and_vendor_are_never_locked_out(m, who):
    allowed(m, lambda: Hub(m, {who: {"role": "child"}}), who)
    allowed(m, lambda: Hub(m, invalid=[who]), who)


@pytest.mark.parametrize("who", ["manager", "operator", "viewer", "plain", "installer"])
def test_other_roles_never_had_the_right(m, who):
    refused(m, Hub(m, {who: {"role": "adult"}}), who)


def test_limits_take_only_the_rights_over_other_people(m):
    """`users`, and `phones` (TEZ-1066): the setup code of another person's phone signs in as that person."""
    hub = Hub(m, {"home": {"role": "child"}})
    assert m.pkg._caps_of(hub, hub.people["home"]) == m.pkg.CAPS["homeowner"] - {"users", "phones"}


def test_every_phones_command_needs_a_right_that_limits_take():
    """All but phone_session, which ties the caller's own portal session to a phone and names nobody else."""
    src = (CC / "hub_mgmt/phones.py").read_text()
    guard = dict(re.findall(r'"type"\): "hub_mgmt/(phone\w+)".*?\n(?:.*\n)?@websocket_api\.async_response\n@(\w+)\n', src))
    assert guard == {"phones_list": "_phones", "phone_invite": "_phones", "phone_remove": "_phones", "phone_session": "_profile"}
    assert src.count("@websocket_api.websocket_command(") == len(guard) and '_phones = _cap("phones",' in src


def test_a_limit_set_later_counts_at_once(m):
    hub = Hub(m)
    assert hub.api.may_manage(hub.people["home"])
    hub.data["sentinel_link_gateway"].members["home"] = {"role": "adult", "areas": ["hall"]}
    refused(m, hub, "home")


def test_rights_are_read_in_one_place():
    """CAPS alone does not know the limits: whoever asks for a person's rights goes through _caps_of."""
    hits = [f.name for f in (CC / "hub_mgmt").glob("*.py") for _ in re.findall(r"\bCAPS\.get\(|\bCAPS\[", f.read_text())]
    assert hits == ["__init__.py"]


def test_link_doors_ask_the_same_rule():
    api = CC / "sentinel_link/api"
    idt, auth, ws = ((api / f).read_text() for f in ("idtoken.py", "auth.py", "websocket.py"))
    assert idt.count("st.manages_people(user)") == 2 and auth.count("st.manages_people(user)") == 2
    assert ws.count("st.manages_people(connection.user)") == 2


# ------------------------------------------------------------------ TEZ-1040: the sign-in history and its alert settings
def history(m, hub):
    """The real history with one entry of every person, and the real portal commands on top of it."""
    svc = hub.data["hub_mgmt"]["logins"] = m.service.LoginService(hub)
    svc._save = lambda: None
    for uid in hub.people:
        svc.log.append(user_id=uid, username=uid, name=uid, role=None, door="portal", outcome="success", ip="10.0.0.9")
    m.logins._audit = lambda *a, **k: None
    return svc


def ask(m, hub, who, command, **msg):
    """(result, error code) of one portal command."""
    out = []
    c = types.SimpleNamespace(user=hub.people[who], send_result=lambda _i, r: out.append((r, None)), send_error=lambda _i, code, _t: out.append((None, code)))
    asyncio.run(getattr(m.logins, "ws_" + command)(hub, c, {"id": 1, "alerts_only": False, "limit": 100, **msg}))
    return out[0]


def own_history_only(m, hub, who):
    svc = history(m, hub)
    before = dict(svc.log.settings["alerts"])
    r = ask(m, hub, who, "login_list")[0]
    assert r["scope"] == "own" and [e["user_id"] for e in r["logins"]] == [who]
    assert ask(m, hub, who, "login_list", user="owner")[0]["logins"] == []
    r = ask(m, hub, who, "login_summary")[0]
    assert r["scope"] == "own" and r["last_24h"]["success"] == 1
    assert ask(m, hub, who, "login_settings") == (None, "unauthorized")
    assert ask(m, hub, who, "login_settings_save", values={"alerts": {"failed": False}, "retention_days": 90}) == (None, "unauthorized")
    assert svc.log.settings["alerts"] == before and svc.log.settings["retention_days"] == 365


@pytest.mark.parametrize("who", ["home", "adm"])
@pytest.mark.parametrize("kind", LIMITED)
def test_limited_people_read_only_their_own_sign_ins(m, kind, who):
    own_history_only(m, Hub(m, {who: LIMITED[kind]}), who)


@pytest.mark.parametrize("who", ["home", "adm"])
def test_unreadable_assignment_reads_only_own_sign_ins(m, who):
    own_history_only(m, Hub(m, invalid=[who]), who)


@pytest.mark.parametrize("who", ["home", "adm"])
@pytest.mark.parametrize("kind", FREE)
def test_people_without_limits_read_everybody_and_change_the_alerts(m, kind, who):
    hub = Hub(m, {who: FREE[kind]} if FREE[kind] else {})
    svc = history(m, hub)
    r = ask(m, hub, who, "login_list")[0]
    assert r["scope"] == "all" and r["total"] == len(hub.people)
    assert ask(m, hub, who, "login_settings")[0]["can_change"] is True
    assert ask(m, hub, who, "login_settings_save", values={"alerts": {"failed": False}})[1] is None and svc.log.settings["alerts"]["failed"] is False


def test_vendor_still_reads_the_settings_but_never_changes_them(m):
    hub = Hub(m, {"vendor": {"role": "child"}})
    history(m, hub)
    assert ask(m, hub, "vendor", "login_list")[0]["scope"] == "all" and ask(m, hub, "vendor", "login_settings")[0]["can_change"] is False
    assert ask(m, hub, "vendor", "login_settings_save", values={"retention_days": 90}) == (None, "unauthorized")


def test_every_reader_of_the_history_asks_reader_role():
    """role_of() alone does not know the limits. It names the role in a new entry, and is the fallback for an older hub_mgmt."""
    files = [*(CC / "hub_mgmt").glob("*.py"), *(CC / "sentinel_link/api").glob("*.py")]
    calls = sorted((f.name, x) for f in files for x in re.findall(r"\b(?:self|svc|s)\.role_of\((\w+)", f.read_text()))
    assert calls == [("core.py", "user"), ("login_service.py", "user"), ("login_service.py", "user")]
    readers = r"\.log\.(?:query|summary|visible|present|scope_for)\("
    assert {f.name for f in files if re.search(readers, f.read_text())} == {"activity.py", "logins.py", "core.py", "views.py"}
    for f in ("hub_mgmt/activity.py", "hub_mgmt/logins.py"):
        assert ".reader_role(" in (CC / f).read_text()
    assert (CC / "sentinel_link/api/views.py").read_text().count("st.history_role(svc, user)") == 5
    assert "self.history_role(svc, u)" in (CC / "sentinel_link/api/core.py").read_text()


# ------------------------------------------------------------------ TEZ-1040: moving a device that is only partly in one's rooms
class Homes(Hub):
    """Device `cam` is in `yard`, with one value put in `hall`; `lamp` is all in `hall`; `box` is in no room, with one value in `hall`."""

    def __init__(self, m, *a, **k):
        super().__init__(m, *a, **k)
        N = types.SimpleNamespace
        self.devs = {i: N(id=i, area_id=r, labels=set(), entry_type=None) for i, r in (("cam", "yard"), ("lamp", "hall"), ("box", None))}
        self.ents = {e: N(entity_id=e, device_id=d, area_id=r, labels=set()) for e, d, r in (
            ("sensor.cam_a", "cam", "hall"), ("sensor.cam_b", "cam", None), ("light.lamp", "lamp", None), ("sensor.box_a", "box", "hall"), ("sensor.box_b", "box", None))}
        self.rooms = {"hall", "yard", "attic"}


@pytest.fixture(scope="module")
def areas(m):
    """The real areas.py over stand-in registries that hold what Homes says."""
    H, stub = sys.modules["homeassistant.helpers"], sys.modules[HM + ".entities"]
    N = types.SimpleNamespace

    def dreg(h):
        return N(async_get=h.devs.get, async_update_device=lambda i, **k: h.devs[i].__dict__.update(k))

    def ereg(h):
        return N(async_get=h.ents.get, entities=h.ents, async_update_entity=lambda i, **k: h.ents[i].__dict__.update(k))
    H.device_registry.async_get, H.entity_registry.async_get = dreg, ereg
    H.device_registry.DeviceEntryType = N(SERVICE="service")
    H.area_registry.async_get = lambda h: N(async_get_area=lambda i: N(id=i, name=i) if i in h.rooms else None, async_delete=h.rooms.discard)
    H.label_registry.async_get = lambda h: N(async_get_label=lambda i: i)

    def shown_ids(h, user):
        ok = m.pkg.vision._member(h, user)[0]

        def sees(eid):      # the gateway's own rule for one value, as session.Scope asks it
            e = h.ents[eid]
            return ok is None or m.policy.entity_in_scope(ok, eid, e.area_id or h.devs[e.device_id].area_id)
        return sees if user.id == "home" else lambda _e: True
    stub.__dict__.update(NO_DEVICE="_none", _ent_name=None, _role=m.pkg._role, _sees=shown_ids, _audit=lambda *a, **k: None,
                         _device_shown=None)
    m.pkg._iter_devices = lambda reg: list(m.hub.devs.values())
    spec = importlib.util.spec_from_file_location(HM + ".areas", CC / "hub_mgmt/areas.py")
    x = sys.modules[HM + ".areas"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(x)
    x._device_shown = lambda reg, d, ok: any(ok(e.entity_id) for e in reg.entities.values() if e.device_id == d.id)      # as in entities.py
    return x


def do(m, areas, hub, who, command, **msg):
    m.hub, out = hub, []
    c = types.SimpleNamespace(user=hub.people[who], send_result=lambda _i, r: out.append(None), send_error=lambda _i, code, _t: out.append(code))
    getattr(areas, "ws_" + command)(hub, c, {"id": 1, "dry_run": False, **msg})
    return out[0]


IN_HALL = {"adult": {"role": "adult", "areas": ["hall"]}, "child": {"role": "child", "areas": ["hall"]}, "guest": {"role": "guest", "areas": ["hall"]},
           "adult, hidden value": {"role": "adult", "areas": ["hall"], "deny_entities": ["sensor.x"]}}


@pytest.mark.parametrize("kind", IN_HALL)
def test_a_partly_visible_device_is_not_moved(m, areas, kind):
    hub = Homes(m, {"home": IN_HALL[kind]})
    for dev, room in (("cam", "yard"), ("box", None)):
        for dest in ("hall", "attic", None):
            assert do(m, areas, hub, "home", "bulk_assign", device_ids=[dev], area_id=dest) == "forbidden"
        assert do(m, areas, hub, "home", "bulk_assign", device_ids=["lamp", dev], area_id="hall") in ("forbidden", "not_found")
        assert hub.devs[dev].area_id == room
    for msg in ({"move_to": "hall"}, {"dry_run": True}, {}):
        assert do(m, areas, hub, "home", "area_delete", area_id="yard", **msg) == "forbidden"
    assert "yard" in hub.rooms and hub.devs["cam"].area_id == "yard" and hub.devs["lamp"].area_id == "hall"


def test_a_device_in_ones_own_room_still_moves(m, areas):
    hub = Homes(m, {"home": IN_HALL["adult"]})
    assert do(m, areas, hub, "home", "bulk_assign", device_ids=["lamp"], area_id="attic") is None and hub.devs["lamp"].area_id == "attic"
    assert do(m, areas, hub, "home", "bulk_assign", entity_ids=["sensor.cam_a"], area_id="attic") is None      # one visible value: as before
    hub = Homes(m, {"home": IN_HALL["adult"]})
    assert do(m, areas, hub, "home", "bulk_assign", device_ids=["cam"], add_labels=["blue"]) is None and hub.devs["cam"].labels == {"blue"}


@pytest.mark.parametrize("who,body", [("home", None), ("home", {"role": "adult"}), ("home", {"role": "owner"}), ("home", {"role": "adult", "deny_entities": ["light.x"]}),
                                      ("adm", None), ("owner", None)])
def test_people_without_room_limits_move_everything(m, areas, who, body):
    hub = Homes(m, {who: body} if body else {})
    assert do(m, areas, hub, who, "bulk_assign", device_ids=["cam", "box"], area_id="hall") is None
    assert hub.devs["cam"].area_id == hub.devs["box"].area_id == "hall"
    hub = Homes(m, {who: body} if body else {})
    assert do(m, areas, hub, who, "area_delete", area_id="yard", move_to="hall") is None and hub.devs["cam"].area_id == "hall"


def test_the_rule_for_moving(m):
    M = m.policy.Member.from_dict
    assert M({"role": "adult"}).may_move_device(None) and M({"role": "adult", "entities": ["light.x"]}).may_move_device("yard")
    for d in ({"role": "child"}, {"role": "guest"}, {"role": "adult", "areas": []}, {"role": "adult", "areas": ["hall"], "entities": ["sensor.cam_a"]}):
        assert not M(d).may_move_device("yard") and not M(d).may_move_device(None)
    for hub in (Hub(m, invalid=["home"]), Hub(m, gateway=False)):
        assert not m.pkg.vision.moves(hub, hub.people["home"])("hall") and m.pkg.vision.moves(hub, hub.people["adm"])("hall")
