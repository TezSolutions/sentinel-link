"""Whoever has household limits cannot manage people (TEZ-1039): a new account has no limits, so they would undo their own.

Runs the real rule (gateway/policy.py), the real portal half (hub_mgmt/vision.py), the real role table and rights (cut out of
hub_mgmt/__init__.py) and the real user_api.py, which the portal and the Link API share. Only the hub core is a stand-in."""
import asyncio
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
    mod("voluptuous", Required=lambda *a, **k: a[0], Optional=lambda *a, **k: a[0])
    mod("homeassistant.auth.const", GROUP_ID_USER="system-users")

    class InvalidUser(Exception):
        pass

    ha = mod("homeassistant.auth.providers.homeassistant", InvalidUser=InvalidUser, async_get_provider=lambda hass: hass.provider)
    sys.modules["homeassistant.auth.providers"].homeassistant = ha
    sys.modules["homeassistant.components"].websocket_api = mod(
        "homeassistant.components.websocket_api", websocket_command=plain, async_response=lambda f: f)
    for n in ("area_registry", "device_registry", "entity_registry"):
        setattr(sys.modules["homeassistant.helpers"], n, mod("homeassistant.helpers." + n))
    out = types.SimpleNamespace(policy=load(GW + ".policy", CC / "sentinel_link/gateway/policy.py"))
    pkg = mod(HM, pkg=True)
    pkg.__path__ = [str(CC / "hub_mgmt")]       # what is not a stand-in below is the real file
    mod(HM + ".entities", _audit=None, _cap=plain)
    mod(HM + ".users", _drop_other_sessions=lambda *a: 0)
    src = (CC / "hub_mgmt/__init__.py").read_text()
    code = 'from __future__ import annotations\nimport re\nDOMAIN = "hub_mgmt"\n' + "\n".join(
        src[src.index(a):src.index(b, src.index(a))] for a, b in (
            ("STORED_ROLES = (", "def _guard("), ("USERNAME_RE = ", "async def _mfa_flag")))
    pkg.vision = load(HM + ".vision", CC / "hub_mgmt/vision.py")
    exec(compile(code, "hub_mgmt/__init__.py (cut)", "exec"), pkg.__dict__)

    async def saved(_hass):
        return None
    pkg._save = saved
    out.api, out.pkg = load(HM + ".user_api", CC / "hub_mgmt/user_api.py"), pkg
    yield out
    for n in set(sys.modules) - set(before):
        del sys.modules[n]
    sys.modules.update(before)


def person(uid, admin=False, owner=False):
    return types.SimpleNamespace(id=uid, name=uid, is_admin=admin or owner, is_owner=owner, system_generated=False, is_active=True,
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
    assert m.pkg._manageable_roles(hub, u) == set()
    assert not any(m.pkg._removable_user(hub, t, u) for t in hub.people.values())


def allowed(m, make, who):
    for name, change in CHANGES.items():
        hub = make()
        asyncio.run(change(hub.api, hub.people[who]))
        assert hub.did or name == "set_role", name
    assert hub.api.may_manage(hub.people[who]) and m.pkg._has_cap(hub, hub.people[who], "users")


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


def test_limits_take_only_the_users_right(m):
    hub = Hub(m, {"home": {"role": "child"}})
    assert m.pkg._caps_of(hub, hub.people["home"]) == m.pkg.CAPS["homeowner"] - {"users"}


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
