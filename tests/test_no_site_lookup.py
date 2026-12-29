"""The site location lookup is gone (TEZ-1069): the hub asks no outside service where it is, and an upgrade removes what the
lookup of older versions left behind. No HA needed: the real modules run against small stand-ins.
Run: python -m pytest tests/test_no_site_lookup.py   (the cloud broker test needs paho-mqtt)"""
import ast, asyncio, importlib, os, re, socket, sys, types, urllib.request

import pytest

CC = os.path.join(os.path.dirname(__file__), "..", "custom_components")
if not os.path.isdir(os.path.join(CC, "sentinel_link")):  # image copy: stack/regression -> stack/HA/config
    CC = os.path.join(os.path.dirname(__file__), "..", "HA", "config", "custom_components")
PKG = os.path.join(CC, "sentinel_link")
SERVICE = "ip2" + "location"  # written in two parts so that a search of the repository stays empty
NODE = "node-1"
LOCAL = {f"sentinel_link/{NODE}/geoip/state", f"sentinel_link/{NODE}/public_ip/state",
         f"homeassistant/sensor/{NODE}_geoip/config", f"homeassistant/sensor/{NODE}_public_ip/config"}


def sources(*ext):
    out = []
    for d, _, files in os.walk(CC):
        out += [os.path.join(d, f) for f in files if f.endswith(ext) and "__pycache__" not in d]
    assert len(out) > 20, "the integrations are not where this test looks"
    return out


def text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


@pytest.fixture()
def link(monkeypatch):
    """The real sentinel_link modules on a stand-in for homeassistant. `link.sent` collects local broker messages."""
    sent = []

    def mod(name, **attrs):
        m = types.ModuleType(name); m.__path__ = []
        for k, v in attrs.items():
            setattr(m, k, v)
        monkeypatch.setitem(sys.modules, name, m)
        return m

    async def ready(hass):
        return hass.broker

    async def publish(hass, topic, payload, qos=0, retain=False):
        sent.append((topic, payload, retain))

    class Base:
        def __class_getitem__(cls, item):
            return cls

        def __init__(self, hass, *a, **k):
            self.hass = hass

    mqtt = mod("homeassistant.components.mqtt", async_wait_for_mqtt_client=ready, async_publish=publish)
    er = mod("homeassistant.helpers.entity_registry", async_get=lambda hass: hass.registry)
    mod("homeassistant"); mod("homeassistant.components", mqtt=mqtt); mod("homeassistant.helpers", entity_registry=er)
    mod("homeassistant.config_entries", ConfigEntry=object)
    mod("homeassistant.core", HomeAssistant=object, callback=lambda f: f)
    mod("homeassistant.helpers.update_coordinator", DataUpdateCoordinator=Base, UpdateFailed=Exception)
    mod("psutil")
    pkg = mod("sl_lookup_test"); pkg.__path__ = [PKG]
    before = set(sys.modules)
    yield types.SimpleNamespace(sent=sent, load=lambda n: importlib.import_module("sl_lookup_test." + n))
    for n in set(sys.modules) - before:
        if n.startswith("sl_lookup_test"):
            del sys.modules[n]


class Registry:
    def __init__(self, ids):
        self.ids = dict(ids)  # unique id -> entity id

    def async_get_entity_id(self, domain, platform, unique_id):
        return self.ids.get(unique_id)

    def async_remove(self, entity_id):
        self.ids = {u: e for u, e in self.ids.items() if e != entity_id}


def hub(ids=(), broker=True):
    updates = []

    def update(entry, data, options):
        updates.append(1); entry.data, entry.options = data, options

    return types.SimpleNamespace(registry=Registry(ids), broker=broker, updates=updates, data={},
                                 config_entries=types.SimpleNamespace(async_update_entry=update))


# ---------- no lookup ----------
def test_the_service_is_named_nowhere():
    hits = [p for p in sources(".py", ".json", ".js", ".yaml", ".html") if SERVICE in text(p).lower()]
    assert not hits, hits


def test_an_update_opens_no_connection(link, monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("the update opened a connection")

    calls = []

    class Cloud:
        def __getattr__(self, name):
            return lambda *a: calls.append(name)

    co = link.load("coordinator")
    monkeypatch.setattr(socket.socket, "connect", refuse); monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    hass = hub()

    async def job(fn, *a):
        return fn(*a)
    hass.async_add_executor_job = job
    # an owner who had switched the lookup on in an older version gets no lookup either
    c = co.SentinelCoordinator(hass, "E1", {"node_id": NODE, "geoip_lookup": True, "scripts": []})
    c._collect_metrics = lambda: {"cpu": 1.0, "ram": {}, "hdd": []}
    hass.data = {"sentinel_link": {"E1": {"cloud_client": Cloud()}}}
    data = asyncio.run(c._async_update_data())
    assert set(data) == {"scripts", "cpu", "ram", "hdd"}
    assert calls == ["publish_system_metrics"] and link.sent == []


def test_the_link_package_calls_no_web_address_from_plain_python():
    """Nothing in sentinel_link outside api/ and gateway/ fetches an address: the lookup was the only place."""
    for f in os.listdir(PKG):
        if f.endswith(".py"):
            assert not re.search(r"urlopen|urllib\.request|import requests|async_get_clientsession", text(os.path.join(PKG, f))), f


def test_no_switch_and_no_sensors():
    for f in ("config_flow.py", "sensor.py", "coordinator.py", "cloud_client.py", "strings.json", os.path.join("translations", "en.json")):
        assert not re.search("geoip|public_ip", text(os.path.join(PKG, f)), re.I), f


def test_every_name_taken_from_const_exists():
    names = {t.id for n in ast.parse(text(os.path.join(PKG, "const.py"))).body
             for t in (n.targets if isinstance(n, ast.Assign) else [n.target] if isinstance(n, ast.AnnAssign) else []) if isinstance(t, ast.Name)}
    for f in os.listdir(PKG):
        if f.endswith(".py"):
            for n in ast.walk(ast.parse(text(os.path.join(PKG, f)))):
                if isinstance(n, ast.ImportFrom) and n.module == "const" and n.level == 1:
                    missing = {a.name for a in n.names} - names
                    assert not missing, (f, missing)
    assert "def validate_cloud_broker(" in text(os.path.join(PKG, "cloud_client.py"))  # the config flow uses it


# ---------- clean-up after an upgrade ----------
def test_upgrade_removes_the_switch_and_both_entities(link):
    old = link.load("old_location")
    hass = hub({"sentinel_link_E1_geoip": "sensor.a", "sentinel_link_E1_public_ip": "sensor.b", "sentinel_link_E1_cpu": "sensor.cpu",
                "sentinel_link_E2_geoip": "sensor.other"})
    entry = types.SimpleNamespace(entry_id="E1", data={"node_id": NODE, "geoip_lookup": True}, options={"geoip_lookup": False, "scripts": []})
    old.async_remove_leftovers(hass, entry)
    assert entry.data == {"node_id": NODE} and entry.options == {"scripts": []}
    assert set(hass.registry.ids.values()) == {"sensor.cpu", "sensor.other"}
    old.async_remove_leftovers(hass, entry)  # the next start changes nothing
    assert len(hass.updates) == 1


def test_upgrade_clears_the_local_broker(link):
    old = link.load("old_location")
    asyncio.run(old.async_clear_local_topics(hub(), NODE))
    assert {t for t, _, _ in link.sent} == LOCAL and all(p == "" and r is True for _, p, r in link.sent)


def test_no_local_broker_is_no_error(link):
    asyncio.run(link.load("old_location").async_clear_local_topics(hub(broker=False), NODE))
    assert link.sent == []


def test_first_cloud_connection_clears_the_cloud_broker(link):
    """On the connection itself: at the first update the hub does not know its cloud client yet, so the old code never got there."""
    pytest.importorskip("paho")
    cc = link.load("cloud_client")
    client = cc.SentinelCloudClient(loop=None, node_id=NODE, host="h", port=1, username="", password="", use_tls=False, ha_version="x")
    sent = []
    broker = types.SimpleNamespace(publish=lambda topic, payload=None, qos=0, retain=False: sent.append((topic, payload, retain)))
    client._on_connect(broker, None, None, 5, None)
    assert sent == []  # refused: nothing sent, tried again on the next connection
    client._on_connect(broker, None, None, 0, None)
    client._on_connect(broker, None, None, 0, None)
    assert sent.count((f"sentinel-link/{NODE}/geoip", b"", True)) == 1
    assert sent.count((f"sentinel-link/{NODE}/status", "online", True)) == 2


def test_setup_runs_the_clean_up():
    fn = next(n for n in ast.parse(text(os.path.join(PKG, "__init__.py"))).body if getattr(n, "name", "") == "async_setup_entry")
    called = {n.func.id for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert {"async_remove_leftovers", "async_clear_local_topics"} <= called
