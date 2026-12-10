"""Unit tests for custom_components/zeroconf (TEZ-640 route B shim, route A fallback). TEZ-669.

A stub stands in for HA's built-in zeroconf module: its async_setup reaches the target through a
nested function, as the real one does (2026.10.4 - 2026.12.0b2). The real module is checked by
contract test 4 inside each candidate HA image (tests/contract/mdns)."""
import asyncio
import importlib
import pathlib
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HA_TYPE = "_home-assistant._tcp.local."


class Registry:
    def __init__(self):
        self.infos = []

    def async_get_infos_type(self, t):
        return [i for i in self.infos if i.type == t]


class Info:
    def __init__(self, type_, name):
        self.type, self.name = type_, name


class AioZc:
    def __init__(self):
        self.zeroconf = types.SimpleNamespace(registry=Registry())
        self.unreg = []

    async def async_unregister_service(self, info):
        self.zeroconf.registry.infos.remove(info)
        self.unreg.append(info)


def make_core(with_target=True, call_site=True):
    core = types.ModuleType("homeassistant.components.zeroconf")
    core.DOMAIN = "zeroconf"
    core.CONFIG_SCHEMA = object()
    aiozc = AioZc()
    core.aiozc = aiozc

    async def async_get_async_instance(hass):
        return aiozc
    core.async_get_async_instance = async_get_async_instance
    core.async_get_instance = async_get_async_instance

    if with_target:
        async def _async_register_hass_zc_service(aio_zc, local_service_info):
            aio_zc.zeroconf.registry.infos.append(local_service_info)
        core._async_register_hass_zc_service = _async_register_hass_zc_service

    src = ("async def async_setup(hass, config):\n"
           "    async def _start(hass, comp):\n"
           + ("        await _async_register_hass_zc_service(aiozc, Info(HA_TYPE, 'Hub._home-assistant._tcp.local.'))\n"
              if call_site else
              "        aiozc.zeroconf.registry.infos.append(Info(HA_TYPE, 'Hub._home-assistant._tcp.local.'))\n")
           + "    await _start(hass, 'frontend')\n"
           "    return True\n")
    exec(compile(src, "core_stub", "exec"), core.__dict__)
    core.Info, core.HA_TYPE = Info, HA_TYPE
    return core


@pytest.fixture
def load(monkeypatch):
    def _load(core):
        ha = types.ModuleType("homeassistant"); comps = types.ModuleType("homeassistant.components")
        hcore = types.ModuleType("homeassistant.core"); hcore.HomeAssistant = object
        helpers = types.ModuleType("homeassistant.helpers"); typ = types.ModuleType("homeassistant.helpers.typing")
        typ.ConfigType = dict
        comps.zeroconf = core
        for n, m in {"homeassistant": ha, "homeassistant.components": comps, "homeassistant.components.zeroconf": core,
                     "homeassistant.core": hcore, "homeassistant.helpers": helpers,
                     "homeassistant.helpers.typing": typ}.items():
            monkeypatch.setitem(sys.modules, n, m)
        monkeypatch.syspath_prepend(str(ROOT))
        sys.modules.pop("custom_components.zeroconf", None)
        return importlib.import_module("custom_components.zeroconf")
    yield _load
    sys.modules.pop("custom_components.zeroconf", None)


class Hass:
    def __init__(self):
        self.tasks = []

    def async_create_background_task(self, coro, name):
        t = asyncio.get_event_loop().create_task(coro); self.tasks.append(t); return t


def run_setup(shim, core, secs=0.05):
    async def go():
        h = Hass()
        ok = await shim.async_setup(h, {})
        await asyncio.sleep(secs)
        for t in h.tasks:
            t.cancel()
        return ok
    return asyncio.new_event_loop().run_until_complete(go())


def test_manifest_and_reexports(load):
    import json
    m = json.loads((ROOT / "custom_components" / "zeroconf" / "manifest.json").read_text())
    assert m["domain"] == "zeroconf" and m["requirements"] == [] and m["version"]
    assert set(m["dependencies"]) == {"network", "api"}
    core = make_core(); shim = load(core)
    assert shim.DOMAIN == "zeroconf" and shim.CONFIG_SCHEMA is core.CONFIG_SCHEMA
    assert shim.async_get_instance is core.async_get_instance and shim.async_setup is not core.async_setup


def test_route_b_registers_nothing(load, caplog):
    core = make_core(); shim = load(core)
    assert shim.shim_check(core) == {"target": shim.TARGET, "present": True, "call_site": True, "ok": True}
    with caplog.at_level("INFO"):
        assert run_setup(shim, core) is True
    assert core.aiozc.zeroconf.registry.infos == [] and core.aiozc.unreg == []   # never registered, no goodbyes
    assert "route B: shim loaded, patched=True" in caplog.text
    assert "withdrawn" not in caplog.text
    assert shim.shim_check(core)["ok"]                                             # still true after patching


@pytest.mark.parametrize("with_target,call_site", [(False, False), (True, False)])
def test_route_a_fallback_withdraws(load, caplog, with_target, call_site):
    core = make_core(with_target, call_site); shim = load(core)
    assert shim.shim_check(core)["ok"] is False
    with caplog.at_level("INFO"):
        assert run_setup(shim, core) is True
    assert core.aiozc.zeroconf.registry.infos == [] and len(core.aiozc.unreg) == 1
    assert "patched=False" in caplog.text and "falling back to route A" in caplog.text
    assert "route A: Hub._home-assistant._tcp.local. was registered (patched=False); withdrawn" in caplog.text


def test_watch_catches_late_registration(load):
    core = make_core(); shim = load(core)

    async def go():
        task = asyncio.get_event_loop().create_task(shim._watch(core.aiozc, True, fast_s=0.02, fast_every=0.005,
                                                                 slow_every=0.01))
        await asyncio.sleep(0.04)                       # now in the slow phase
        core.aiozc.zeroconf.registry.infos.append(Info(HA_TYPE, "Late._home-assistant._tcp.local."))
        await asyncio.sleep(0.03)
        task.cancel()
        return core.aiozc.unreg
    assert [i.name for i in asyncio.new_event_loop().run_until_complete(go())] == ["Late._home-assistant._tcp.local."]


def test_watch_survives_registry_errors(load):
    core = make_core(); shim = load(core)
    calls = {"n": 0}

    def boom(t):
        calls["n"] += 1
        raise RuntimeError("registry gone")
    core.aiozc.zeroconf.registry.async_get_infos_type = boom

    async def go():
        task = asyncio.get_event_loop().create_task(shim._watch(core.aiozc, True, fast_s=1, fast_every=0.005))
        await asyncio.sleep(0.03); task.cancel()
    asyncio.new_event_loop().run_until_complete(go())
    assert calls["n"] >= 2


def test_does_not_touch_other_services(load):
    core = make_core(); shim = load(core)
    keep = Info("_sentinel._tcp.local.", "Sentinel x._sentinel._tcp.local.")
    core.aiozc.zeroconf.registry.infos.append(keep)
    run_setup(shim, core)
    assert core.aiozc.zeroconf.registry.infos == [keep] and core.aiozc.unreg == []
