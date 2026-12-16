"""Sentinel Agent fast path helpers (hub_mgmt/agent_util.py) and the HA recognise-only contract (TEZ-675 step 2)."""
import importlib.util
import os
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1] / "custom_components"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


au = _load("agent_util_t", ROOT / "hub_mgmt" / "agent_util.py")
cmds = _load("link_commands_t", ROOT / "sentinel_link" / "api" / "commands.py")


def dbg(name, targets, slots=None, match=True, source="builtin"):
    return {"intent": {"name": name}, "slots": slots or {}, "targets": targets, "match": match, "source": source,
            "sentence_template": "", "unmatched_slots": {}}


# ------------------------------------------------------------------ parse_debug
def test_turn_on_matched_targets_only():
    r = au.parse_debug(dbg("HassTurnOn", {"light.kitchen_ceiling": {"matched": True}, "light.kitchen_strip": {"matched": False}}))
    assert r == {"match": True, "intent": "HassTurnOn", "action": "turn_on", "value": None,
                 "entity_ids": ["light.kitchen_ceiling"]}


@pytest.mark.parametrize("res,why", [
    (None, "no_match"), ({}, "no_match"), (dbg("HassTurnOn", {}, match=False), "no_match"),
    ({"match": True, "source": "trigger", "sentence_template": "good night"}, "trigger"),
    (dbg("HassShoppingListAddItem", {"todo.list": {"matched": True}}), "intent_not_supported"),
    (dbg("HassNevermind", {}), "intent_not_supported"),
    (dbg("HassTurnOff", {"light.a": {"matched": False}}), "no_target"),
    (dbg("HassLightSet", {"light.a": {"matched": True}}, {"brightness": "bright"}), "no_value"),
])
def test_no_match_cases(res, why):
    assert au.parse_debug(res) == {"match": False, "why": why}


def test_values():
    r = au.parse_debug(dbg("HassLightSet", {"light.a": {"matched": True}}, {"brightness": 40}))
    assert (r["action"], r["value"]) == ("set_brightness", 40.0)
    r = au.parse_debug(dbg("HassClimateSetTemperature", {"climate.ac": {"matched": True}}, {"temperature": "22"}))
    assert (r["action"], r["value"]) == ("set_temperature", 22.0)
    r = au.parse_debug(dbg("HassSetVolume", {"media_player.tv": {"matched": True}}, {"volume_level": 0.3}))
    assert r["value"] == pytest.approx(30.0)


def test_a_trigger_sentence_never_becomes_an_action():
    # user automations with sentence triggers: the fast path does not fire them (they would act with HA's rights)
    r = au.parse_debug({"match": True, "source": "trigger", "intent": {"name": "HassTurnOn"},
                        "targets": {"lock.front": {"matched": True}}})
    assert r["match"] is False


# ------------------------------------------------------------------ check_action
@pytest.mark.parametrize("args,code", [
    (("explode", ["light.a"], None), "bad_action"),
    (("turn_on", [], None), "bad_target"),
    (("turn_on", "light.a", None), "bad_target"),
    (("turn_on", ["light.a"] * 2, None), "bad_target"),
    (("turn_on", [f"light.l{i}" for i in range(13)], None), "bad_target"),
    (("turn_on", ["nodomain"], None), "bad_target"),
    (("turn_on", ["light.a"], 5), "bad_value"),
    (("set_brightness", ["light.a"], None), "bad_value"),
    (("set_brightness", ["light.a"], True), "bad_value"),
    (("set_brightness", ["light.a"], 101), "bad_value"),
    (("set_temperature", ["climate.a"], 60), "bad_value"),
])
def test_check_action_rejects(args, code):
    with pytest.raises(au.ActionError) as e:
        au.check_action(*args)
    assert e.value.code == code


def test_check_action_ok():
    assert au.check_action("set_brightness", ["light.a"], 40) == ("set_brightness", ["light.a"], 40.0)
    assert au.check_action("query", ["sensor.t"], None) == ("query", ["sensor.t"], None)


# ------------------------------------------------------------------ command_for agrees with the Link command allowlist
@pytest.mark.parametrize("key", sorted(au.COMMAND_MAP))
def test_every_mapping_passes_the_link_allowlist(key):
    action, domain = key
    value = {"set_brightness": 40, "set_temperature": 22.5, "set_percentage": 50, "set_position": 30,
             "set_volume": 25}.get(action)
    d, cmd, data = au.command_for(action, f"{domain}.x", value)
    service, sdata = cmds.validate(d, cmd, data)       # raises if the allowlist would refuse it
    assert service


def test_command_for_values():
    assert au.command_for("set_brightness", "light.a", 40.0) == ("light", "turn_on", {"brightness_pct": 40})
    assert au.command_for("set_temperature", "climate.a", 22.5) == ("climate", "set_temperature", {"temperature": 22.5})
    assert au.command_for("set_volume", "media_player.tv", 30.0) == ("media_player", "volume_set", {"volume_level": 0.3})
    assert au.command_for("turn_on", "lock.front", None) == ("lock", "lock", None)
    assert au.command_for("turn_off", "lock.front", None) == ("lock", "unlock", None)


@pytest.mark.parametrize("action,eid", [("set_brightness", "switch.a"), ("unlock", "light.a"), ("turn_on", "camera.a"),
                                        ("turn_on", "script.a"), ("turn_on", "alarm_control_panel.a"), ("query", "light.a")])
def test_command_for_refuses_other_domains(action, eid):
    with pytest.raises(au.ActionError):
        au.command_for(action, eid, None)


# ------------------------------------------------------------------ HA recognise-only contract (run on each HA pin bump)
HA_SRC = os.environ.get("HA_SRC")       # path to the pinned HA source tree (homeassistant/ package parent)


@pytest.mark.skipif(not HA_SRC, reason="set HA_SRC to the pinned HA source tree")
def test_ha_recognise_only_contract():
    src = pathlib.Path(HA_SRC) / "homeassistant" / "components"
    da = (src / "conversation" / "default_agent.py").read_text()
    http = (src / "conversation" / "http.py").read_text()
    am = (src / "conversation" / "agent_manager.py").read_text()
    ee = (src / "homeassistant" / "exposed_entities.py").read_text()
    assert "async def async_debug_recognize(" in da
    assert '"targets": targets' in da and '"source": "trigger"' in da
    assert 'state.entity_id: {"matched": is_matched}' in da
    # questions: `matched` is only the state filter; parse_debug reads every listed target for "query"
    assert "is_matched = (state_names is None) or (state.state in state_names)" in da
    assert "conversation/agent/homeassistant/debug" in http
    assert "def get_agent_manager(" in am and "self.default_agent: DefaultAgent | None" in am
    for field in ("text=", "context=", "conversation_id=", "device_id=", "satellite_id=", "language=", "agent_id="):
        assert field in http, field
    assert "def async_expose_entity(" in ee and "def async_should_expose(" in ee
    init = (src / "conversation" / "__init__.py").read_text()
    assert '"ConversationInput",' in init            # hub_mgmt/agent.py imports it from the package
    start = (pathlib.Path(HA_SRC) / "homeassistant" / "helpers" / "start.py").read_text()
    assert "def async_at_started(" in start          # hub_mgmt/agent.py: exposure sync after every core start (step 7)
    # intent names (HassTurnOn, ...) live in the separate intents package; the e2e suite checks them live


def test_exposure_sync_runs_after_every_core_start():
    """TEZ-675 step 7: the p5-agent migration restarts the core; hub_mgmt then re-syncs HA's exposure (union)."""
    root = pathlib.Path(__file__).resolve().parent.parent / "custom_components" / "hub_mgmt"
    init, agent = (root / "__init__.py").read_text(), (root / "agent.py").read_text()
    assert "agent.async_setup_exposure_sync(hass)" in init
    body = agent.split("def async_setup_exposure_sync(", 1)[1]
    assert "async_at_started(hass, _sync)" in body and "await async_sync_exposure(hass)" in body
    assert "except Exception" in body.split("async_at_started(hass, _sync)", 1)[0]     # a failed sync never breaks setup


def test_form_entities_skip_short_lived_domains():
    """TEZ-675 live run: geo_location feed entities came and went, so the local model's prompt changed and the model
    went back to "Starting" for minutes. Only domains the form can act on or read go into its entity list."""
    for eid in ("light.kitchen", "switch.socket", "fan.bedroom", "cover.garage", "climate.ac", "lock.front_door",
                "media_player.tv", "scene.movie", "sensor.kitchen_temperature", "binary_sensor.living_motion"):
        assert au.form_entity(eid), eid
    for eid in ("geo_location.earthquake", "device_tracker.phone", "person.owner", "zone.home", "sun.sun",
                "weather.home", "update.core", "automation.night", "script.party", "camera.door", "input_boolean.x",
                "", None, 5, "light"):
        assert not au.form_entity(eid), eid
    for action, domain in au.COMMAND_MAP:
        assert au.form_entity(f"{domain}.x"), (action, domain)
    root = pathlib.Path(__file__).resolve().parent.parent / "custom_components" / "hub_mgmt"
    body = (root / "agent.py").read_text().split("async def ws_agent_entities(", 1)[1].split("\n\n\n", 1)[0]
    assert "au.form_entity(t.entity_id)" in body


def test_query_reads_targets_not_in_the_asked_state():
    """TEZ-675 live check on HA 2026.12.1: 'is the back door locked' while it is unlocked -> HA lists the lock with
    matched False (state filter). The agent must still answer ("Back Door is unlocked"), not fall to the model."""
    r = au.parse_debug(dbg("HassGetState", {"lock.back_door": {"matched": False}}, {"name": "back door", "state": "locked"}))
    assert r == {"match": True, "intent": "HassGetState", "action": "query", "value": None, "entity_ids": ["lock.back_door"]}
    # writes still use only matched targets
    r = au.parse_debug(dbg("HassTurnOff", {"lock.back_door": {"matched": False}}, {"name": "back door"}))
    assert r == {"match": False, "why": "no_target"}


def test_scope_module_first_import_off_the_event_loop():
    """TEZ-675 live check: HA logged a blocking import_module in the event loop from hub_mgmt/agent.py."""
    root = pathlib.Path(__file__).resolve().parent.parent / "custom_components" / "hub_mgmt"
    agent = (root / "agent.py").read_text()
    assert "S = _scope_mod()" not in agent and agent.count("await _scope_mod_async(hass)") == 2
    assert "hass.async_add_executor_job(_scope_mod)" in agent
