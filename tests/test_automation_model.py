"""Sentinel automation model <-> HA config (TEZ-670 plan rev 1, 4.1 and 5; TEZ-673). Pure Python, no HA."""
import copy
import json
import importlib.util
import pathlib

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


am = _load("automation_model_t", "custom_components/hub_mgmt/automation_model.py")
su = _load("scene_util_t2", "custom_components/hub_mgmt/scene_util.py")
CMDS = _load("link_commands_t", "custom_components/sentinel_link/api/commands.py").COMMANDS
BUILTIN = frozenset({"ups_on_battery_alert", "ups_power_restored", "ups_battery_30_percent",
                     "ups_battery_20_percent_critical", "ups_low_runtime", "ups_replace_battery",
                     "ups_communication_lost", "ups_daily_status"})
DEV = "0123456789abcdef0123456789abcdef"


def rt(cfg, kind="automation"):
    m = am.model_from(cfg, CMDS, kind)
    again = am.model_from(am.build(m, cfg.get("id", ""), CMDS, kind), CMDS, kind)
    assert again == m
    return m


def auto(triggers, actions, conditions=(), **kw):
    return {"id": "1734000000001", "alias": "Test", "description": "", "mode": "single",
            "triggers": list(triggers), "conditions": list(conditions), "actions": list(actions), **kw}


LIGHT_ON = {"action": "light.turn_on", "target": {"entity_id": "light.hall"}}

# ------------------------------------------------------------------ every block, both directions
TRIGGERS = [
    ("time", {"trigger": "time", "at": "07:30:00"}),
    ("time", {"trigger": "time", "at": "07:30:00", "weekday": ["mon", "fri"]}),
    ("sun", {"trigger": "sun", "event": "sunset", "offset": "-00:30:00"}),
    ("sun", {"trigger": "sun", "event": "sunrise"}),
    ("state", {"trigger": "state", "entity_id": "binary_sensor.door", "to": "on", "for": {"minutes": 5}}),
    ("state", {"trigger": "state", "entity_id": "lock.front", "from": "locked", "to": "unlocked"}),
    ("numeric", {"trigger": "numeric_state", "entity_id": "sensor.temp", "above": 28.5}),
    ("numeric", {"trigger": "numeric_state", "entity_id": "sensor.batt", "below": 20, "for": "00:10:00"}),
    ("presence", {"trigger": "state", "entity_id": "person.asha", "to": "home"}),
    ("presence", {"trigger": "zone", "entity_id": "person.asha", "zone": "zone.office", "event": "leave"}),
    ("device_event", {"trigger": "device", "device_id": DEV, "domain": "zha", "type": "remote_button_short_press",
                      "subtype": "turn_on"}),
    ("device_event", {"trigger": "device", "device_id": DEV, "domain": "mqtt", "type": "action", "subtype": "single",
                      "discovery_id": "0x01 action_single", "metadata": {}}),
    ("helper_changes", {"trigger": "state", "entity_id": "input_boolean.guest_mode", "to": "on"}),
    ("timer_finished", {"trigger": "event", "event_type": "timer.finished",
                        "event_data": {"entity_id": "timer.laundry"}}),
    ("schedule", {"trigger": "state", "entity_id": "schedule.school_days", "to": "off"}),
    ("every", {"trigger": "time_pattern", "minutes": "/15"}),
    ("hub_start", {"trigger": "homeassistant", "event": "start"}),
    ("calendar", {"trigger": "calendar", "event": "start", "entity_id": "calendar.family", "offset": "-00:15:00"}),
]
CONDITIONS = [
    ("time_window", {"condition": "time", "after": "18:00:00", "before": "23:00:00"}),
    ("time_window", {"condition": "time", "after": "18:00", "weekday": ["sat", "sun"]}),
    ("days", {"condition": "time", "weekday": ["mon", "tue"]}),
    ("sun_window", {"condition": "sun", "after": "sunset", "after_offset": "00:20:00"}),
    ("state_is", {"condition": "state", "entity_id": "alarm_control_panel.home", "state": "disarmed"}),
    ("numeric_is", {"condition": "numeric_state", "entity_id": "sensor.lux", "below": 30}),
    ("presence_is", {"condition": "state", "entity_id": "person.asha", "state": "not_home"}),
    ("helper_is", {"condition": "state", "entity_id": "input_select.mode", "state": "Night"}),
    ("any_of", {"condition": "or", "conditions": [
        {"condition": "state", "entity_id": "person.asha", "state": "home"},
        {"condition": "state", "entity_id": "person.ravi", "state": "home"}]}),
    ("not", {"condition": "not", "conditions": [{"condition": "time", "weekday": ["sun"]}]}),
]
ACTIONS = [
    ("device", LIGHT_ON),
    ("device", {"action": "light.turn_on", "target": {"entity_id": "light.hall"},
                "data": {"brightness_pct": 40, "color_temp_kelvin": 2700}}),
    ("device", {"action": "cover.set_cover_position", "target": {"entity_id": "cover.blind"}, "data": {"position": 30}}),
    ("device", {"action": "lock.lock", "target": {"entity_id": "lock.front"}}),
    ("device", {"action": "alarm_control_panel.alarm_arm_away", "target": {"entity_id": "alarm_control_panel.home"}}),
    ("device", {"action": "climate.set_temperature", "target": {"entity_id": "climate.bed"},
                "data": {"temperature": 24}}),
    ("device", {"action": "media_player.volume_set", "target": {"entity_id": "media_player.tv"},
                "data": {"volume_level": 0.3}}),
    ("scene", {"action": "scene.turn_on", "target": {"entity_id": "scene.movie"}}),
    ("routine", {"action": "script.turn_on", "target": {"entity_id": "script.goodnight"}}),
    ("routine", {"action": "script.goodnight", "data": {"minutes": 5}}),
    ("wait", {"delay": {"minutes": 2}}),
    ("wait_until", {"wait_for_trigger": [{"trigger": "state", "entity_id": "binary_sensor.door", "to": "off"}],
                    "timeout": "00:05:00", "continue_on_timeout": False}),
    ("if", {"if": [{"condition": "state", "entity_id": "person.asha", "state": "home"}],
            "then": [LIGHT_ON], "else": [{"action": "light.turn_off", "target": {"entity_id": "light.hall"}}]}),
    ("repeat", {"repeat": {"count": 3, "sequence": [LIGHT_ON, {"delay": 1}]}}),
    ("notify", {"action": "persistent_notification.create", "data": {"title": "Door", "message": "Front door open"}}),
    ("helper_set", {"action": "input_boolean.turn_on", "target": {"entity_id": "input_boolean.away"}}),
    ("helper_set", {"action": "input_number.set_value", "target": {"entity_id": "input_number.t"}, "data": {"value": 21}}),
    ("helper_set", {"action": "counter.increment", "target": {"entity_id": "counter.visits"}}),
    ("timer", {"action": "timer.start", "target": {"entity_id": "timer.laundry"}, "data": {"duration": "00:45:00"}}),
    ("timer", {"action": "timer.cancel", "target": {"entity_id": "timer.laundry"}}),
    ("rule_onoff", {"action": "automation.turn_off", "target": {"entity_id": "automation.night"}}),
    ("stop", {"stop": "Nobody home"}),
]


@pytest.mark.parametrize("key,t", TRIGGERS)
def test_trigger_blocks_round_trip(key, t):
    m = rt(auto([t], [LIGHT_ON]))
    assert m["when"][0]["key"] == key


@pytest.mark.parametrize("key,c", CONDITIONS)
def test_condition_blocks_round_trip(key, c):
    m = rt(auto([{"trigger": "time", "at": "07:00:00"}], [LIGHT_ON], [c]))
    assert m["only_if"][0]["key"] == key


@pytest.mark.parametrize("key,a", ACTIONS)
def test_action_blocks_round_trip(key, a):
    m = rt(auto([{"trigger": "time", "at": "07:00:00"}], [a]))
    assert m["then"][0]["key"] == key


def test_legacy_keys_normalise():
    legacy = {"id": "x1", "alias": "Old", "trigger": {"platform": "state", "entity_id": ["switch.a"], "to": "on"},
              "action": [{"service": "light.turn_on", "entity_id": "light.hall"},
                         {"service": "light.turn_off", "data": {"entity_id": "light.hall"}}]}
    m = rt(legacy)
    assert [b["key"] for b in m["then"]] == ["device", "device"]


def test_labels_and_trigger_ids_kept():
    m = rt(auto([{"trigger": "time", "at": "07:00:00", "id": "morning", "alias": "Morning"}],
                [dict(LIGHT_ON, alias="Hall light")]))
    assert m["when"][0]["tid"] == "morning" and m["then"][0]["label"] == "Hall light"


def test_block_ids_are_paths():
    m = rt(auto([{"trigger": "time", "at": "07:00:00"}], [ACTIONS[12][1]]))
    assert m["then"][0]["id"] == "then.0"
    assert m["then"][0]["then"][0]["id"] == "then.0.then.0"
    assert m["then"][0]["if"][0]["id"] == "then.0.if.0"


# ------------------------------------------------------------------ Advanced (class D) reasons
@pytest.mark.parametrize("cfg,reason", [
    (auto([{"trigger": "template", "value_template": "{{ true }}"}], [LIGHT_ON]), "trigger:template"),
    (auto([{"trigger": "mqtt", "topic": "a/b"}], [LIGHT_ON]), "trigger:mqtt"),
    (auto([{"trigger": "webhook", "webhook_id": "x"}], [LIGHT_ON]), "trigger:webhook"),
    (auto([{"trigger": "time", "at": "07:00:00"}], [{"action": "notify.mobile_app_x", "data": {"message": "x"}}]),
     "service:notify.mobile_app_x"),
    (auto([{"trigger": "time", "at": "07:00:00"}],
          [{"action": "persistent_notification.create", "data": {"message": "{{ now() }}"}}]), "template"),
    (auto([{"trigger": "time", "at": "07:00:00"}], [{"choose": [], "default": []}]), "action"),
    (auto([{"trigger": "time", "at": "07:00:00"}], [{"action": "light.turn_on", "target": {"area_id": "kitchen"}}]),
     "target_not_entity"),
    (auto([{"trigger": "time", "at": "07:00:00"}], [{"action": "light.turn_on",
                                                    "target": {"entity_id": ["light.a", "light.b"]}}]),
     "entity_not_single"),
    (auto([{"trigger": "time", "at": "07:00:00"}], [{"if": [{"condition": "state", "entity_id": "light.a",
                                                              "state": "on"}],
                                                       "then": [{"repeat": {"count": 2, "sequence": [LIGHT_ON]}}]}]),
     "nesting"),
    (dict(auto([{"trigger": "time", "at": "07:00:00"}], [LIGHT_ON]), variables={"a": 1}), "top_option"),
    (auto([{"trigger": "time", "at": "07:00:00", "enabled": False}], [LIGHT_ON]), "unknown_option"),
])
def test_advanced_reasons(cfg, reason):
    cls, why = am.classify(cfg, kind="automation", builtin_ids=BUILTIN, device_cmds=CMDS)
    assert cls == "D" and why == reason, why


# ------------------------------------------------------------------ class A: today's Rules tab, lossless
PORTAL_SPECS = [
    {"name": "Morning", "trigger": {"type": "time", "at": "07:30", "days": ["mon", "wed"]},
     "actions": [{"type": "entity", "entity_id": "switch.kettle", "command": "turn_on"}]},
    {"name": "Dusk", "trigger": {"type": "sun", "event": "sunset", "offset_min": -20},
     "actions": [{"type": "scene", "scene_id": "scene.evening"}], "only_between": {"from": "17:00", "to": "21:00"}},
    {"name": "Door", "trigger": {"type": "state", "entity_id": "binary_sensor.door", "to": "on", "for_min": 3},
     "actions": [{"type": "entity", "entity_id": "light.hall", "command": "turn_on"}]},
    {"name": "Arrive", "trigger": {"type": "presence", "entity_id": "person.asha", "to": "home"},
     "actions": [{"type": "entity", "entity_id": "cover.gate", "command": "turn_off"},
                 {"type": "entity", "entity_id": "input_boolean.guest", "command": "turn_on"}]},
]


@pytest.mark.parametrize("raw", PORTAL_SPECS)
def test_class_a_lossless(raw):
    spec = su.clean_rule(raw)
    cfg = su.build_automation("portal_abc", spec)
    assert am.classify(cfg, kind="automation", builtin_ids=BUILTIN, device_cmds=CMDS,
                       portal_spec_from=su.rule_spec_from) == ("A", "portal")
    m = am.model_from_portal_spec(spec)
    assert not am.needs_automate(m)
    # the new builder's HA config means the same thing and reads back to the same model
    built = am.build(m, "portal_abc", CMDS)
    assert am.model_from(built, CMDS) == m
    old = am.ha_normal(cfg)
    assert old["triggers"][0]["trigger"] == built["triggers"][0]["trigger"]
    fixed = {"cover.turn_on": "cover.open_cover", "cover.turn_off": "cover.close_cover"}
    assert [fixed.get(a["action"], a["action"]) for a in old["actions"]] == [a["action"] for a in built["actions"]]


def test_portal_id_edited_by_hand_is_not_a():
    spec = su.clean_rule(PORTAL_SPECS[0])
    cfg = su.build_automation("portal_abc", spec)
    cfg["actions"].append({"action": "light.turn_on", "target": {"entity_id": "light.x"}})
    cls, _ = am.classify(cfg, kind="automation", builtin_ids=BUILTIN, device_cmds=CMDS,
                         portal_spec_from=su.rule_spec_from)
    assert cls in ("B", "D") and cls != "A"


# ------------------------------------------------------------------ classes C and E, image corpus
def test_image_ups_rules_are_builtin():
    items = yaml.safe_load((ROOT / "tests/fixtures/p3_corpus/image_automations.yaml").read_text())
    assert {i["id"] for i in items} == BUILTIN
    for i in items:
        assert am.classify(i, kind="automation", builtin_ids=BUILTIN, device_cmds=CMDS) == ("E", "builtin")
    # the manifest is what protects them: without it most are Advanced (Jinja in notifications), some would be editable
    bare = [am.classify(i, kind="automation", builtin_ids=frozenset(), device_cmds=CMDS)[0] for i in items]
    assert "D" in bare and "E" not in bare


@pytest.mark.parametrize("path,want", [("sentinel/motion_light.yaml", ("C", "tez_template")),
                                       ("homeassistant/motion_light.yaml", ("C", "ha_default_template")),
                                       ("someone/thing.yaml", ("D", "other_template"))])
def test_templates(path, want):
    cfg = {"id": "b1", "alias": "M", "use_blueprint": {"path": path, "input": {}}}
    assert am.classify(cfg, kind="automation", builtin_ids=BUILTIN, device_cmds=CMDS) == want


def test_ha_ui_rule_is_class_b():
    cfg = auto([TRIGGERS[4][1]], [ACTIONS[11][1], ACTIONS[3][1]], [CONDITIONS[0][1]])
    assert am.classify(cfg, kind="automation", builtin_ids=BUILTIN, device_cmds=CMDS) == ("B", "model")


# ------------------------------------------------------------------ routines (scripts)
def test_routine_with_inputs():
    cfg = {"id": "goodnight", "alias": "Good night", "mode": "single",
           "fields": {"minutes": {"name": "Minutes", "selector": {"number": {"min": 1, "max": 60}}}},
           "sequence": [{"delay": {"minutes": 1}}, ACTIONS[3][1]]}
    m = rt(cfg, "script")
    assert m["fields"]["minutes"]["selector"] == {"number": {"min": 1, "max": 60}}
    assert am.needs_automate(m)
    bad = dict(cfg, fields={"x": {"selector": {"template": {}}}})
    assert am.classify(bad, kind="script", builtin_ids=BUILTIN, device_cmds=CMDS) == ("D", "field_selector")


# ------------------------------------------------------------------ caps: member blocks (plan 3.3)
def test_member_blocks():
    simple = rt(auto([TRIGGERS[0][1]], [LIGHT_ON, ACTIONS[7][1]], [CONDITIONS[0][1]]))
    assert not am.needs_automate(simple)
    for a in (ACTIONS[3][1], ACTIONS[1][1], ACTIONS[10][1], ACTIONS[14][1]):   # lock, light fields, wait, notify
        assert am.needs_automate(rt(auto([TRIGGERS[0][1]], [a]))), a
    for t in (TRIGGERS[6][1], TRIGGERS[9][1], TRIGGERS[10][1]):                 # numeric, zone, button
        assert am.needs_automate(rt(auto([t], [LIGHT_ON]))), t


# ------------------------------------------------------------------ property: model_from(build(m)) == m
def test_property_round_trip_random_models():
    hyp = pytest.importorskip("hypothesis")
    st = hyp.strategies
    cfgs_t = [t for _, t in TRIGGERS]
    cfgs_c = [c for _, c in CONDITIONS]
    cfgs_a = [a for _, a in ACTIONS]

    @hyp.settings(max_examples=300, deadline=None)
    @hyp.given(st.lists(st.sampled_from(cfgs_t), min_size=1, max_size=4),
               st.lists(st.sampled_from(cfgs_c), max_size=3),
               st.lists(st.sampled_from(cfgs_a), min_size=1, max_size=6),
               st.sampled_from(am.MODES))
    def run(ts, cs, acts, mode):
        cfg = auto(copy.deepcopy(ts), copy.deepcopy(acts), copy.deepcopy(cs), mode=mode)
        m = am.model_from(cfg, CMDS)
        built = am.build(m, cfg["id"], CMDS)
        assert am.model_from(built, CMDS) == m
        assert am.build(am.model_from(built, CMDS), cfg["id"], CMDS) == built   # builder output is a fixed point

    run()


def test_builder_output_is_stable_after_second_save():
    for _, a in ACTIONS:
        cfg = auto([{"trigger": "time", "at": "07:00:00"}], [a])
        once = am.build(am.model_from(cfg, CMDS), cfg["id"], CMDS)
        twice = am.build(am.model_from(once, CMDS), cfg["id"], CMDS)
        assert yaml.safe_dump(once) == yaml.safe_dump(twice)


# ------------------------------------------------------------------ inventory (plan 5 step 1): migration corpus A-E
def test_inventory_corpus():
    iu = _load("inventory_util_t", "custom_components/hub_mgmt/inventory_util.py")
    image = yaml.safe_load((ROOT / "tests/fixtures/p3_corpus/image_automations.yaml").read_text())
    portal = su.build_automation("portal_a1", su.clean_rule(PORTAL_SPECS[1]))
    autos = image + [
        portal,
        auto([TRIGGERS[4][1]], [ACTIONS[11][1]]),                                        # B
        {"id": "t1", "alias": "T", "use_blueprint": {"path": "sentinel/leak_alert.yaml", "input": {}}},  # C tez
        {"id": "t2", "alias": "T", "use_blueprint": {"path": "homeassistant/motion_light.yaml", "input": {}}},
        auto([{"trigger": "template", "value_template": "{{ 1 }}"}], [LIGHT_ON]),       # D
    ]
    scripts = {"goodnight": {"alias": "Good night", "sequence": [ACTIONS[3][1]]},
               "jinja": {"alias": "J", "sequence": [{"action": "persistent_notification.create",
                                                     "data": {"message": "{{ now() }}"}}]}}
    scenes = [{"id": "portal_s1", "name": "Movie", "entities": {"light.a": {"state": "on"}}},
              {"id": "1730", "name": "Reading", "entities": {"light.a": {"state": "on", "brightness": 80}}},
              {"id": "1731", "name": "Lock", "entities": {"lock.front": {"state": "locked"}}}]
    builtin = frozenset(json_load(ROOT / "custom_components/hub_mgmt/builtin.json")["automations"])
    rep = iu.inventory(automations=autos, scripts=scripts, scenes=scenes, yaml_helpers={"input_boolean": {"a": {}}},
                       helper_storage={"timer": 2}, entry_domains=["template", "zha", "group"], builtin_ids=builtin,
                       device_cmds=CMDS, portal_spec_from=su.rule_spec_from, ids=True)
    assert rep["automations"]["classes"] == {"A": 1, "B": 1, "C": 2, "D": 1, "E": 8}
    assert rep["automations"]["reasons"]["C:ha_default_template"] == 1
    assert rep["owner_line"] == {"rules": 5, "editable": 3, "support_only": 2}
    assert rep["scripts"]["classes"] == {"B": 1, "D": 1}
    assert rep["scenes"]["reasons"] == {"A:portal": 1, "B:adoptable": 1, "D:not_adoptable": 1}
    assert rep["helpers"]["storage"]["timer"] == 2 and rep["helpers"]["yaml"] == {"input_boolean": 1}
    assert rep["helpers"]["config_entry"] == {"group": 1, "template": 1}
    assert "Movie" not in json.dumps(rep) and "Good night" not in json.dumps(rep)   # ids only, never names


def json_load(p):
    return json.loads(pathlib.Path(p).read_text())
