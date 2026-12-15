"""Tez rule templates (TEZ-670 plan rev 1, 3.2 and 4.4; TEZ-673). Pure Python, no HA."""
import importlib.util
import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("template_util_t", ROOT / "custom_components/hub_mgmt/template_util.py")
tu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tu)
am = sys.modules["automation_model"]
CMDS = importlib.util.module_from_spec(
    s := importlib.util.spec_from_file_location("link_cmds_t4", ROOT / "custom_components/sentinel_link/api/commands.py"))
s.loader.exec_module(CMDS)
CMDS = CMDS.COMMANDS
CATALOG = ROOT / "custom_components/hub_mgmt/templates/sentinel"

SAMPLE = {
    "motion_light": {"motion": "binary_sensor.hall_motion", "light": "light.hall", "quiet_s": 60},
    "door_left_open": {"door": "binary_sensor.front_door", "minutes": 5, "message": "Front door is open"},
    "leak_alert": {"leak": "binary_sensor.kitchen_leak", "message": "Water under the sink"},
    "low_battery": {"battery": "sensor.door_battery", "below": 15, "message": "Battery low"},
    "away_lights": {"person": "person.asha", "light": "light.living"},
    "arrive_home": {"person": "person.asha", "scene": "scene.welcome"},
    "night_check": {"at": "22:45", "lock": "lock.front", "message": "Front door is unlocked"},
    "thermostat_schedule": {"schedule": "schedule.office_hours", "climate": "climate.office", "temp_on": 24},
}


def test_catalog_has_the_eight():
    cat = tu.load_dir(str(CATALOG))
    assert sorted(cat) == sorted(SAMPLE)
    for tid, bp in cat.items():
        b = bp["blueprint"]
        assert b["author"] == "Tez Solutions" and "source_url" not in b and b["domain"] == "automation"
        assert tu.info(tid, bp)["usable"], tid
        raw = (CATALOG / f"{tid}.yaml").read_text()
        for word in ("homeassistant", "home assistant", "{{", "{%"):
            assert word not in raw.lower(), (tid, word)


@pytest.mark.parametrize("tid", sorted(SAMPLE))
def test_every_template_detaches_to_a_model_rule(tid):
    bp = tu.load_dir(str(CATALOG))[tid]
    inputs = tu.clean_inputs(bp, SAMPLE[tid])
    cfg = tu.rule_config("rule_abc", "My rule", tid, inputs)
    assert tu.template_of(cfg) == {"id": tid, "inputs": inputs}
    m = tu.detach(cfg, bp, CMDS)
    assert m["name"] == "My rule" and m["when"] and m["then"]
    assert am.model_from(am.build(m, "rule_abc", CMDS), CMDS) == m   # stable after the first save
    assert "Input(" not in json.dumps(m, default=repr)


def test_defaults_and_form():
    bp = tu.load_dir(str(CATALOG))["thermostat_schedule"]
    f = {x["key"]: x for x in tu.form(bp)}
    assert f["climate"]["type"] == "entity" and f["climate"]["domains"] == ["climate"] and f["climate"]["required"]
    assert f["temp_off"]["default"] == 28 and not f["temp_off"]["required"]
    m = tu.detach(tu.rule_config("r", "x", "thermostat_schedule", SAMPLE["thermostat_schedule"]), bp, CMDS)
    assert m["then"][0]["else"][0]["args"]["fields"] == {"temperature": 28}
    nb = tu.load_dir(str(CATALOG))["night_check"]
    assert tu.clean_inputs(nb, SAMPLE["night_check"])["at"] == "22:45:00"


@pytest.mark.parametrize("raw, key", [
    ({"light": "light.hall"}, "input_required"),
    ({"motion": "light.hall", "light": "light.hall"}, "input_entity"),
    ({"motion": "binary_sensor.m", "light": "light.hall", "quiet_s": 99999}, "input_number"),
    ({"motion": "binary_sensor.m", "light": "light.hall", "quiet_s": True}, "input_number"),
    ({"motion": "binary_sensor.m", "light": "light.hall", "extra": 1}, "bad_inputs"),
    ("x", "bad_inputs"),
])
def test_bad_inputs(raw, key):
    bp = tu.load_dir(str(CATALOG))["motion_light"]
    with pytest.raises(tu.Invalid) as e:
        tu.clean_inputs(bp, raw)
    assert e.value.key == key


def test_text_input_has_no_templates():
    bp = tu.load_dir(str(CATALOG))["leak_alert"]
    with pytest.raises(tu.Invalid):
        tu.clean_inputs(bp, {"leak": "binary_sensor.l", "message": "{{ states('lock.front') }}"})


def test_entity_check_hook():
    bp = tu.load_dir(str(CATALOG))["leak_alert"]
    with pytest.raises(tu.Invalid):
        tu.clean_inputs(bp, {"leak": "binary_sensor.l", "message": "m"}, entity_ok=lambda e, f: False)


def test_only_sentinel_namespace():
    assert tu.id_of_path("sentinel/leak_alert.yaml") == "leak_alert"
    for p in ("homeassistant/motion_light.yaml", "sentinel/../x.yaml", "other/a.yaml", None, 3):
        assert tu.id_of_path(p) is None
    assert tu.template_of({"use_blueprint": {"path": "homeassistant/motion_light.yaml", "input": {}}}) is None
