"""P3 rule storage helpers (TEZ-670 plan rev 1, 3.2, 3.3, 5; TEZ-673). Pure Python, no HA."""
import copy
import importlib.util
import os
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HM = ROOT / "custom_components/hub_mgmt"


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rs = _load("rule_store_t", "custom_components/hub_mgmt/rule_store.py")
am = sys.modules["automation_model"]  # the copy rule_store imported, so Invalid classes match
CMDS = _load("link_commands_t3", "custom_components/sentinel_link/api/commands.py").COMMANDS

OWNER = frozenset({"scenes", "automate", "entities"})
MEMBER = frozenset({"scenes", "entities"})
SUPPORT = OWNER | {"infra"}


def simple(**kw):
    m = {"v": 1, "name": "Porch light", "description": "", "mode": "single",
         "when": [{"key": "sun", "args": {"event": "sunset", "offset_min": 0}}], "only_if": [],
         "then": [{"key": "device", "args": {"entity_id": "light.porch", "command": "turn_on"}}]}
    m.update(kw)
    return m


def test_clean_model_canonical_and_ids():
    raw = simple()
    raw["then"][0]["id"] = "junk"
    m = rs.clean_model(raw, CMDS)
    assert m["then"][0]["id"] == "then.0" and m["when"][0]["id"] == "when.0"
    assert m == rs.clean_model(m, CMDS)


@pytest.mark.parametrize("bad, key", [
    ("x", "bad_model"),
    (simple(name=""), "name_required"),
    (simple(name="a" * 61), "name_too_long"),
    (simple(name="x {{ y }}"), "name_chars"),
    (simple(when=[]), "no_trigger"),
    (simple(then=[]), "no_action"),
    (simple(v=2), "model_version"),
    (simple(when=[{"key": "teleport", "args": {}}]), "unknown_block"),
    (simple(when=[{"key": "time", "args": {}}]), "bad_block"),
    (simple(when=[{"key": "time", "args": {"at": 730, "days": ["mon"]}}]), "bad_block"),
    (simple(then=[{"key": "notify", "args": {"message": "{{ states('lock.door') }}"}}]), "bad_block"),
    (simple(then=[{"key": "device", "args": {"entity_id": "light.porch", "command": "self_destruct"}}]), "unknown_command"),
    (simple(then=[{"key": "device", "args": {"entity_id": "light.porch", "command": "turn_on",
                                             "fields": {"brightness": "{{ 1 }}"}}}]), "bad_block"),
])
def test_clean_model_rejects(bad, key):
    with pytest.raises(am.Invalid) as e:
        rs.clean_model(bad, CMDS)
    assert e.value.key == key


def test_device_trigger_cannot_smuggle_other_trigger():
    m = simple(when=[{"key": "device_event", "args": {"device_id": "0" * 32, "trigger": {
        "domain": "zha", "type": "remote_button_short_press", "trigger": "template", "value_template": "{{ 1 }}"}}}])
    with pytest.raises(am.Invalid):
        rs.clean_model(m, CMDS)


def test_too_many_blocks():
    m = simple(then=[{"key": "wait", "args": {"seconds": 5}}] * (am.MAX_BLOCKS + 1))
    with pytest.raises(am.Invalid) as e:
        rs.clean_model(m, CMDS)
    assert e.value.key == "too_many_blocks" and e.value.info == {"max": am.MAX_BLOCKS}


def test_routine_has_no_when():
    m = simple()
    with pytest.raises(am.Invalid):
        rs.clean_model(m, CMDS, "script")
    m.update(when=[], only_if=[])
    out = rs.clean_model(m, CMDS, "script")
    assert out["when"] == [] and out["then"][0]["key"] == "device"


def test_rev_stable_and_sensitive():
    a = {"id": "1", "alias": "x", "triggers": [{"trigger": "sun", "event": "sunset"}]}
    b = {"triggers": [{"event": "sunset", "trigger": "sun"}], "alias": "x", "id": "1"}
    assert rs.rev(a) == rs.rev(b)
    c = copy.deepcopy(a)
    c["alias"] = "y"
    assert rs.rev(a) != rs.rev(c)


def test_pre_p3_copy_once(tmp_path):
    (tmp_path / "automations.yaml").write_text("- id: a\n")
    (tmp_path / "scenes.yaml").write_text("[]\n")
    assert rs.pre_p3_copy(str(tmp_path)) == ["automations.yaml", "scenes.yaml"]
    assert (tmp_path / "automations.yaml.pre-p3").read_text() == "- id: a\n"
    (tmp_path / "automations.yaml").write_text("- id: b\n")
    (tmp_path / "scripts.yaml").write_text("{}\n")   # made by P3 later: never taken as the original
    assert rs.pre_p3_copy(str(tmp_path)) == []
    assert (tmp_path / "automations.yaml.pre-p3").read_text() == "- id: a\n"
    assert not (tmp_path / "scripts.yaml.pre-p3").exists()


def test_roles():
    m_simple = rs.clean_model(simple(), CMDS)
    m_full = rs.clean_model(simple(then=[{"key": "device", "args": {"entity_id": "lock.front", "command": "lock"}}]), CMDS)
    assert am.needs_automate(m_full) and not am.needs_automate(m_simple)
    assert rs.may_change("A", m_simple, MEMBER) and rs.may_change("B", m_simple, MEMBER)
    assert not rs.may_change("B", m_full, MEMBER) and rs.may_change("B", m_full, OWNER)
    for cls in ("C", "D"):
        assert not rs.may_change(cls, None, MEMBER) and rs.may_change(cls, None, OWNER)
    assert not rs.may_change("E", None, OWNER) and rs.may_change("E", None, SUPPORT)
    assert not rs.may_see("E", MEMBER) and rs.may_see("E", OWNER)
    assert rs.may_operate("D", MEMBER) and not rs.may_operate("E", OWNER) and rs.may_operate("E", SUPPORT)


def test_refs_and_summary():
    m = rs.clean_model(simple(
        when=[{"key": "presence", "args": {"entity_id": "person.a", "place": "zone.work", "event": "leave"}}],
        then=[{"key": "if", "args": {},
               "if": [{"key": "state_is", "args": {"entity_id": "binary_sensor.door", "state": "on"}}],
               "then": [{"key": "device", "args": {"entity_id": "lock.front", "command": "lock"}}]}]), CMDS)
    assert rs.entity_refs(m) == ["person.a", "zone.work", "binary_sensor.door", "lock.front"]
    s = rs.summary(m)
    assert s["key"] == "rule" and s["args"]["when"][0]["key"] == "presence" and s["args"]["then"][0]["key"] == "if"


def test_script_ids():
    assert rs.new_script_id("Good night!", set()) == "routine_good_night"
    assert rs.new_script_id("Good night", {"routine_good_night"}) == "routine_good_night_2"
    assert rs.valid_script_id("routine_a") and not rs.valid_script_id("Routine") and not rs.valid_script_id("a.b")


def test_member_keeps_rules_tab_rules():
    """Every rule today's Rules tab can make stays editable for a member after conversion (class A)."""
    su = _load("scene_util_t9", "custom_components/hub_mgmt/scene_util.py")
    specs = [
        {"name": "a", "trigger": {"type": "state", "entity_id": "input_boolean.guest", "to": "on"},
         "actions": [{"type": "entity", "entity_id": "light.hall", "command": "turn_on"}]},
        {"name": "b", "trigger": {"type": "presence", "entity_id": "person.a", "to": "home"},
         "actions": [{"type": "entity", "entity_id": "input_boolean.guest", "command": "turn_off"}],
         "only_between": {"from": "18:00", "to": "23:00"}},
        {"name": "c", "trigger": {"type": "time", "at": "07:00", "days": ["mon"]},
         "actions": [{"type": "entity", "entity_id": "cover.blind", "command": "turn_on"},
                     {"type": "scene", "scene_id": "scene.morning"}]},
        {"name": "d", "trigger": {"type": "state", "entity_id": "binary_sensor.door", "to": "on", "for_min": 5},
         "actions": [{"type": "entity", "entity_id": "media_player.tv", "command": "turn_off"}]},
    ]
    for raw in specs:
        m = am.model_from_portal_spec(su.clean_rule(raw))
        assert not am.needs_automate(m), raw["name"]
        assert rs.may_change("A", m, MEMBER)
        assert m == rs.clean_model(m, CMDS)   # and a member's save of it validates


def test_catalog_member_vs_owner():
    owner, member = rs.catalog(CMDS, True), rs.catalog(CMDS, False)
    assert len(owner["when"]) == 12 and len(owner["only_if"]) == 10 and len(owner["then"]) == 12
    assert {b["key"] for b in member["when"]} == {"time", "sun", "state", "presence", "helper_changes"}
    assert {b["key"] for b in member["only_if"]} == {"time_window"}
    assert {b["key"] for b in member["then"]} == {"device", "scene", "helper_set"}
    assert "lock" in owner["device_commands"] and "lock" not in member["device_commands"]
    assert set(member["device_commands"]["light"]) == {"turn_on", "turn_off"}
    assert member["modes"] == ["single"]
    for sec in ("when", "only_if", "then"):
        assert set(rs.CATALOG[sec]) == {b["key"] for b in owner[sec]}


def test_enabled_of():
    assert [rs.enabled_of(x) for x in ("on", "off", "unavailable", "unknown")] == [True, False, None, None]
