"""Contract tests for the five S3 gateway rules (TEZ-640 P1-3), pure part. The HA side of each rule is
exercised against real HA in e2e_gateway.py."""
import pathlib
import sys

GW = pathlib.Path(__file__).parents[1] / "custom_components/sentinel_link/gateway"
sys.path.insert(0, str(GW))
import rules as R  # noqa: E402

SCOPE = {"light.bed_light", "sensor.kids_temp", "light.kitchen"}


def ok(e):
    return e in SCOPE


# ------------------------------------------------------------------ R1 (F2)
def test_r1_targets_filtered_to_service_domain():
    resolved = {"light.bed_light", "climate.ecobee", "sensor.kids_temp"}
    assert R.service_targets("light", resolved) == {"light.bed_light"}
    assert R.service_targets("climate", resolved) == {"climate.ecobee"}


def test_r1_generic_homeassistant_keeps_all_domains():
    resolved = {"light.bed_light", "lock.front_door"}
    assert R.service_targets("homeassistant", resolved) == resolved


def test_r1_service_data_targets_are_collected():
    t = R.collect_target({"service_data": {"entity_id": "lock.front_door"}})
    assert t == {"entity_id": "lock.front_door"}
    t = R.collect_target({"target": {"entity_id": "light.a"}, "service_data": {"entity_id": ["lock.b"]}})
    assert t == {"entity_id": ["light.a", "lock.b"]}      # both: HA merges them, so both are checked


def test_r1_all_or_missing_target():
    assert R.target_is_all({})
    assert R.target_is_all({"entity_id": "all"})
    assert R.target_is_all({"entity_id": ["light.a", "ALL"]})
    assert R.target_is_all({"area_id": "all"})
    assert R.target_is_all({"entity_id": "none"})
    assert not R.target_is_all({"area_id": "kids"})


# ------------------------------------------------------------------ R2 (F3)
def test_r2_never_forward_an_empty_filter():
    assert R.scoped_entity_filter(["lock.front_door"], SCOPE) == [R.NONE_ENTITY]
    assert R.scoped_entity_filter([], set()) == [R.NONE_ENTITY]
    assert R.scoped_entity_filter(None, set()) == [R.NONE_ENTITY]
    assert R.scoped_entity_filter(None, SCOPE) == sorted(SCOPE)
    assert R.scoped_entity_filter(["light.kitchen", "lock.front_door"], SCOPE) == ["light.kitchen"]
    assert R.scoped_entity_filter([], SCOPE) == sorted(SCOPE)     # empty request = everything *in scope*


def test_r2_placeholder_is_well_formed_but_never_real():
    import re
    # HA's valid_entity_id pattern (homeassistant/core.py): HA must accept it, or the client gets an error, not nothing
    assert re.fullmatch(r"(?!.+__)(?!_)[\da-z_]+(?<!_)\.(?!_)[\da-z_]+(?<!_)", R.NONE_ENTITY)
    assert R.NONE_ENTITY.split(".", 1)[0] not in {"sensor", "binary_sensor", "light", "switch", "lock", "cover"}


def test_r2_empty_filter_detection():
    assert R.is_empty_filter([]) and R.is_empty_filter("")
    assert not R.is_empty_filter(None) and not R.is_empty_filter(["a.b"])


# ------------------------------------------------------------------ R3 (F4)
def test_r3_logbook_rows_filtered_per_event():
    ev = {"start_time": 1, "events": [
        {"entity_id": "light.bed_light", "state": "on"},
        {"entity_id": "lock.front_door", "state": "unlocked"},
        {"name": "Home Assistant", "message": "started", "domain": "homeassistant"},
        {"entity_id": "light.kitchen", "state": "on", "context_entity_id": "person.dad",
         "context_entity_id_name": "Dad", "context_name": "Dad", "context_state": "home", "context_user_id": "u"},
    ]}
    out = R.filter_logbook_event(ev, ok)
    assert [r.get("entity_id") for r in out["events"]] == ["light.bed_light", None, "light.kitchen"]
    assert not any(k.startswith("context_") for k in out["events"][2])
    assert out["start_time"] == 1
    assert len(ev["events"]) == 4      # input untouched


def test_r3_history_series_filtered():
    ev = {"states": {"light.bed_light": [1], "lock.front_door": [2]}, "start_time": 0}
    assert R.filter_history_event(ev, ok)["states"] == {"light.bed_light": [1]}


def test_r3_statistics_filtered():
    assert R.filter_statistics_result({"sensor.kids_temp": [], "sensor.energy": []}, ok) == {"sensor.kids_temp": []}


# ------------------------------------------------------------------ R4 (F6)
def test_r4_resubscribe_diff():
    assert R.resubscribe_diff(["a.a", "b.b"], ["a.a", "b.b"]) == (False, [])
    assert R.resubscribe_diff(["a.a"], ["a.a", "c.c"]) == (True, [])
    assert R.resubscribe_diff(["a.a", "b.b"], ["a.a"]) == (True, ["b.b"])
    assert R.resubscribe_diff([R.NONE_ENTITY], ["a.a"]) == (True, [])
    assert R.resubscribe_diff(["a.a"], [R.NONE_ENTITY]) == (True, ["a.a"])


# ------------------------------------------------------------------ R5 (F9), filtering half
def test_r5_registry_events_name_only_in_scope_items():
    dev_ok = {"dev-kids"}.__contains__
    assert R.registry_event_visible("entity_registry_updated", {"entity_id": "light.bed_light"}, ok, dev_ok)
    assert not R.registry_event_visible("entity_registry_updated", {"entity_id": "lock.front_door"}, ok, dev_ok)
    assert not R.registry_event_visible("entity_registry_updated",
                                        {"entity_id": "light.bed_light", "old_entity_id": "lock.front_door"}, ok, dev_ok)
    assert not R.registry_event_visible("entity_registry_updated", {}, ok, dev_ok)
    assert R.registry_event_visible("device_registry_updated", {"device_id": "dev-kids"}, ok, dev_ok)
    assert not R.registry_event_visible("device_registry_updated", {"device_id": "dev-garage"}, ok, dev_ok)
    assert R.registry_event_visible("themes_updated", {}, ok, dev_ok)


# ------------------------------------------------------------------ R6 (P3 Finding 3, allowlist 1.1 G-5)
ITEMS = {
    "script.bedtime": {"entities": ["light.bed_light", "script.kids_off"], "raw": {"sequence": []}},
    "script.kids_off": {"entities": ["light.kitchen"], "raw": {"sequence": []}},
    "script.lock_up": {"entities": ["light.kitchen"], "devices": ["dev_front_lock"], "raw": {"sequence": []}},
    "script.whole_floor": {"entities": [], "floors": ["ground"], "raw": {"sequence": []}},
    "script.templated": {"entities": ["light.kitchen"], "raw": {"sequence": [{"action": "light.turn_on",
                                                                              "target": {"entity_id": "{{ x }}"}}]}},
    "script.loop_a": {"entities": ["script.loop_b", "light.kitchen"], "raw": {}},
    "script.loop_b": {"entities": ["script.loop_a"], "raw": {}},
    "automation.night": {"entities": ["scene.night"], "areas": ["kids"], "raw": {"id": "1"}},
    "scene.night": {"entities": ["light.bed_light"], "raw": None},
    "script.all_lights_off": {"entities": [], "raw": {"sequence": [{"action": "light.turn_off",
                                                                     "target": {"entity_id": "all"}}]}},
    "script.everything_off": {"entities": [], "raw": {"sequence": [{"action": "homeassistant.turn_off",
                                                                     "target": {"entity_id": "all"}}]}},
    "automation.from_ha_blueprint": {"entities": ["light.kitchen"],
                                     "raw": {"use_blueprint": {"path": "homeassistant/motion_light.yaml"}}},
    "automation.from_tez_template": {"entities": ["light.kitchen"],
                                     "raw": {"use_blueprint": {"path": "sentinel/motion_light.yaml"}}},
}
DEVICES = {"dev_front_lock": ["lock.front_door"]}
AREAS = {"kids": ["sensor.kids_temp"]}


STATES = {"light": ["light.bed_light", "light.kitchen", "light.garage"], "lock": ["lock.front_door"]}


def collect(item):
    return R.r6_collect(item, ITEMS.get, lambda d: DEVICES.get(d, []), lambda a: AREAS.get(a, []),
                        lambda d: STATES.get(d, []))


def no_confirm(_e):
    return False


def test_r6_applies_and_items():
    assert R.r6_applies("script", "turn_on") and R.r6_applies("script", "good_night")
    assert R.r6_applies("automation", "trigger") and R.r6_applies("automation", "turn_off")
    assert not R.r6_applies("automation", "reload") and not R.r6_applies("light", "turn_on")
    assert R.r6_items("script", "turn_on", {"script.a", "light.x"}) == {"script.a"}
    assert R.r6_items("script", "bedtime", set()) == {"script.bedtime"}


def test_r6_follows_nested_scripts_scenes_devices_areas():
    ents, opaque = collect("script.bedtime")
    assert not opaque and ents == {"light.bed_light", "script.kids_off", "light.kitchen"}
    ents, _ = collect("script.lock_up")
    assert "lock.front_door" in ents
    ents, _ = collect("automation.night")
    assert ents == {"scene.night", "light.bed_light", "sensor.kids_temp"}
    ents, opaque = collect("script.loop_a")      # a cycle ends
    assert not opaque and "light.kitchen" in ents


def test_r6_all_targets_expand_to_the_domain():
    ents, opaque = collect("script.all_lights_off")
    assert not opaque and ents == set(STATES["light"])
    assert R.r6_verdict(ents, opaque, ok, no_confirm) == R.R6_NOT_ALLOWED      # light.garage is outside SCOPE
    assert R.r6_all_domains({"sequence": [{"service": "light.turn_on", "data": {"area_id": ["all"]}}]}) == {"light"}
    assert R.r6_all_domains({"sequence": [{"action": "light.turn_on", "target": {"area_id": "kids"}}]}) == set()


def test_r6_fails_closed():
    for item in ("script.everything_off", "script.whole_floor", "script.templated", "automation.from_ha_blueprint", "script.unknown"):
        assert collect(item)[1] is True, item
    assert collect("automation.from_tez_template")[1] is False


def test_r6_verdicts():
    scope = SCOPE | {"script.kids_off", "script.lock_up", "lock.front_door", "scene.night"}
    in_scope = scope.__contains__
    ents, op = collect("script.bedtime")
    assert R.r6_verdict(ents, op, in_scope, no_confirm) is None
    # adult runs a script that acts outside the scope -> not_allowed (Finding 3)
    assert R.r6_verdict(ents, op, ok, no_confirm) == R.R6_NOT_ALLOWED
    # agent: a script that unlocks a lock -> confirmation_required, even when everything is in scope
    ents, op = collect("script.lock_up")
    assert R.r6_verdict(ents, op, in_scope, lambda e: e.startswith("lock.")) == R.R6_CONFIRM
    # out of scope wins over confirmation
    assert R.r6_verdict(ents | {"light.garage"}, op, in_scope, lambda e: e.startswith("lock.")) == R.R6_NOT_ALLOWED
    assert R.r6_verdict(set(), True, in_scope, no_confirm) == R.R6_NOT_ALLOWED
