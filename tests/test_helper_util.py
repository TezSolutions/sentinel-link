"""Virtual devices (HA storage helpers) field rules (TEZ-670 plan rev 1, 3.2; D-P3-5; TEZ-673). Pure Python, no HA."""
import importlib.util
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("helper_util_t", ROOT / "custom_components/hub_mgmt/helper_util.py")
hu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hu)

GOOD = {
    "input_boolean": {"name": "Guest mode", "initial": False},
    "input_number": {"name": "Target", "min": 10, "max": 30, "step": 0.5, "unit": "°C", "initial": 22},
    "input_select": {"name": "House mode", "options": ["Home", "Away", "Night"], "initial": "Home"},
    "input_text": {"name": "Note", "min": 0, "max": 50, "initial": ""},
    "input_datetime": {"name": "Wake up", "has_date": False, "has_time": True},
    "input_button": {"name": "Doorbell test"},
    "counter": {"name": "Visitors", "initial": 0, "min": 0, "max": 100, "step": 1, "restore": True},
    "timer": {"name": "Hall timer", "duration_s": 300, "restore": False},
    "schedule": {"name": "School days", "week": {"monday": [{"from": "07:00", "to": "08:30"},
                                                             {"from": "15:00", "to": "24:00"}]}},
}


@pytest.mark.parametrize("typ", hu.TYPES)
def test_every_type_round_trips(typ):
    data = hu.clean_fields(typ, GOOD[typ])
    assert data["name"] == GOOD[typ]["name"]
    stored = {"id": "x", **data}
    if typ == "input_text":
        stored["mode"] = "text"
    assert hu.fits(typ, stored)
    assert hu.clean_fields(typ, hu.view(typ, stored)) == data


def test_ha_shapes():
    assert hu.clean_fields("timer", {"name": "t", "duration_s": 3725})["duration"] == "01:02:05"
    s = hu.clean_fields("schedule", GOOD["schedule"])
    assert s["monday"] == [{"from": "07:00:00", "to": "08:30:00"}, {"from": "15:00:00", "to": "24:00:00"}]
    assert s["sunday"] == []
    c = hu.clean_fields("counter", {"name": "c"})
    assert c == {"name": "c", "initial": 0, "minimum": None, "maximum": None, "step": 1, "restore": True}


@pytest.mark.parametrize("typ, raw, key", [
    ("input_boolean", {"name": ""}, "name"),
    ("input_boolean", {"name": "{{ x }}"}, "name"),
    ("input_boolean", {"name": "a", "icon": "mdi:x"}, "bad_fields"),
    ("input_boolean", {"name": "a", "options": ["x"]}, "bad_fields"),
    ("input_number", {"name": "a", "min": 5, "max": 5}, "min_max"),
    ("input_number", {"name": "a", "initial": 500}, "initial"),
    ("input_number", {"name": "a", "mode": "dial"}, "mode"),
    ("input_select", {"name": "a", "options": []}, "options"),
    ("input_select", {"name": "a", "options": ["A", "a"]}, "options_unique"),
    ("input_select", {"name": "a", "options": ["A"], "initial": "B"}, "initial"),
    ("input_text", {"name": "a", "pattern": ".*"}, "bad_fields"),
    ("input_text", {"name": "a", "min": 5, "max": 2}, "min_max"),
    ("input_datetime", {"name": "a", "has_date": False, "has_time": False}, "has_date_or_time"),
    ("counter", {"name": "a", "min": 5, "initial": 1}, "initial"),
    ("timer", {"name": "a", "duration_s": 0}, "duration"),
    ("schedule", {"name": "a", "week": {"funday": []}}, "week"),
    ("schedule", {"name": "a", "week": {"monday": [{"from": "09:00", "to": "08:00"}]}}, "slot_order"),
    ("schedule", {"name": "a", "week": {"monday": [{"from": "08:00", "to": "10:00"}, {"from": "09:00", "to": "11:00"}]}},
     "slot_overlap"),
    ("schedule", {"name": "a", "week": {"monday": [{"from": "08:00", "to": "10:00", "data": {"x": 1}}]}}, "slot"),
    ("template", {"name": "a"}, "unknown_type"),
])
def test_rejects(typ, raw, key):
    with pytest.raises(hu.Invalid) as e:
        hu.clean_fields(typ, raw)
    assert e.value.key == key


def test_not_fit_when_ha_has_more():
    assert not hu.fits("input_boolean", {"id": "a", "name": "A", "icon": "mdi:car"})
    assert not hu.fits("input_text", {"id": "a", "name": "A", "min": 0, "max": 10, "mode": "password"})
    assert not hu.fits("input_text", {"id": "a", "name": "A", "min": 0, "max": 10, "mode": "text", "pattern": "x"})
    assert not hu.fits("schedule", {"id": "a", "name": "A", "monday": [{"from": "07:00:00", "to": "08:00:00",
                                                                         "data": {"x": 1}}]})


def test_used_by():
    autos = [{"actions": [{"target": {"entity_id": "input_boolean.guest"}}]},
             {"actions": [{"target": {"entity_id": "input_boolean.guest_room"}}]}]
    scripts = {"s": {"sequence": [{"action": "input_boolean.turn_on", "target": {"entity_id": ["input_boolean.guest"]}}]}}
    assert hu.used_by("input_boolean.guest", autos, scripts) == 2
    assert hu.used_by("input_boolean.guest_room", autos, {}) == 1
    assert hu.used_by("counter.x", autos, scripts) == 0


def test_users_of_names_every_kind():
    autos = [{"alias": "New editor", "actions": [{"action": "scene.turn_on", "target": {"entity_id": "scene.movie"}}]},
             {"alias": "From a template", "use_blueprint": {"path": "sentinel/arrive_home.yaml", "input": {"scene": "scene.movie"}}},
             {"alias": "Other", "actions": [{"action": "scene.turn_on", "target": {"entity_id": "scene.movie_night"}}]}]
    scripts = {"bed": {"alias": "Bedtime", "sequence": [{"action": "scene.turn_on", "target": {"entity_id": ["scene.movie"]}}]}}
    assert hu.users_of("scene.movie", autos, scripts) == ["New editor", "From a template", "Bedtime"]
    assert hu.users_of("scene.none", autos, scripts) == []


def test_timer_stored_by_ha_still_fits():
    assert hu.fits("timer", {"id": "t", "name": "T", "duration": "0:01:30", "restore": False})


def test_error_details_survive_exception_args():
    """Exception.args is a tuple; details live in .info so the WS layer can pass them on (**e.info)."""
    with pytest.raises(hu.Invalid) as e:
        hu.clean_fields("timer", {"name": "a", "duration_s": 0})
    assert e.value.info == {"min": 1, "max": 86400} and dict(**e.value.info)
