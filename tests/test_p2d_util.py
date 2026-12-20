"""Unit tests for the P2-D helpers (TEZ-640): energy_util, places_util, agenda_util, media_util, and the cap of every
new hub_mgmt command (plan TEZ-636 p2d-plan rev 1 §3). No hub core needed."""
import ast
import importlib.util
import pathlib
from datetime import date, datetime, timedelta

import pytest

HM = pathlib.Path(__file__).resolve().parents[1] / "custom_components" / "hub_mgmt"


def _load(name):
    spec = importlib.util.spec_from_file_location(name + "_t", HM / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


eu, pu, au, mu = _load("energy_util"), _load("places_util"), _load("agenda_util"), _load("media_util")


# ---------------------------------------------------------------- caps (plan §3.1 / §3.2)
EXPECTED_CAPS = {
    "hub_mgmt/energy_prefs": "entities", "hub_mgmt/energy_usage": "entities", "hub_mgmt/energy_problems": "system",
    "hub_mgmt/energy_prefs_save": "system",
    "hub_mgmt/places": "entities", "hub_mgmt/place_save": "system", "hub_mgmt/place_delete": "system",
    "hub_mgmt/person_save": "system",
    "hub_mgmt/calendars": "entities", "hub_mgmt/calendar_events": "entities", "hub_mgmt/calendar_event_save": "entities",
    "hub_mgmt/calendar_event_delete": "entities",
    "hub_mgmt/todo_lists": "entities", "hub_mgmt/todo_items": "entities", "hub_mgmt/todo_item_save": "entities",
    "hub_mgmt/todo_item_delete": "entities", "hub_mgmt/todo_item_move": "entities",
    "hub_mgmt/media_browse": "entities", "hub_mgmt/media_play": "entities",
}


def _commands():
    """(module, command type, cap guard name, registered?) for every websocket command in the P2-D modules."""
    out = []
    for mod in ("energy", "places", "agenda", "media"):
        tree = ast.parse((HM / f"{mod}.py").read_text())
        guards = {}
        for n in tree.body:   # _x = _cap("cap", "...")
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and getattr(n.value.func, "id", "") == "_cap":
                guards[n.targets[0].id] = n.value.args[0].value
        registered = set()
        for n in tree.body:
            if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "COMMANDS":
                registered = {e.id for e in n.value.elts}
        for n in tree.body:
            if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            typ, cap = None, None
            for d in n.decorator_list:
                if isinstance(d, ast.Call) and getattr(d.func, "attr", "") == "websocket_command":
                    for k, v in zip(d.args[0].keys, d.args[0].values):
                        if isinstance(k, ast.Call) and k.args and k.args[0].value == "type":
                            typ = v.value
                elif isinstance(d, ast.Name) and d.id in guards:
                    cap = guards[d.id]
            if typ:
                out.append((mod, typ, cap, n.name in registered))
    return out


def test_every_p2d_command_has_the_planned_cap_and_is_registered():
    cmds = _commands()
    assert {t for _, t, _, _ in cmds} == set(EXPECTED_CAPS)
    for mod, typ, cap, reg in cmds:
        assert cap == EXPECTED_CAPS[typ], (typ, cap)
        assert reg, f"{typ} is not in {mod}.COMMANDS"


def test_p2d_modules_are_registered_in_setup():
    src = (HM / "__init__.py").read_text()
    for m in ("energy", "places", "agenda", "media"):
        assert f"*{m}.COMMANDS" in src


def test_no_fossil_or_map_token_calls():
    src = "".join((HM / f"{m}.py").read_text() for m in ("energy", "places", "agenda", "media"))
    for bad in ("fossil_energy_consumption", "co2signal", "map_tiles", "brands/access_token", "radio_browser", "async_search_media"):
        assert bad not in src


def test_manifest_version():
    import json
    assert json.loads((HM / "manifest.json").read_text())["version"] == "0.16.0"


# ---------------------------------------------------------------- energy
PREFS = {
    "energy_sources": [
        {"type": "grid", "stat_energy_from": "sensor.grid_in", "stat_energy_to": "sensor.grid_out", "stat_cost": None,
         "number_energy_price": 0.2, "entity_energy_price": None, "stat_compensation": None,
         "entity_energy_price_export": None, "number_energy_price_export": None, "stat_rate": "sensor.grid_power"},
        {"type": "solar", "stat_energy_from": "sensor.pv", "config_entry_solar_forecast": None},
        {"type": "battery", "stat_energy_from": "sensor.bat_out", "stat_energy_to": "sensor.bat_in", "stat_soc": "sensor.soc"},
        {"type": "gas", "stat_energy_from": "sensor.gas", "stat_cost": None, "entity_energy_price": None, "number_energy_price": None},
    ],
    "device_consumption": [{"stat_consumption": "sensor.fridge"}, {"stat_consumption": "sensor.ac", "name": "Air con"},
                           {"stat_consumption": "sensor.ac_comp", "included_in_stat": "sensor.ac"}],
}
METERS = {"sensor.grid_in", "sensor.grid_out", "sensor.pv", "sensor.bat_out", "sensor.bat_in", "sensor.fridge", "sensor.ac",
          "sensor.ac_comp", "sensor.heater"}


def test_period_bounds_and_shift():
    d = date(2026, 12, 16)   # a Wednesday
    assert eu.period_bounds("day", d) == (d, date(2026, 12, 17))
    assert eu.period_bounds("week", d) == (date(2026, 12, 14), date(2026, 12, 21))
    assert eu.period_bounds("month", d) == (date(2026, 12, 1), date(2027, 1, 1))
    assert eu.period_bounds("month", date(2026, 2, 10)) == (date(2026, 2, 1), date(2026, 3, 1))
    assert eu.period_bounds("year", d) == (date(2026, 1, 1), date(2027, 1, 1))
    assert eu.shift("month", d, -1) == date(2026, 11, 1) and eu.shift("month", date(2026, 1, 31), -1) == date(2025, 12, 1)
    assert eu.shift("week", d, 1) == date(2026, 12, 21) and eu.shift("year", d, -1) == date(2025, 1, 1)
    assert eu.shift("day", d, 1) == date(2026, 12, 17)
    with pytest.raises(eu.Invalid):
        eu.period_bounds("decade", d)


def test_source_roles_and_cost_sensor():
    roles = eu.source_roles(PREFS, {"sensor.grid_in": "sensor.grid_in_cost"})
    assert ("grid_in", "sensor.grid_in") in roles and ("grid_out", "sensor.grid_out") in roles
    assert ("cost", "sensor.grid_in_cost") in roles
    assert ("solar", "sensor.pv") in roles and ("battery_out", "sensor.bat_out") in roles and ("battery_in", "sensor.bat_in") in roles
    assert not any(s == "sensor.gas" for _, s in roles)   # gas is not on the P2-D page
    per_dir = {"energy_sources": [{"type": "battery", "stat_energy_to_home": "a.b", "stat_energy_from_solar": "c.d"}]}
    assert eu.source_roles(per_dir) == [("battery_out", "a.b"), ("battery_in", "c.d")]
    assert eu.is_set_up(PREFS) and not eu.is_set_up(None) and not eu.is_set_up({"energy_sources": [], "device_consumption": []})


def test_aggregate_used_formula_and_full_axis():
    roles = eu.source_roles(PREFS)
    keys = ["h0", "h1", "h2"]
    rows = {"sensor.grid_in": [{"start": "h0", "change": 1.0}, {"start": "h1", "change": 0.5}],
            "sensor.grid_out": [{"start": "h1", "change": 0.25}],
            "sensor.pv": [{"start": "h1", "change": 2.0}],
            "sensor.bat_in": [{"start": "h1", "change": 1.0}], "sensor.bat_out": [{"start": "h2", "change": 0.75}],
            "sensor.other": [{"start": "h0", "change": 99}], "sensor.grid_in_x": [{"start": "zz", "change": 5}]}
    a = eu.aggregate(roles, rows, keys)
    assert [b["start"] for b in a["buckets"]] == keys
    assert a["buckets"][0]["used"] == 1.0
    assert a["buckets"][1]["used"] == pytest.approx(0.5 + 2.0 - 0.25 - 1.0)
    assert a["buckets"][2]["used"] == 0.75 and a["buckets"][2]["grid_in"] == 0.0
    assert a["totals"]["used"] == pytest.approx(1.0 + 1.25 + 0.75) and a["totals"]["solar"] == 2.0
    assert "sensor" not in str(a)   # no statistic ids in the answer


def test_aggregate_negative_used_is_floored_and_none_is_zero():
    a = eu.aggregate([("grid_in", "g"), ("grid_out", "o")], {"g": [{"start": "k", "change": None}], "o": [{"start": "k", "change": 3}]}, ["k"])
    assert a["buckets"][0]["used"] == 0.0 and a["buckets"][0]["grid_in"] == 0.0


def test_top_devices_share_and_names_without_ids():
    devs = eu.devices(PREFS)
    rows = {"sensor.fridge": [{"start": "a", "change": 1.0}, {"start": "b", "change": 1.0}, {"start": "end", "change": 50.0}],
            "sensor.ac": [{"start": "a", "change": 3.0}]}
    top = eu.top_devices(devs, rows, {"sensor.fridge": "Fridge"}, 10.0, ["a", "b"])   # "end" is outside the period
    assert [t["name"] for t in top] == ["Air con", "Fridge", "Device 3"]
    assert top[0]["share"] == 0.3 and top[2]["inside"] is True
    assert eu.top_devices(devs, rows, {}, 0.0, ["a", "b"])[0]["share"] is None
    assert "sensor." not in str(top)


def test_problem_keys():
    assert eu.problem_key("entity_unexpected_unit_energy") == "wrong_unit"
    assert eu.problem_key("entity_unexpected_unit_energy_price") == "wrong_unit"
    assert eu.problem_key("entity_negative_state") == "went_backwards"
    assert eu.problem_key("entity_unavailable") == "not_reporting"
    assert eu.problem_key("statistics_not_defined") == "not_reporting"
    assert eu.problem_key("recorder_untracked") == "not_reporting"
    assert eu.problem_key("entity_unexpected_state_class") == "wrong_kind"
    v = {"energy_sources": [[{"type": "entity_negative_state", "affected_entities": [["sensor.a", -1.0]]},
                             {"type": "entity_unavailable", "affected_entities": [["sensor.a", None]]}]],
         "device_consumption": [[{"type": "entity_negative_state", "affected_entities": [["sensor.a", -2.0]]}]]}
    p = eu.problems(v, {"sensor.a": "Meter"})
    assert [(x["key"], x["name"]) for x in p] == [("not_reporting", "Meter"), ("went_backwards", "Meter")]


def test_build_prefs_keeps_unmanaged_and_extra_fields():
    setup = {"grid": {"import": "sensor.grid_in", "export": "sensor.grid_out"}, "solar": ["sensor.pv"],
             "battery": [{"out": "sensor.bat_out", "in": "sensor.bat_in"}], "devices": ["sensor.ac", "sensor.heater"]}
    new = eu.build_prefs(setup, PREFS, METERS)
    grid = new["energy_sources"][0]
    assert grid["type"] == "grid" and grid["stat_rate"] == "sensor.grid_power" and grid["number_energy_price"] == 0.2
    assert any(s["type"] == "gas" for s in new["energy_sources"])       # gas kept
    bat = next(s for s in new["energy_sources"] if s["type"] == "battery")
    assert bat["stat_soc"] == "sensor.soc"
    assert new["device_consumption"] == [{"stat_consumption": "sensor.ac", "name": "Air con"}, {"stat_consumption": "sensor.heater"}]
    assert PREFS["device_consumption"][0] == {"stat_consumption": "sensor.fridge"}   # input not mutated


def test_build_prefs_price_rules():
    base = {"import": "sensor.grid_in", "export": "sensor.grid_out"}
    g = eu.build_prefs({"grid": {**base, "price": 0.31}}, PREFS, METERS)["energy_sources"][0]
    assert g["number_energy_price"] == 0.31 and g["entity_energy_price"] is None and g["stat_cost"] is None
    g = eu.build_prefs({"grid": {**base, "price": None}}, PREFS, METERS)["energy_sources"][0]
    assert g["number_energy_price"] is None
    g = eu.build_prefs({"grid": {"import": "sensor.grid_in"}}, PREFS, METERS)["energy_sources"][0]
    assert g["stat_energy_to"] is None and g["number_energy_price_export"] is None
    with pytest.raises(eu.Invalid):
        eu.build_prefs({"grid": {**base, "price": -1}}, PREFS, METERS)
    with pytest.raises(eu.Invalid):
        eu.build_prefs({"grid": {**base, "price": True}}, PREFS, METERS)


def test_build_prefs_rejects_bad_meters():
    for bad in ({"grid": {"import": "sensor.not_a_meter"}}, {"grid": {"import": "x; drop"}}, {"solar": ["sensor.pv", "sensor.pv"]},
                {"grid": {"import": "sensor.pv"}, "solar": ["sensor.pv"]}, {"devices": ["sensor.ac", "sensor.ac"]},
                {"solar": ["sensor.pv"] * 6}, {"battery": [{"out": "sensor.bat_out"}]}, "nope", {"grid": "x"}):
        with pytest.raises(eu.Invalid):
            eu.build_prefs(bad, PREFS, METERS)


def test_build_prefs_without_grid_keeps_existing_grid_and_view():
    new = eu.build_prefs({"solar": ["sensor.pv"]}, PREFS, METERS)
    assert new["energy_sources"][0]["stat_energy_from"] == "sensor.grid_in"
    v = eu.setup_view(PREFS)
    assert v["grid"]["import"] == "sensor.grid_in" and v["solar"] == ["sensor.pv"] and v["other_sources"] == 1
    assert v["battery"] == [{"out": "sensor.bat_out", "in": "sensor.bat_in"}] and v["devices"][0] == "sensor.fridge"


# ---------------------------------------------------------------- places (D-D3)
def test_presence_never_echoes_raw_states():
    names = {"Work", "School"}
    assert pu.presence("home", names) == ("home", None)
    assert pu.presence("not_home", names) == ("away", None)
    assert pu.presence("Work", names) == ("place", "Work")
    assert pu.presence("unavailable", names) == ("unknown", None)
    assert pu.presence("Some Other Zone", names) == ("away", None)


def test_coordinates_only_for_owner():
    z = {"id": "abc", "home": False, "name": "Work", "radius": 100, "people": 1, "latitude": 1.5, "longitude": 2.5, "editable": True}
    member = pu.place_view(z, owner=False)
    assert "latitude" not in member and "longitude" not in member and "id" not in member
    owner = pu.place_view(z, owner=True)
    assert owner["latitude"] == 1.5 and owner["editable"] is True
    home = pu.place_view({**z, "home": True, "name": "Default Name"}, owner=True)
    assert home["name"] is None and home["editable"] is False
    p = {"id": "p1", "name": "Asha", "state": "Work", "place_names": {"Work"}, "since": "t", "user_id": "u", "user_name": "asha",
         "trackers": [{"entity_id": "device_tracker.phone", "name": "Phone"}], "latitude": 1.0, "longitude": 2.0, "editable": True}
    m = pu.person_view(p, owner=False)
    assert m == {"name": "Asha", "where": "place", "place": "Work", "since": "t"}
    o = pu.person_view(p, owner=True)
    assert o["latitude"] == 1.0 and o["trackers"][0]["entity_id"] == "device_tracker.phone"


def test_clean_place():
    ok = pu.clean_place({"name": "  Work  place ", "latitude": "12.5", "longitude": 77.1234567, "radius": 150, "passive": True})
    assert ok == {"name": "Work place", "latitude": 12.5, "longitude": 77.123457, "radius": 150.0, "passive": True}
    assert pu.clean_place({"name": "Gym", "latitude": 0, "longitude": 0})["radius"] == 100.0
    for bad in ({"name": "Home", "latitude": 1, "longitude": 1}, {"name": "", "latitude": 1, "longitude": 1},
                {"name": "x" * 41, "latitude": 1, "longitude": 1}, {"name": "<b>", "latitude": 1, "longitude": 1},
                {"name": "A", "latitude": 91, "longitude": 1}, {"name": "A", "latitude": float("nan"), "longitude": 1},
                {"name": "A", "latitude": True, "longitude": 1}, {"name": "A", "latitude": 1, "longitude": 1, "radius": 5},
                {"name": "A", "latitude": 1, "longitude": 1, "passive": "yes"}, None):
        with pytest.raises(pu.Invalid):
            pu.clean_place(bad)


def test_count_at():
    ppl = [{"where": "home"}, {"where": "place", "place": "Gym"}, {"where": "away"}, {"where": "place", "place": "Gym"}]
    assert pu.count_at(ppl, True, None) == 1 and pu.count_at(ppl, False, "Gym") == 2 and pu.count_at(ppl, False, "Office") == 0


def test_clean_trackers_and_duplicate():
    have = {"device_tracker.a", "device_tracker.b"}
    assert pu.clean_trackers(["device_tracker.a", "device_tracker.a"], have) == ["device_tracker.a"]
    assert pu.clean_trackers(None, have) == []
    for bad in (["sensor.a"], ["device_tracker.zz"], "device_tracker.a", ["device_tracker.a"] * 11):
        with pytest.raises(pu.Invalid):
            pu.clean_trackers(bad, have)
    assert pu.duplicate("work", ["Work"]) and not pu.duplicate("Gym", ["Work", None])


# ---------------------------------------------------------------- calendar / to-do
def test_clean_event_timed_and_all_day():
    e = au.clean_event({"summary": " Dentist ", "start": "2026-12-20T10:00:00", "description": "", "location": "Clinic"})
    assert e == {"summary": "Dentist", "dtstart": "2026-12-20T10:00:00", "dtend": "2026-12-20T11:00:00", "location": "Clinic"}
    d = au.clean_event({"summary": "Trip", "start": "2026-12-20", "end": "2026-12-20", "all_day": True})
    assert d["dtstart"] == "2026-12-20" and d["dtend"] == "2026-12-21"
    for bad in ({"summary": "", "start": "2026-12-20T10:00"}, {"summary": "A", "start": "nope"},
                {"summary": "A", "start": "2026-12-20T10:00", "end": "2026-12-20T09:00"},
                {"summary": "A", "start": "2026-12-20T10:00+05:30", "end": "2026-12-20T11:00"},
                {"summary": "x" * 101, "start": "2026-12-20T10:00"}, {"summary": "A", "start": "2026-01-01", "end": "2028-01-01", "all_day": True},
                {"summary": "A", "start": "2026-12-20T10:00", "all_day": "yes"}, []):
        with pytest.raises(au.Invalid):
            au.clean_event(bad)


def test_clean_range():
    s, e = au.clean_range("2026-12-01T00:00:00", "2026-12-31T00:00:00")
    assert e - s == timedelta(days=30)
    for a, b in (("2026-12-01", "2026-12-01"), ("2026-01-01", "2026-06-01"), ("x", "y"), ("2026-12-01T00:00+00:00", "2026-12-02T00:00")):
        with pytest.raises(au.Invalid):
            au.clean_range(a, b)


def test_event_view_and_sort():
    rows = [au.event_view("calendar.a", {"summary": "Late", "start": datetime(2026, 12, 20, 18), "end": datetime(2026, 12, 20, 19), "uid": "1"}),
            au.event_view("calendar.b", {"summary": "Holiday", "start": date(2026, 12, 20), "end": date(2026, 12, 21), "uid": "2", "rrule": "FREQ=YEARLY"}),
            au.event_view("calendar.a", {"summary": "Early", "start": datetime(2026, 12, 20, 8), "end": datetime(2026, 12, 20, 9), "uid": "3"})]
    assert [r["summary"] for r in au.sort_events(rows)] == ["Holiday", "Early", "Late"]
    assert rows[1]["all_day"] and rows[1]["recurring"] and not rows[0]["all_day"]


def test_features_and_items():
    assert au.features(7, "calendar") == {"can_create": True, "can_update": True, "can_delete": True}
    assert au.features(None, "calendar")["can_create"] is False
    assert au.features(1 | 8, "todo") == {"can_create": True, "can_update": False, "can_delete": False, "can_move": True}
    assert au.item_view({"uid": "u", "summary": "Milk", "status": "completed"})["done"] is True
    assert au.item_view({"uid": "u", "summary": "Milk"})["done"] is False
    assert au.clean_item({"summary": " Milk "}, new=True) == {"summary": "Milk"}
    assert au.clean_item({"done": True}, new=False) == {"done": True}
    for bad, new in (({}, True), ({}, False), ({"done": "yes"}, False), ({"summary": ""}, True), ("x", True)):
        with pytest.raises(au.Invalid):
            au.clean_item(bad, new)


# ---------------------------------------------------------------- media (local only)
DIRS = {"local"}


def test_clean_path_local_only():
    assert mu.clean_path(None, DIRS) == (None, "")
    assert mu.clean_path("local", DIRS) == ("local", "")
    assert mu.clean_path("local/Music//a.mp3", DIRS) == ("local", "Music/a.mp3")
    for bad in ("frigate", "frigate/event/clips", "radio_browser", "tts/x", "local/../etc/passwd", "local/./x", "/local",
                "media-source://frigate/x", "media-source://media_source/local/x", "local\\x", "local/a\x00", 5, "x" * 2000):
        with pytest.raises(mu.Refused):
            mu.clean_path(bad, DIRS)


def test_children_from_other_sources_are_dropped():
    kids = [{"media_content_id": "media-source://media_source/local/Music", "title": "Music", "can_expand": True, "media_class": "directory"},
            {"media_content_id": "media-source://media_source/local/a.mp3", "title": "a.mp3", "can_play": True, "media_content_type": "audio/mpeg"},
            {"media_content_id": "media-source://frigate/event-search/clips", "title": "Frigate", "can_expand": True},
            {"media_content_id": "media-source://radio_browser", "title": "Radio Browser", "can_expand": True},
            {"media_content_id": "media-source://tts", "title": "Text-to-speech", "can_expand": True}]
    views = [v for k in kids if (v := mu.child_view(k))]
    assert [v["path"] for v in views] == ["local/Music", "local/a.mp3"]
    assert views[0]["kind"] == "folder" and views[1]["kind"] == "audio" and views[1]["can_play"]
    assert "Frigate" not in str(views) and "Radio" not in str(views)


def test_source_id_and_crumbs():
    assert mu.source_id("local", "") == "media-source://media_source/local"
    assert mu.source_id("local", "Music/a.mp3") == "media-source://media_source/local/Music/a.mp3"
    assert mu.crumbs("local", "Music/Live", single_dir=True) == [{"name": "Music", "path": "local/Music"},
                                                                  {"name": "Live", "path": "local/Music/Live"}]
    assert mu.crumbs("local", "", single_dir=False) == [{"name": "local", "path": "local"}]
    assert mu.kind("video", "video/mp4", False) == "video" and mu.kind("image", None, False) == "image"
