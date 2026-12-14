"""Unit tests for hub_mgmt/activity_util.py (key mapping, plumbing filtering, actors, cursor paging)."""
import importlib.util, json, pathlib, sys

HM = pathlib.Path(__file__).resolve().parents[1] / "custom_components" / "hub_mgmt"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


au = _load("activity_util_t", HM / "activity_util.py")
eu = _load("ent_util_t2", HM / "ent_util.py")

INFO = {
    "light.kitchen": {"name": "Kitchen light", "area": "Kitchen", "device_id": "dev1", "device_name": "Kitchen bulb", "device_class": None, "platform": "mqtt"},
    "switch.pump": {"name": "Pump", "area": None, "device_id": None, "device_name": None, "device_class": None, "platform": "template"},
    "binary_sensor.front_door": {"name": "Front door", "area": "Hall", "device_id": "dev2", "device_name": "Door sensor", "device_class": "door", "platform": "zha"},
    "binary_sensor.hall_motion": {"name": "Hall motion", "area": "Hall", "device_id": "dev3", "device_name": "PIR", "device_class": "motion", "platform": "zha"},
    "lock.front": {"name": "Front lock", "area": "Hall", "device_id": "dev4", "device_name": "Lock", "device_class": None, "platform": "zwave_js"},
    "scene.movie": {"name": "Movie time", "area": None, "device_id": None, "device_name": None, "device_class": None, "platform": "homeassistant"},
    "automation.night": {"name": "Night mode", "area": None, "device_id": None, "device_name": None, "device_class": None, "platform": "automation"},
    "climate.bedroom": {"name": "Bedroom AC", "area": "Bedroom", "device_id": "dev5", "device_name": "AC", "device_class": None, "platform": "tuya"},
    "button.hub_mgmt_restart": {"name": "Restart", "platform": "hub_mgmt"},
}
USERS = {"u1": {"type": "person", "id": "u1", "name": "Asha"}}
info = INFO.get
user = USERS.get


def m(row):
    return au.map_row(row, info, user)


def test_state_keys_are_keys_not_english():
    cases = [
        ({"entity_id": "light.kitchen", "state": "on"}, ("light", "turned_on", {})),
        ({"entity_id": "light.kitchen", "state": "off"}, ("light", "turned_off", {})),
        ({"entity_id": "switch.pump", "state": "on"}, ("switch", "turned_on", {})),
        ({"entity_id": "binary_sensor.front_door", "state": "on"}, ("door_window", "opened", {})),
        ({"entity_id": "binary_sensor.front_door", "state": "off"}, ("door_window", "closed", {})),
        ({"entity_id": "binary_sensor.hall_motion", "state": "on"}, ("motion", "motion_detected", {})),
        ({"entity_id": "binary_sensor.hall_motion", "state": "off"}, ("motion", "motion_clear", {})),
        ({"entity_id": "lock.front", "state": "locked"}, ("lock", "locked", {})),
        ({"entity_id": "lock.front", "state": "unlocked"}, ("lock", "unlocked", {})),
        ({"entity_id": "lock.front", "state": "jammed"}, ("lock", "changed_to", {"value": "jammed"})),
        ({"entity_id": "scene.movie", "state": "2026-12-14T10:00:00+00:00"}, ("scene", "scene_activated", {})),
        ({"entity_id": "climate.bedroom", "state": "cool"}, ("other", "changed_to", {"value": "cool"})),
        ({"entity_id": "light.kitchen", "state": "unavailable"}, ("light", "unavailable", {})),
    ]
    for row, (kind, key, args) in cases:
        it = m({**row, "when": 1000.5})
        assert it is not None, row
        assert (it["kind"], it["key"], it["args"]) == (kind, key, args), (row, it)
        assert it["ts"].startswith("1970-01-01T00:16:40.500")


def test_unknown_state_is_dropped():
    assert m({"entity_id": "light.kitchen", "state": "unknown", "when": 1}) is None


def test_hub_start_stop_never_says_the_product_name():
    for msg, key in (("started", "hub_started"), ("stopped", "hub_stopped")):
        it = m({"domain": "homeassistant", "name": "Home Assistant", "message": msg, "icon": "mdi:home-assistant", "when": 5})
        assert it["kind"] == "hub" and it["key"] == key
        blob = json.dumps(it).lower()
        assert "home assistant" not in blob and "home-assistant" not in blob and "hass" not in blob


def test_plumbing_domains_and_hidden_entities_are_dropped():
    for eid in ("update.core", "sun.sun", "zone.home", "persistent_notification.x", "person.asha", "device_tracker.phone",
                "sensor.sentinel_link_status", "button.hub_mgmt_restart"):
        platform = "sentinel_link" if "sentinel_link" in eid else None
        r = au.map_row({"entity_id": eid, "state": "on", "when": 1}, lambda e: INFO.get(e) or ({"platform": platform} if platform else None), user)
        assert r is None, eid
    for dom in ("hub_mgmt", "sentinel_link", "update", "persistent_notification", "sun", "zone"):
        assert dom in au.PLUMBING_DOMAINS
        assert m({"domain": dom, "name": "x", "message": "y", "when": 1}) is None


def test_hidden_domains_match_the_entity_pages():
    assert au.HIDDEN_ENTITY_DOMAINS == eu.HARD_DENY_DOMAINS


def test_free_text_logbook_entries_are_dropped():
    assert m({"domain": "mobile_app", "name": "Phone", "message": "sent a notification", "when": 1}) is None
    assert m({"domain": None, "name": "x", "message": "custom text", "entity_id": None, "when": 1}) is None


def test_rule_ran_and_actor_from_context():
    it = m({"domain": "automation", "entity_id": "automation.night", "name": "Night mode", "message": "triggered by time", "source": "time", "when": 3})
    assert it["kind"] == "rule" and it["key"] == "rule_ran" and it["subject"]["type"] == "automation" and it["args"] == {}
    assert "triggered" not in json.dumps(it)
    # light turned on by an automation
    it = m({"entity_id": "light.kitchen", "state": "on", "when": 4, "context_event_type": "automation_triggered", "context_domain": "automation",
            "context_entity_id": "automation.night", "context_name": "Night mode", "context_message": "triggered by time"})
    assert it["actor"] == {"type": "rule", "id": "automation.night", "name": "Night mode"}
    # by a person
    it = m({"entity_id": "light.kitchen", "state": "on", "when": 4, "context_user_id": "u1"})
    assert it["actor"] == {"type": "person", "id": "u1", "name": "Asha"}
    # by a scene
    it = m({"entity_id": "light.kitchen", "state": "on", "when": 4, "context_entity_id": "scene.movie", "context_state": "x"})
    assert it["actor"]["type"] == "scene" and it["actor"]["name"] == "Movie time"
    # by another device (motion sensor turned the light on)
    it = m({"entity_id": "light.kitchen", "state": "on", "when": 4, "context_entity_id": "binary_sensor.hall_motion", "context_state": "on"})
    assert it["actor"] == {"type": "device", "id": "dev3", "name": "PIR"}
    # no context: the device itself
    it = m({"entity_id": "binary_sensor.front_door", "state": "on", "when": 4})
    assert it["actor"] == {"type": "device", "id": "dev2", "name": "Door sensor"}
    # unknown / system user: the hub
    it = m({"entity_id": "light.kitchen", "state": "on", "when": 4, "context_user_id": "system"})
    assert it["actor"]["type"] == "hub"
    # subject carries name and area from the registries
    assert it["subject"] == {"type": "entity", "id": "light.kitchen", "name": "Kitchen light", "area": "Kitchen", "device_id": "dev1"}


def test_sign_in_item():
    it = au.sign_in_item({"ts": 10.0, "kind": "signin", "outcome": "wrong_password", "user_id": "u1", "name": "Asha", "door": "portal", "ip": "10.0.0.9"})
    assert it["kind"] == "sign_in" and it["key"] == "sign_in_failed" and it["args"]["address"] == "10.0.0.9"
    it = au.sign_in_item({"ts": 10.0, "kind": "signin", "outcome": "success", "user_id": "u1", "name": "Asha", "door": "hub"})
    assert it["key"] == "signed_in" and it["actor"]["type"] == "person"


def test_kind_and_user_filters():
    it = m({"entity_id": "light.kitchen", "state": "on", "when": 4, "context_user_id": "u1"})
    assert au.keep(it, {"light"}, None) and not au.keep(it, {"lock"}, None)
    assert au.keep(it, None, "u1") and not au.keep(it, None, "u2")


def _items(n, t0=100.0):
    return [m({"entity_id": "light.kitchen", "state": "on" if i % 2 else "off", "when": t0 + i}) for i in range(n)]


def test_cursor_round_trip_and_rejects_garbage():
    c = {"n": [5.5, ["abc"]], "o": [1.0, []]}
    s = au.encode_cursor(c)
    assert isinstance(s, str) and s.startswith("a1.")
    assert au.decode_cursor(s) == c
    assert au.decode_cursor(None) is None and au.decode_cursor("") is None
    import base64
    for bad in ("x", "a1.!!!", "a1." + base64.urlsafe_b64encode(b'{"n": "x"}').decode(), "a1." + base64.urlsafe_b64encode(b"[1]").decode(),
                "a1." + base64.urlsafe_b64encode(b'{"o": [1, "notalist"]}').decode()):
        try:
            au.decode_cursor(bad)
            raise AssertionError(bad)
        except ValueError:
            pass


def test_paging_older_and_newer_without_gaps_or_repeats():
    items = _items(25)
    p1, c1, more = au.page(items, None, "older", 10)
    assert more and [i["_t"] for i in p1] == [124.0 - k for k in range(10)]
    p2, c2, more = au.page(items, au.decode_cursor(au.encode_cursor(c1)), "older", 10)
    assert more and p2[0]["_t"] == 114.0 and p2[-1]["_t"] == 105.0
    p3, c3, more = au.page(items, c2, "older", 10)
    assert not more and len(p3) == 5
    seen = [i["_t"] for i in p1 + p2 + p3]
    assert len(seen) == len(set(seen)) == 25
    assert c3["n"] == c1["n"]                       # the newest bound survives "Load earlier"
    # 12 new items arrive; poll with limit 5 -> oldest new ones first, more=True, then the rest
    new = _items(12, t0=200.0)
    allitems = items + new
    q1, d1, more = au.page(allitems, c3, "newer", 5)
    assert more and [i["_t"] for i in q1] == [204.0, 203.0, 202.0, 201.0, 200.0]
    assert d1["o"] == c3["o"]                       # the oldest bound survives polling
    q2, d2, more = au.page(allitems, d1, "newer", 5)
    q3, d3, more3 = au.page(allitems, d2, "newer", 5)
    got = sorted(i["_t"] for i in q1 + q2 + q3)
    assert got == [200.0 + k for k in range(12)] and not more3
    q4, d4, more4 = au.page(allitems, d3, "newer", 5)
    assert q4 == [] and not more4 and d4["n"] == d3["n"]


def test_paging_ties_on_the_same_timestamp():
    same = [m({"entity_id": e, "state": "on", "when": 50.0}) for e in ("light.kitchen", "switch.pump", "lock.front")]
    same[2] = m({"entity_id": "lock.front", "state": "locked", "when": 50.0})
    p1, c1, more = au.page(same, None, "older", 2)
    p2, c2, _ = au.page(same, c1, "older", 2)
    ids = [au.item_id(i) for i in p1 + p2]
    assert len(ids) == 3 and len(set(ids)) == 3


def test_finish_strips_internal_fields():
    out = au.finish(_items(2))
    assert all("_t" not in i for i in out)
    assert set(out[0]) == {"ts", "kind", "key", "args", "subject", "actor"}
