"""What a phone may send to its own webhook, and buttons on alerts (TEZ-1071)."""
import json
import pathlib
import re
import sys
import time

import pytest

GW = pathlib.Path(__file__).parents[1] / "custom_components/sentinel_link/gateway"
sys.path.insert(0, str(GW))
import audit  # noqa: E402
import phone_rules as R  # noqa: E402

ROLES = ("owner", "adult", "child", "guest", "support", "agent")
ALERT = {"message": "Someone is at the gate", "title": "Gate", "push_token": "t", "data": {
    "tag": "gate", "action_data": {"door": "front", "n": 1.5}, "actions": [
        {"action": "OPEN", "title": "Open"}, {"action": "ANSWER", "title": "Answer", "behavior": "textInput"}, {"action": "URI", "title": "See", "uri": "/x"}]}}
PRESS = {"action": "OPEN", "tag": "gate", "message": "Someone is at the gate", "title": "Gate", "action_data": {"n": 1.5, "door": "front"}}


NOW = time.time()       # one send time for all lists, so that two of them can be compared


def sent_list(*alerts, now=NOW):
    out = []
    for a in alerts:
        R.remember(out, a, now)
    return out


SENT = sent_list(ALERT)


def ev(data, kind=R.ACTION_EVENT):
    return {"event_type": kind, "event_data": data}


def test_role_names_match_the_policy():
    src = (GW / "policy.py").read_text()
    for name in ("OWNER", "ADULT", "CHILD"):
        assert re.search(rf'\b{getattr(R, name)}\b', src), name


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("typ", ["call_service", "render_template", "conversation_process", "stream_camera", "get_zones", "scan_tag",
                                 "enable_encryption", "encrypted", "a_type_of_next_year", "", "GET_CONFIG", None, 1, ["get_config"], {"a": 1}])
def test_other_types_are_refused_for_every_role(role, typ):
    assert R.check(typ, {"x": 1}, role, SENT) == (None, "type")


@pytest.mark.parametrize("role", ("owner", "adult", "child", "guest"))
@pytest.mark.parametrize("typ", ["get_config", "update_registration"])
def test_the_apps_types_pass_unchanged(role, typ):
    for data in (None, {"a": 1}, [{"a": 1}]):
        assert R.check(typ, data, role, []) == (data, None)


def test_home_and_away_is_not_for_guests():
    d = {"location_name": "home"}
    assert [r for r in ROLES if R.check("update_location", d, r, [])[1] is None] == ["owner", "adult", "child"]


@pytest.mark.parametrize("data", [None, [], "x", {}, ev({}, "my_event"), ev({}, None), ev({}, ["x"]), ev({}, "mobile_app_notification_action ")])
def test_other_events_are_refused(data):
    assert R.check("fire_event", data, "owner", SENT) == (None, "event")


def test_push_test_answer_keeps_three_text_fields():
    out, why = R.check("fire_event", ev({"probe": "p" * 99, "rx_ms": "1", "via": {"x": 1}, "entity_id": "lock.x"}, R.ACK_EVENT), "child", [])
    assert why is None and out["event_data"] == {"probe": "p" * 64, "rx_ms": "1"}
    assert R.check("fire_event", {"event_type": R.ACK_EVENT}, "child", [])[0]["event_data"] == {}


def test_a_real_button_passes_and_extra_fields_do_not():
    out, why = R.check("fire_event", ev({**PRESS, "entity_id": "lock.x"}), "child", SENT)
    assert why is None and out == ev(PRESS)


@pytest.mark.parametrize("change", [{"action": "UNLOCK"}, {"action": "URI"}, {"tag": "other"}, {"tag": None}, {"message": "x"}, {"title": None},
                                    {"action_data": {"door": "back"}}, {"action_data": None}, {"reply_text": "x"}, {"reply_text": ""}, {"action": None},
                                    {"action": ["OPEN"]}, {"tag": 1}, {"action_data": []}, {"message": None}])
def test_a_made_up_button_is_refused(change):
    assert R.check("fire_event", ev({**PRESS, **change}), "child", SENT) == (None, "button")


def test_no_alert_no_button():
    assert R.check("fire_event", ev(PRESS), "owner", []) == (None, "button")
    assert R.check("fire_event", ev("x"), "owner", SENT) == (None, "button")


def test_a_typed_answer():
    out, _ = R.check("fire_event", ev({**PRESS, "action": "ANSWER", "reply_text": "r" * 900}), "child", SENT)
    assert out["event_data"]["reply_text"] == "r" * 500
    assert R.check("fire_event", ev({**PRESS, "action": "ANSWER"}), "child", SENT)[1] is None      # sent without a text
    plain = sent_list({"message": "m", "data": {"actions": [{"action": "REPLY", "title": "R"}]}})
    assert R.check("fire_event", ev({"action": "REPLY", "message": "m", "reply_text": "x"}), "child", plain)[1] is None


def test_the_app_leaves_out_what_is_blank_and_cuts_what_is_long():
    """As Alerts.classify and Alerts.actionEvent in the app."""
    sent = sent_list({"message": "m", "title": " ", "data": {"tag": "", "actions": [{"action": "K" * 70, "title": "x"}]}})
    assert R.check("fire_event", ev({"action": "K" * 64, "message": "m"}), "child", sent)[1] is None
    sent = sent_list({"message": "m", "data": {"tag": 5, "actions": [{"action": "\U0001f512" * 40, "title": "x"}]}})
    assert R.check("fire_event", ev({"action": "\U0001f512" * 32, "message": "m", "tag": "5"}), "child", sent)[1] is None


@pytest.mark.parametrize("alert", [None, "x", {}, {"message": "m"}, {"message": "m", "data": None}, {"message": "m", "data": {"actions": "x"}},
                                   {"message": "m", "data": {"actions": [None, {}, {"action": " "}, {"action": "URI", "uri": "/x"}]}}])
def test_alerts_without_buttons(alert):
    assert R.alert_buttons(alert) == [] and sent_list(alert) == [] and sent_list(ALERT, alert) == SENT


def test_a_button_works_for_a_day():
    sent = sent_list(ALERT, now=1000)
    press = lambda now: R.button_event(PRESS, sent, now) is not None  # noqa: E731
    assert press(1001) and press(1000 + R.BUTTON_SECS - 1) and not press(1000 + R.BUTTON_SECS)
    assert R.remember(sent, {"message": "other"}, 1000 + R.BUTTON_SECS) and sent == []


def test_a_withdrawn_or_replaced_alert_takes_its_buttons_along():
    other = {"message": "m", "data": {"tag": "other", "actions": [{"action": "OPEN"}]}}
    for later in ({"message": "clear_notification", "data": {"tag": "gate"}}, {"message": "Gate closed", "data": {"tag": "gate"}},
                  {"message": "clear_notification", "data": {"tag": "gate", "actions": [{"action": "OPEN"}]}}):
        sent = sent_list(ALERT, other)
        assert R.remember(sent, later) and sent == sent_list(other)
        assert R.check("fire_event", ev(PRESS), "child", sent) == (None, "button")
    for unrelated in ({"message": "clear_notification"}, {"message": "Gate closed"}, {"message": "x", "data": {"tag": "x"}}):
        sent = sent_list(ALERT, other)
        assert not R.remember(sent, unrelated) and len(sent) == 2
    sent = sent_list(ALERT, {**ALERT, "message": "Someone is at the back gate"})
    assert len(sent) == 1 and R.check("fire_event", ev(PRESS), "child", sent)[1] == "button"


def test_only_digests_are_kept_and_only_the_last_alerts():
    sent = []
    for i in range(R.MAX_ALERTS + 5):
        R.remember(sent, {"message": f"m{i}", "data": {"actions": [{"action": "OPEN", "title": "x"}]}})
    assert len(sent) == R.MAX_ALERTS and "OPEN" not in json.dumps(sent)
    assert R.check("fire_event", ev({"action": "OPEN", "message": "m4"}), "child", sent)[1] == "button"
    assert R.check("fire_event", ev({"action": "OPEN", "message": "m5"}), "child", sent)[1] is None
    again = sent[0]["b"]
    R.remember(sent, {"message": "m5", "data": {"actions": [{"action": "OPEN", "title": "x"}]}})    # the same alert on the other channel
    assert len(sent) == R.MAX_ALERTS and sent[-1]["b"] == again
    assert "gate" not in json.dumps(SENT) and set(SENT[0]) == {"t", "tag", "b"}
    assert len(R.alert_buttons({"message": "m", "data": {"actions": [{"action": f"a{i}"} for i in range(50)]}})) == R.MAX_BUTTONS


BATTERY = {"type": "sensor", "unique_id": "battery_level", "name": "Battery level", "state": 80, "device_class": "battery",
           "unit_of_measurement": "%", "state_class": "measurement"}


def test_the_apps_sensors_pass_with_their_own_type_and_class():
    """As SensorCatalog in the app."""
    assert R.check("register_sensor", BATTERY, "guest", []) == (BATTERY, None)
    for typ, uid, state in (("sensor", "battery_state", "not_charging"), ("binary_sensor", "charging", True), ("sensor", "network_type", "wifi"),
                            ("sensor", "app_version", "1.4.0")):
        out, why = R.check("register_sensor", {"type": typ, "unique_id": uid, "name": uid, "state": state}, "guest", [])
        assert why is None and (out["type"], out["unique_id"], out["state"]) == (typ, uid, state)
    ups = [{"type": "sensor", "unique_id": "battery_level", "state": 5}, {"type": "binary_sensor", "unique_id": "charging", "state": False}]
    assert R.check("update_sensor_states", ups, "guest", []) == (ups, None)


def test_a_sensor_carries_nothing_else():
    odd = {**BATTERY, "name": "Smoke", "device_class": "smoke", "icon": "mdi:fire", "disabled": True,
           "attributes": {"entity_picture": "https://example.invalid/x.png", "blob": "x" * 1000}}
    assert R.check("register_sensor", odd, "child", []) == (BATTERY, None)
    assert R.check("update_sensor_states", [odd], "child", [])[0] == [{"type": "sensor", "unique_id": "battery_level", "state": 80}]


@pytest.mark.parametrize("change", [{"type": "binary_sensor"}, {"unique_id": "smoke"}, {"unique_id": None}, {"type": ["sensor"]}, {"unique_id": {}}])
def test_other_sensors_are_refused(change):
    assert R.check("register_sensor", {**BATTERY, **change}, "owner", []) == (None, "sensor")
    assert R.check("update_sensor_states", [BATTERY, {**BATTERY, **change}], "owner", []) == (None, "sensor")


@pytest.mark.parametrize("data", [None, "x", {}, [None], [BATTERY] * 65])
def test_malformed_sensor_messages_are_refused(data):
    assert R.check("register_sensor", data, "owner", []) == (None, "sensor") == R.check("update_sensor_states", data, "owner", [])


@pytest.mark.parametrize("uid,typ,state", [("battery_level", "sensor", v) for v in (101, -1, True, "80", 80.5, None, [1])] + [
    ("battery_state", "sensor", "on fire"), ("network_type", "sensor", {"a": 1}), ("charging", "binary_sensor", 1), ("app_version", "sensor", "x" * 65)])
def test_a_wrong_value_becomes_no_value(uid, typ, state):
    out, why = R.check("update_sensor_states", [{"type": typ, "unique_id": uid, "state": state}], "owner", [])
    assert why is None and out == [{"type": typ, "unique_id": uid, "state": None}]


def test_depth():
    v = 1
    for _ in range(R.MAX_DEPTH):
        v = [v]
    assert R.shallow(v) and not R.shallow({"a": v}) and R.shallow({"type": "get_config"})


def test_names_as_the_hub_reads_them():
    assert [R.as_text(v) for v in (2024, True, 1.5, "x", None)] == ["2024", "True", "1.5", "x", None] and R.as_text(["x"]) == ["x"]


def test_free_name():
    slug = lambda s: re.sub(r"[^a-z0-9]+", "_", f"mobile_app_{s}".lower()).strip("_")  # noqa: E731
    assert R.free_name("Asha's phone", {"mobile_app_pixel_8"}, slug) == "Asha's phone"
    assert R.free_name("PIXEL-8", {"mobile_app_pixel_8"}, slug) == "PIXEL-8 (2)"
    assert R.free_name("Pixel 8", {"mobile_app_pixel_8", "mobile_app_pixel_8_2"}, slug) == "Pixel 8 (3)"
    # a phone from before the update may still have the bare service
    assert R.free_name("", {"mobile_app"}, slug) == "Phone" and R.free_name(" ", {"mobile_app_phone"}, slug) == "Phone (2)"
    assert R.free_name("\U0001f451", {"mobile_app"}, slug) == "\U0001f451 Phone"


def test_a_long_name_is_cut():
    def slug(n):
        return ("mobile_app_" + re.sub(r"[^a-z0-9]+", "_", n.lower()).strip("_")).strip("_")
    assert R.free_name("a" * 240_000, set(), slug) == "a" * R.MAX_NAME
    assert R.free_name("a" * 240_000, {"mobile_app_" + "a" * R.MAX_NAME}, slug) == "a" * R.MAX_NAME + " (2)"
    assert R.free_name("a" * R.MAX_NAME, set(), slug) == "a" * R.MAX_NAME


def test_a_name_stays_with_the_person_who_had_it():
    held = {}
    assert R.hold(held, "mobile_app_pixel", "asha") and not R.hold(held, "mobile_app_pixel", "asha")
    assert not R.hold(held, "mobile_app_pixel", "ravi") and held == {"mobile_app_pixel": "asha"}
    assert R.held_by_other(held, "ravi") == {"mobile_app_pixel"} and R.held_by_other(held, "asha") == set()


def test_nobody_can_push_out_the_names_of_somebody_else():
    held = {}
    R.hold(held, "hers", "asha")
    for i in range(3 * R.MAX_HELD):
        R.hold(held, f"n{i}", "ravi")
        R.hold(held, "his phone now", "ravi")           # seen again and again, so it is not the oldest
    assert held["hers"] == "asha" and held["his phone now"] == "ravi"
    assert len(held) == 1 + R.MAX_HELD and "n0" not in held and f"n{3 * R.MAX_HELD - 1}" in held


def test_ids_are_kept_as_digests():
    assert len(R.id_key("x" * 200_000)) == 32 and R.id_key("a") != R.id_key("b")
    assert R.id_key("a\ud800") and R.id_key(None)          # a broken one must not raise: the hub refuses it a moment later


def test_a_broken_character_does_not_lose_audit_rows(tmp_path):
    log = audit.AuditLog(str(tmp_path / "a.jsonl"))
    row = lambda reason: audit.row(actor_id="u", actor="Ravi é", role="child", kind="deny", command="c", result="r", detail={"reason": reason})  # noqa: E731
    log.write([row("type:first"), row("type:\ud800"), row("type:\\\ud800 x"), row("type:last")])
    assert [r["detail"]["reason"] for r in log.read()] == ["type:last", "type:\\\ud800 x", "type:\ud800", "type:first"]
    assert log.read()[0]["actor"] == "Ravi é"
