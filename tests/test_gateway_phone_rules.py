"""What a phone may send to its own webhook, and buttons on alerts (TEZ-1071)."""
import json
import pathlib
import re
import sys

import pytest

GW = pathlib.Path(__file__).parents[1] / "custom_components/sentinel_link/gateway"
sys.path.insert(0, str(GW))
import phone_rules as R  # noqa: E402

ROLES = ("owner", "adult", "child", "guest", "support", "agent")
ALERT = {"message": "Someone is at the gate", "title": "Gate", "push_token": "t", "data": {
    "tag": "gate", "action_data": {"door": "front", "n": 1.5}, "actions": [
        {"action": "OPEN", "title": "Open"}, {"action": "ANSWER", "title": "Answer", "behavior": "textInput"}, {"action": "URI", "title": "See", "uri": "/x"}]}}
PRESS = {"action": "OPEN", "tag": "gate", "message": "Someone is at the gate", "title": "Gate", "action_data": {"n": 1.5, "door": "front"}}
SENT = [R.alert_buttons(ALERT)]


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
@pytest.mark.parametrize("typ", ["get_config", "update_registration", "register_sensor", "update_sensor_states"])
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
    plain = R.alert_buttons({"message": "m", "data": {"actions": [{"action": "REPLY", "title": "R"}]}})
    assert R.check("fire_event", ev({"action": "REPLY", "message": "m", "reply_text": "x"}), "child", [plain])[1] is None


def test_the_app_leaves_out_what_is_blank_and_cuts_what_is_long():
    """As Alerts.classify and Alerts.actionEvent in the app."""
    sent = [R.alert_buttons({"message": "m", "title": " ", "data": {"tag": "", "actions": [{"action": "K" * 70, "title": "x"}]}})]
    assert R.check("fire_event", ev({"action": "K" * 64, "message": "m"}), "child", sent)[1] is None
    sent = [R.alert_buttons({"message": "m", "data": {"tag": 5, "actions": [{"action": "\U0001f512" * 40, "title": "x"}]}})]
    assert R.check("fire_event", ev({"action": "\U0001f512" * 32, "message": "m", "tag": "5"}), "child", sent)[1] is None


@pytest.mark.parametrize("alert", [None, "x", {}, {"message": "m"}, {"message": "m", "data": None}, {"message": "m", "data": {"actions": "x"}},
                                   {"message": "m", "data": {"actions": [None, {}, {"action": " "}, {"action": "URI", "uri": "/x"}]}}])
def test_alerts_without_buttons(alert):
    assert R.alert_buttons(alert) == []


def test_only_digests_are_kept_and_only_the_last_alerts():
    sent = []
    for i in range(R.MAX_ALERTS + 5):
        R.remember(sent, R.alert_buttons({"message": f"m{i}", "data": {"actions": [{"action": "OPEN", "title": "x"}]}}))
    assert len(sent) == R.MAX_ALERTS and "OPEN" not in json.dumps(sent)
    assert R.check("fire_event", ev({"action": "OPEN", "message": "m4"}), "child", sent)[1] == "button"
    assert R.check("fire_event", ev({"action": "OPEN", "message": "m5"}), "child", sent)[1] is None
    again = list(sent[0])
    R.remember(sent, again)             # the same alert on the other channel
    assert len(sent) == R.MAX_ALERTS and sent[-1] == again
    assert len(R.alert_buttons({"message": "m", "data": {"actions": [{"action": f"a{i}"} for i in range(50)]}})) == R.MAX_BUTTONS


def test_free_name():
    slug = lambda s: re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")  # noqa: E731
    assert R.free_name("Asha's phone", {"pixel_8"}, slug) == "Asha's phone"
    assert R.free_name("PIXEL-8", {"pixel_8"}, slug) == "PIXEL-8 (2)"
    assert R.free_name("Pixel 8", {"pixel_8", "pixel_8_2"}, slug) == "Pixel 8 (3)"
