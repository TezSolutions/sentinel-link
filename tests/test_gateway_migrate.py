"""Moving a household off the old phone app: rewrite rules, presence swap, assign checks (TEZ-671 P4, plan 12.2)."""
import pathlib
import re
import sys

GW = pathlib.Path(__file__).parents[1] / "custom_components/sentinel_link/gateway"
sys.path.insert(0, str(GW))
import migrate as M  # noqa: E402


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


OLD_DEV = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
SVC = {"notify.mobile_app_old_pixel": "notify.sentinel_asha"}
DEV = {OLD_DEV: "notify.sentinel_asha"}
NEEDLES = [OLD_DEV, "notify.mobile_app_old_pixel", "device_tracker.old_pixel", "sensor.old_pixel_battery_level"]


def test_old_app_ids():
    for a in ("io.homeassistant.companion.android", "io.homeassistant.companion.android.minimal",
              "io.robbie.HomeAssistant", "io.robbie.HomeAssistant.dev"):
        assert M.is_old_app(a), a
    for a in ("in.tezsolutions.homesentinel", "solutions.tez.homesentinel.spike", None, 5, ""):
        assert not M.is_old_app(a), a


def test_target_names():
    assert M.target_service("asha", slug) == "sentinel_asha"
    assert M.target_service("Ravi K", slug) == "sentinel_ravi_k"
    assert M.target_service("link", slug) == "sentinel_link_person"      # never the cloud alert service


def test_rewrite_action_and_legacy_service_key():
    cfg = {"id": "a1", "alias": "Door", "triggers": [{"trigger": "state", "entity_id": "binary_sensor.door"}],
           "actions": [{"action": "notify.mobile_app_old_pixel", "data": {"message": "Door open"}},
                       {"service": "NOTIFY.mobile_app_old_pixel ", "data": {"message": "x"}},
                       {"action": "notify.mobile_app_other_phone", "data": {"message": "y"}},
                       {"action": "light.turn_on", "target": {"entity_id": "light.hall"}}]}
    new, moves = M.rewrite(cfg, SVC, DEV)
    assert new["actions"][0] == {"action": "notify.sentinel_asha", "data": {"message": "Door open"}}
    assert new["actions"][1]["service"] == "notify.sentinel_asha"       # key kept as written
    assert new["actions"][2]["action"] == "notify.mobile_app_other_phone"
    assert new["actions"][3] == cfg["actions"][3]
    assert len(moves) == 2
    assert cfg["actions"][0]["action"] == "notify.mobile_app_old_pixel"  # input not changed


def test_rewrite_device_action_nested():
    dev_action = {"device_id": OLD_DEV, "domain": "mobile_app", "type": "notify", "message": "Gate {{ x }}",
                  "title": "Gate", "data": {"tag": "gate"}, "alias": "tell Asha", "enabled": True,
                  "continue_on_error": True}
    cfg = {"sequence": [{"choose": [{"conditions": [], "sequence": [dev_action]}],
                         "default": [{"if": [], "then": [{"parallel": [dev_action]}]}]}]}
    new, moves = M.rewrite(cfg, SVC, DEV)
    want = {"alias": "tell Asha", "enabled": True, "continue_on_error": True, "action": "notify.sentinel_asha",
            "data": {"message": "Gate {{ x }}", "title": "Gate", "data": {"tag": "gate"}}}
    assert new["sequence"][0]["choose"][0]["sequence"][0] == want
    assert new["sequence"][0]["default"][0]["then"][0]["parallel"][0] == want
    assert [m["from"] for m in moves] == [f"device:{OLD_DEV}"] * 2


def test_device_action_of_another_device_or_type_untouched():
    for a in ({"device_id": "other", "domain": "mobile_app", "type": "notify", "message": "m"},
              {"device_id": OLD_DEV, "domain": "light", "type": "turn_on"}):
        new, moves = M.rewrite({"actions": [a]}, SVC, DEV)
        assert new == {"actions": [a]} and moves == []


def test_review_lists_what_cannot_move():
    cfg = {"triggers": [{"trigger": "state", "entity_id": "device_tracker.old_pixel", "to": "home"}],
           "conditions": [{"condition": "template", "value_template": "{{ states('sensor.old_pixel_battery_level') | int > 20 }}"}],
           "actions": [{"action": "notify.mobile_app_old_pixel", "data": {"message": "hi"}}]}
    (row,) = M.plan_items([("automation", "a2", "Arrive", cfg)], SVC, DEV, NEEDLES)
    assert row["moves"] == [{"from": "notify.mobile_app_old_pixel", "to": "notify.sentinel_asha"}]
    assert row["review"] == ["device_tracker.old_pixel", "sensor.old_pixel_battery_level"]


def test_review_catches_templated_service_and_device_trigger():
    cfg = {"triggers": [{"trigger": "device", "device_id": OLD_DEV, "domain": "device_tracker", "type": "enters"}],
           "actions": [{"action": "{{ 'notify.mobile_app_old_pixel' }}", "data": {"message": "x"}}]}
    (row,) = M.plan_items([("script", "s1", None, cfg)], SVC, DEV, NEEDLES)
    assert row["moves"] == []
    assert row["review"] == [OLD_DEV, "notify.mobile_app_old_pixel"]


def test_items_without_old_phone_are_skipped():
    cfg = {"actions": [{"action": "notify.sentinel_link", "data": {"message": "x"}}]}
    assert M.plan_items([("automation", "a3", None, cfg)], SVC, DEV, NEEDLES) == []


def test_unsafe_tags():
    assert M.has_unsafe_tags("- id: a\n  actions:\n    - action: notify.x\n      data: !secret door_msg\n")
    assert M.has_unsafe_tags("!include_dir_list automations/")
    assert M.has_unsafe_tags("x: !env_var FOO")
    assert not M.has_unsafe_tags("- alias: 'Say hi!'\n  description: secret door (not a tag)\n")


def test_swap_trackers():
    assert M.swap_trackers(["device_tracker.old_pixel", "device_tracker.router_asha"], ["device_tracker.old_pixel"],
                           ["device_tracker.asha_hs"]) == ["device_tracker.router_asha", "device_tracker.asha_hs"]
    assert M.swap_trackers(["device_tracker.asha_hs"], [], ["device_tracker.asha_hs"]) == ["device_tracker.asha_hs"]
    assert M.swap_trackers([], ["device_tracker.old_pixel"], []) == []


def test_assign_errors():
    olds = {OLD_DEV: {}}
    ppl = {"asha": {"name": "Asha"}, "ravi": {"name": "Ravi"}}
    phones = {"asha": [{"webhook_id": "w"}], "ravi": []}
    assert M.assign_errors({OLD_DEV: "asha"}, olds, ppl, phones) == []
    assert M.assign_errors({}, olds, ppl, phones)
    assert M.assign_errors(None, olds, ppl, phones)
    assert "not an old app phone" in M.assign_errors({"nope": "asha"}, olds, ppl, phones)[0]
    assert "no person" in M.assign_errors({OLD_DEV: "zed"}, olds, ppl, phones)[0]
    assert "Ravi has no Home Sentinel phone" in M.assign_errors({OLD_DEV: "ravi"}, olds, ppl, phones)[0]


class _Services:
    def __init__(self, have, broken=()):
        self.have, self.broken, self.calls = set(have), set(broken), []

    def has_service(self, domain, svc):
        return domain == "notify" and svc in self.have

    async def async_call(self, domain, svc, data, blocking=False):
        self.calls.append((domain, svc, data))
        if svc in self.broken:
            raise RuntimeError("phone gone")


class _Hass:
    def __init__(self, services):
        self.services = services


def test_person_target_sends_to_each_phone_service(monkeypatch):
    """T12 run 1 found the target calling notify.mobile_app, which HA 2026.12 doesn't have."""
    import asyncio
    import types
    import pytest

    class HomeAssistantError(Exception):
        pass
    ha = types.ModuleType("homeassistant")
    ha.__path__ = []
    exc = types.ModuleType("homeassistant.exceptions")
    exc.HomeAssistantError = HomeAssistantError
    util = types.ModuleType("homeassistant.util")
    util.slugify = slug
    ha.exceptions, ha.util = exc, util
    monkeypatch.setitem(sys.modules, "homeassistant", ha)
    monkeypatch.setitem(sys.modules, "homeassistant.exceptions", exc)
    monkeypatch.setitem(sys.modules, "homeassistant.util", util)

    assert M.phone_service("Asha's Pixel 9") == "mobile_app_asha_s_pixel_9"
    data = {"message": "Door open", "data": {"channel": "security"}}

    s = _Services({"mobile_app_a", "mobile_app_b"})
    assert asyncio.run(M.send_to_phones(_Hass(s), ["mobile_app_a", "mobile_app_b"], data)) == []
    assert [c[1] for c in s.calls] == ["mobile_app_a", "mobile_app_b"]
    assert all(c[0] == "notify" and c[2] == data and "target" not in c[2] for c in s.calls)

    s = _Services({"mobile_app_a", "mobile_app_b"}, broken={"mobile_app_a"})
    assert asyncio.run(M.send_to_phones(_Hass(s), ["mobile_app_a", "mobile_app_b"], data)) == ["mobile_app_a"]
    assert [c[1] for c in s.calls] == ["mobile_app_a", "mobile_app_b"]       # one dead phone doesn't stop the other

    s = _Services({"mobile_app_b"}, broken={"mobile_app_b"})
    with pytest.raises(HomeAssistantError):
        asyncio.run(M.send_to_phones(_Hass(s), ["mobile_app_a", "mobile_app_b"], data))
    assert [c[1] for c in s.calls] == ["mobile_app_b"]                        # a missing service is never called


def test_targets_hook_runs_in_the_event_loop(monkeypatch):
    """Step 10 lab: after a hub restart the STARTED listener was a plain function, so HA ran it in a worker thread and
    async_register raised there. Person targets were never made and never followed person changes."""
    import enum
    import types

    def callback(f):
        f._hass_callback = True
        return f

    class CoreState(enum.Enum):
        not_running = "NOT_RUNNING"
        running = "RUNNING"
    core = types.ModuleType("homeassistant.core")
    core.CoreState, core.callback = CoreState, callback
    const = types.ModuleType("homeassistant.const")
    const.EVENT_HOMEASSISTANT_STARTED = "homeassistant_started"
    ha = types.ModuleType("homeassistant")
    ha.__path__ = []
    ha.core, ha.const = core, const
    monkeypatch.setitem(sys.modules, "homeassistant", ha)
    monkeypatch.setitem(sys.modules, "homeassistant.core", core)
    monkeypatch.setitem(sys.modules, "homeassistant.const", const)

    got = []

    class Bus:
        def async_listen_once(self, event, fn):
            got.append((event, fn))
            return lambda: None

    hass = types.SimpleNamespace(state=CoreState.not_running, bus=Bus(), data={},
                                 config=types.SimpleNamespace(components=set()))
    M.start_targets(hass, None)
    assert [e for e, _ in got] == ["homeassistant_started"]
    assert getattr(got[0][1], "_hass_callback", False), "the STARTED hook must be a @callback"


def test_phone_is_linked_only_to_its_own_person():
    ppl = {"asha": {"user_id": "u1", "device_trackers": ["device_tracker.asha_phone"]},
           "ravi": {"user_id": "u2", "device_trackers": []},
           "cook": {"user_id": None, "device_trackers": ["device_tracker.spare"]}}
    assert M.is_linked(ppl, "u1", ["device_tracker.asha_phone"])
    assert not M.is_linked(ppl, "u2", ["device_tracker.asha_phone"])     # someone else's phone
    assert not M.is_linked(ppl, "u2", ["device_tracker.ravi_phone"])     # not linked yet
    assert not M.is_linked(ppl, "u1", [])
    assert not M.is_linked(ppl, None, ["device_tracker.spare"])          # a person without a hub user
    assert not M.is_linked({}, "u1", ["device_tracker.asha_phone"])
