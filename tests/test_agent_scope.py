"""Sentinel Agent scope: speaker role ∩ role agent ∩ Access list (TEZ-672 plan rev 1 sections 3.3, 4.2; TEZ-675 step 2).
Pure Python, no HA."""
import pathlib
import sys

import pytest

GW = pathlib.Path(__file__).parents[1] / "custom_components/sentinel_link/gateway"
sys.path.insert(0, str(GW))
import agent_scope as S  # noqa: E402
import policy as P  # noqa: E402


def M(role, **kw):
    return P.Member(role, **{k: frozenset(v) if v is not None else None for k, v in kw.items()})


T = S.Target
KITCHEN_LIGHT = T("light.kitchen_ceiling", "kitchen", "dev_k1")
STUDY_FAN = T("fan.study_fan", "study", "dev_s1")
LIVING_TV = T("media_player.living_tv", "living", "dev_l1")
FRONT_LOCK = T("lock.front_door", "hall", "dev_h1")
ALARM = T("alarm_control_panel.home", "hall", "dev_h2")
GARAGE = T("cover.garage_door", "garage", "dev_g1", "garage")
BLINDS = T("cover.living_blinds", "living", "dev_l2", "shade")
BED_AC = T("climate.bedroom_ac", "bedroom", "dev_b1")
CAMERA = T("camera.porch", "porch", "dev_p1")
PERSON = T("person.asha", None, None)
TEMP = T("sensor.study_temperature", "study", "dev_s2")
SCRIPT = T("script.good_night", None, None)
GEYSER = T("switch.geyser", "bathroom", "dev_w1")

ON = S.AgentScope(roles_on=frozenset(S.SPEAKER_ROLES))   # every role turned on, default Access list


# ------------------------------------------------------------------ store
def test_default_store_is_valid_and_owner_adult_support_on():
    s = S.load(None)
    assert s.roles_on == {"owner", "adult", "support"}          # D-P5-6 (a)
    assert "child" not in s.roles_on and "guest" not in s.roles_on


def test_round_trip():
    s = S.AgentScope(roles_on=frozenset({"owner", "child"}), areas={"kitchen": "see"}, devices={"dev_l1": "hidden"},
                     entities={"light.x": "control"})
    assert S.AgentScope.from_dict(s.to_dict()) == s


@pytest.mark.parametrize("bad", [
    [], "x", {"roles_on": ["agent"]}, {"roles_on": ["boss"]}, {"areas": {"kitchen": "maybe"}}, {"areas": []},
    {"entities": {"nodot": "see"}}, {"version": 2}, {"extra": 1}, {"devices": {"": "see"}},
])
def test_corrupt_store_denies_everything(bad):
    assert S.validate(bad)
    s = S.load(bad)
    assert s is S.DENY_ALL
    for m in (M("owner"), M("adult"), M("support")):
        assert S.decide(m, s, KITCHEN_LIGHT, write=False).startswith("deny:")
    assert S.exposure_union(s, [KITCHEN_LIGHT]) == []


def test_level_most_specific_wins():
    s = S.AgentScope(areas={"kitchen": "hidden"}, devices={"dev_k1": "see"}, entities={"light.kitchen_ceiling": "control"})
    assert s.level("light.kitchen_ceiling", "dev_k1", "kitchen") == "control"
    s = S.AgentScope(areas={"kitchen": "hidden"}, devices={"dev_k1": "see"})
    assert s.level("light.kitchen_ceiling", "dev_k1", "kitchen") == "see"
    s = S.AgentScope(areas={"kitchen": "hidden"})
    assert s.level("light.kitchen_ceiling", "dev_k1", "kitchen") == "hidden"


def test_default_levels():
    s = S.AgentScope()
    assert s.level("light.a", None, None) == "control"
    assert s.level("climate.a", None, None) == "control"
    assert s.level("lock.a", None, None) == "see"            # owner must opt a lock in to "can control"
    assert s.level("sensor.a", None, None) == "see"


# ------------------------------------------------------------------ speakers
def test_speaker_member_mapping():
    assert S.speaker_member(None, "superadmin").role == "owner"
    assert S.speaker_member(None, "admin").role == "owner"
    assert S.speaker_member(None, "installer").role == "support"
    assert S.speaker_member(None, "homeowner").role == "adult"
    assert S.speaker_member(None, "viewer") is None
    assert S.speaker_member(None, None) is None
    kid = M("child", areas=["kids_room"])
    assert S.speaker_member(kid, "homeowner") is kid         # the owner's household role wins over the portal role
    assert S.speaker_member(M("agent"), "admin") is None     # agent is the cap, never a speaker


def test_no_member_and_role_off():
    assert S.decide(None, ON, KITCHEN_LIGHT, write=False) == "deny:no_member"
    assert S.decide(M("child", areas=["kitchen"]), S.load(None), KITCHEN_LIGHT, write=True) == "deny:role_off"
    assert S.decide(M("guest", areas=["kitchen"]), S.load(None), KITCHEN_LIGHT, write=False) == "deny:role_off"


# ------------------------------------------------------------------ role matrix (plan 4.2, 6 roles x 12 intents)
def _lock_control():
    return S.AgentScope(roles_on=frozenset(S.SPEAKER_ROLES),
                        entities={"lock.front_door": "control", "alarm_control_panel.home": "control",
                                  "cover.garage_door": "control", "cover.living_blinds": "control",
                                  "script.good_night": "control"})


ALL_AREAS = ["kitchen", "study", "living", "hall", "garage", "bedroom", "porch", "bathroom"]
MATRIX_ROLES = {
    "owner": M("owner"), "support": M("support"), "adult": M("adult"),
    "child": M("child", areas=["kitchen", "study", "living", "hall", "garage", "bedroom", "bathroom"]),
    "guest": M("guest", areas=ALL_AREAS), "agent": M("agent"),
}
#  intent (target, write) -> expected per role
MATRIX = [
    (KITCHEN_LIGHT, True, dict(owner="act", support="act", adult="act", child="act", guest="act", agent="deny:role_off")),
    (STUDY_FAN, True, dict(owner="act", support="act", adult="act", child="act", guest="deny:out_of_scope", agent="deny:role_off")),
    (LIVING_TV, True, dict(owner="act", support="act", adult="act", child="act", guest="act", agent="deny:role_off")),
    (GEYSER, True, dict(owner="act", support="act", adult="act", child="act", guest="deny:out_of_scope", agent="deny:role_off")),
    (BED_AC, True, dict(owner="act", support="act", adult="act", child="deny:unauthorized", guest="deny:unauthorized", agent="deny:role_off")),
    (BLINDS, True, dict(owner="act", support="act", adult="act", child="deny:out_of_scope", guest="deny:out_of_scope", agent="deny:role_off")),
    (FRONT_LOCK, True, dict(owner="confirm", support="confirm", adult="confirm", child="deny:out_of_scope", guest="deny:out_of_scope", agent="deny:role_off")),
    (ALARM, True, dict(owner="confirm", support="confirm", adult="confirm", child="deny:out_of_scope", guest="deny:out_of_scope", agent="deny:role_off")),
    (GARAGE, True, dict(owner="confirm", support="confirm", adult="confirm", child="deny:out_of_scope", guest="deny:out_of_scope", agent="deny:role_off")),
    (CAMERA, False, dict(owner="deny:agent_cap", support="deny:agent_cap", adult="deny:agent_cap", child="deny:out_of_scope", guest="deny:out_of_scope", agent="deny:role_off")),
    (PERSON, False, dict(owner="deny:agent_cap", support="deny:agent_cap", adult="deny:out_of_scope", child="deny:out_of_scope", guest="deny:out_of_scope", agent="deny:role_off")),
    (TEMP, False, dict(owner="read", support="read", adult="read", child="read", guest="read", agent="deny:role_off")),
]


@pytest.mark.parametrize("target,write,expect", MATRIX, ids=[m[0].entity_id for m in MATRIX])
def test_role_matrix(target, write, expect):
    scope = _lock_control()
    for role, m in MATRIX_ROLES.items():
        assert S.decide(m, scope, target, write=write) == expect[role], role


def test_matrix_never_acts_outside_the_speakers_own_control_list():
    scope = _lock_control()
    targets = [m[0] for m in MATRIX] + [SCRIPT]
    for role, m in MATRIX_ROLES.items():
        if role == "agent":
            continue
        ctl = P.ROLE_DEFS[m.role]["control"]
        for t in targets:
            d = S.decide(m, scope, t, write=True)
            if d in (S.ACT, S.CONFIRM):
                assert ctl == P.ALL or t.entity_id.split(".")[0] in ctl, (role, t)
                assert t.entity_id.split(".")[0] in P.ROLE_DEFS["agent"]["control"], (role, t)


def test_scripts_are_not_run_by_the_agent_in_p5():
    # role agent's control list has no script/automation: refused, stricter than the plan 4.2 "needs a tap" column
    assert S.decide(M("owner"), _lock_control(), SCRIPT, write=True) == "deny:unauthorized"


def test_lock_default_is_see_only_until_owner_opts_in():
    assert S.decide(M("owner"), ON, FRONT_LOCK, write=True) == "deny:see_only"
    assert S.decide(M("owner"), ON, FRONT_LOCK, write=False) == "read"


def test_hidden_beats_role():
    s = S.AgentScope(roles_on=frozenset(S.SPEAKER_ROLES), devices={"dev_k1": "hidden"})
    assert S.decide(M("owner"), s, KITCHEN_LIGHT, write=False) == "deny:hidden"


def test_member_narrowing_applies():
    adult_kitchen_only = M("adult", areas=["kitchen"])
    assert S.decide(adult_kitchen_only, ON, KITCHEN_LIGHT, write=True) == "act"
    assert S.decide(adult_kitchen_only, ON, STUDY_FAN, write=True) == "deny:out_of_scope"
    denied = M("adult", deny_entities=["light.kitchen_ceiling"])
    assert S.decide(denied, ON, KITCHEN_LIGHT, write=True) == "deny:out_of_scope"


def test_the_agent_does_not_read_out_a_hidden_cameras_values():
    m, st = M("adult", deny_entities=["camera.porch"]), T("sensor.porch_person_count", "porch", "dev_p1", None, ("camera.porch",))
    assert S.decide(m, ON, st, write=False) == "deny:out_of_scope"
    assert S.decide(M("adult"), ON, st, write=False) == S.READ


def test_child_without_areas_sees_nothing():
    assert S.decide(M("child"), ON, KITCHEN_LIGHT, write=False) == "deny:out_of_scope"


# ------------------------------------------------------------------ multi-target, exposure, preview
def test_overall_any_deny_refuses_whole_command():
    assert S.overall({"a": "act", "b": "deny:hidden"}) == "deny:hidden"
    assert S.overall({"a": "act", "b": "confirm"}) == "confirm"
    assert S.overall({"a": "act"}) == "act"
    assert S.overall({"a": "read"}) == "read"
    assert S.overall({}) == "deny:no_target"


def test_exposure_union():
    ts = [KITCHEN_LIGHT, CAMERA, PERSON, FRONT_LOCK, TEMP]
    assert S.exposure_union(S.load(None), ts) == ["light.kitchen_ceiling", "lock.front_door", "sensor.study_temperature"]
    s = S.AgentScope(areas={"kitchen": "hidden"})
    assert "light.kitchen_ceiling" not in S.exposure_union(s, ts)
    # only guest on: guest domains are light, media_player, sensor, climate
    g = S.AgentScope(roles_on=frozenset({"guest"}))
    assert S.exposure_union(g, ts) == ["light.kitchen_ceiling", "sensor.study_temperature"]
    assert S.exposure_union(S.AgentScope(roles_on=frozenset()), ts) == []


def test_preview_matches_decide():
    child = M("child", areas=["kitchen", "hall"])
    p = S.preview(_lock_control(), child, [KITCHEN_LIGHT, FRONT_LOCK, STUDY_FAN, CAMERA])
    assert p == {"light.kitchen_ceiling": "can_control", "lock.front_door": "hidden", "fan.study_fan": "hidden",
                 "camera.porch": "hidden"}
    p = S.preview(_lock_control(), M("adult"), [FRONT_LOCK, TEMP])
    assert p == {"lock.front_door": "needs_tap", "sensor.study_temperature": "can_see"}
