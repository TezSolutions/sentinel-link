"""Gateway v2 policy: roles, scopes and allowlist v1 (TEZ-640 P1-3). Pure Python, no HA."""
import json
import pathlib
import sys

import pytest

GW = pathlib.Path(__file__).parents[1] / "custom_components/sentinel_link/gateway"
sys.path.insert(0, str(GW))
import policy as P  # noqa: E402

AL = P.Allowlist.load(str(GW / "allowlist_v1.json")).for_ha("2026.11.3")
RAW = json.loads((GW / "allowlist_v1.json").read_text())
UNROLED = {"brands/access_token", "map_tiles/access_token", "persistent_notification/subscribe",
           "usage_prediction/common_control", "diagnostics/list", "diagnostics/get", "network", "usb/scan",
           "homeassistant/expose_new_entities/get"}   # G1 decision 4; the two *_platforms/subscribe moved to refused (1.1 G-3)
P3 = json.loads((pathlib.Path(__file__).parents[1] / "tools/p3_0_capture.json").read_text())


def M(role, **kw):
    return P.Member(role, **{k: frozenset(v) if v is not None else None for k, v in kw.items()})


# ------------------------------------------------------------------ allowlist v1 shape (G1 freeze)
def test_allowlist_1_1_has_80_commands_3_plumbing_6_refused():   # TEZ-670 plan rev 1 section 3.4
    assert RAW["version"] == "1.1"
    cls = [e["class"] for e in RAW["commands"].values()]
    assert sum(c not in ("plumb", "app_push") for c in cls) == 80
    assert sum(c == "plumb" for c in cls) == 3
    assert set(RAW["refused"]) == {"cloud/status", "cloud/subscribe_events", "http/config", "blueprint/import",
                                   "trigger_platforms/subscribe", "condition_platforms/subscribe"}
    assert RAW["counts"] == {"commands": 80, "plumbing": 3, "app": 2, "refused": 6}


@pytest.mark.parametrize("role", P.ROLES)
def test_g1_g2_traces_and_blueprints_owner_and_support_only(role):
    for t in ("trace/list", "trace/contexts", "blueprint/list"):
        want = None if role in ("owner", "support") else P.UNAUTHORIZED
        assert AL.decide(M(role), t)[1] == want, t


@pytest.mark.parametrize("t", ["trigger_platforms/subscribe", "condition_platforms/subscribe", "blueprint/import",
                               "blueprint/save", "blueprint/delete", "blueprint/substitute", "blueprint/anything"])
@pytest.mark.parametrize("role", P.ROLES)
def test_g3_g4_refused_for_owner_too(t, role):
    assert AL.is_refused(t)
    assert AL.decide(M(role), t) == (None, P.NOT_ALLOWED)


def test_g4_prefix_rule_keeps_blueprint_list():
    assert not AL.is_refused("blueprint/list")
    assert AL.decide(M("owner"), "blueprint/list") == ("admin_read", None)


def test_g6_validate_config_is_p3():
    assert RAW["commands"]["validate_config"]["phase"] == "P3"
    assert RAW["commands"]["validate_config"]["roles"] == ["owner", "support"]


def test_g7_no_editor_command_on_the_app_path():
    editor = [t for t in P3["in_process"] if t.split("/")[0] in (
        "automation", "script", "input_boolean", "input_number", "input_select", "input_text", "input_datetime",
        "input_button", "counter", "timer", "schedule", "device_automation")]
    editor += ["blueprint/save", "blueprint/delete", "blueprint/substitute", "execute_script"]
    assert "device_automation/trigger/list" in editor   # decision b6f1bf64 (a): in-process only
    for t in editor:
        assert t not in RAW["commands"], t
        assert AL.decide(M("owner"), t)[1] == P.NOT_ALLOWED, t


def test_p3_0_capture_fully_accounted():   # second generator source: every editor type has a decision
    for t in set(P3["observed_ws"]) | set(P3["bundle_ws"]):
        assert t in RAW["commands"] or AL.is_refused(t) or t in P3["in_process"] or t in P3["not_used"], t


def test_every_command_has_class_roles_phase():
    for t, e in RAW["commands"].items():
        assert e["class"] and e["phase"] and e["row"], t
        assert e["roles"] and set(e["roles"]) <= set(P.ROLES), t


def test_unroled_11_are_owner_and_support_only():   # G1 decision 4
    for t in UNROLED:
        assert RAW["commands"][t]["roles"] == ["owner", "support"], t
    assert sum(1 for e in RAW["commands"].values() if e["phase"] == "unreviewed") == 9


@pytest.mark.parametrize("t", ["cloud/status", "cloud/subscribe_events", "http/config", "http/config/update",
                               "cloud/login", "supervisor/api", "hassio/x", "auth/delete_all_refresh_tokens"])
@pytest.mark.parametrize("role", P.ROLES)
def test_refused_whatever_the_role(t, role):
    assert AL.decide(M(role), t)[1] == P.NOT_ALLOWED


@pytest.mark.parametrize("t", ["config/auth/create", "execute_script", "subscribe_trigger", "fire_event",
                               "config/entity_registry/update", "homeassistant/restart", "not/a/command"])
def test_default_deny_unlisted(t):
    for role in P.ROLES:
        assert AL.decide(M(role), t) == (None, P.NOT_ALLOWED)


def test_allowlist_is_versioned_per_ha_release():
    al = P.Allowlist.load(str(GW / "allowlist_v1.json")).for_ha("2026.12.0")
    assert not al.active
    assert al.decide(M("owner"), "ping") == ("plumb", None)            # plumbing only
    assert al.decide(M("owner"), "get_states")[1] == P.NOT_ALLOWED
    assert al.decide(M("owner"), "call_service")[1] == P.NOT_ALLOWED
    al.for_ha("2026.11.3")
    assert al.active and al.decide(M("owner"), "get_states") == ("read_states", None)
    al.for_ha("2026.12.1")                                               # validated in TEZ-587 (schema diff + contract run)
    assert al.active and al.decide(M("owner"), "get_states") == ("read_states", None)


# ------------------------------------------------------------------ G1 decision 3: icons and maps
def test_brands_proxy_off_and_maps_off_by_default():
    al = P.Allowlist.load(str(GW / "allowlist_v1.json")).for_ha("2026.11.3")
    for role in ("owner", "support"):
        assert al.decide(M(role), "brands/access_token")[1] == P.NOT_ALLOWED
        assert al.decide(M(role), "map_tiles/access_token")[1] == P.NOT_ALLOWED
    al.gates = {"maps_enabled": True, "icons_proxy": False}
    assert al.decide(M("owner"), "map_tiles/access_token")[1] is None
    assert al.decide(M("adult"), "map_tiles/access_token")[1] == P.UNAUTHORIZED   # still owner/support only
    assert al.decide(M("owner"), "brands/access_token")[1] == P.NOT_ALLOWED


# ------------------------------------------------------------------ class -> role table (S3 section 6)
@pytest.mark.parametrize("t,allowed", [
    ("get_config", set(P.ROLES)),
    ("subscribe_entities", set(P.ROLES)),
    ("call_service", set(P.ROLES)),
    ("history/stream", {"owner", "support", "adult", "child", "agent"}),
    ("config/device_registry/list", {"owner", "support", "adult", "agent"}),
    ("render_template", {"owner", "support"}),
    ("recorder/update_statistics_issues", {"owner", "support"}),
    ("diagnostics/get", {"owner", "support"}),
    ("mobile_app/push_notification_channel", {"owner", "adult", "child", "guest"}),
])
def test_role_table(t, allowed):
    got = {r for r in P.ROLES if AL.decide(M(r), t)[1] is None}
    assert got == allowed


def test_per_command_deny_narrows_a_member():
    m = M("adult", deny_commands=["config_entries/get"])
    assert AL.decide(m, "config_entries/get")[1] == P.UNAUTHORIZED
    assert AL.decide(m, "config/device_registry/list")[1] is None


# ------------------------------------------------------------------ R5 event types
def test_subscribe_events_named_types_only():
    for role in P.ROLES:
        assert AL.event_type_allowed(M(role), None) is None
        assert AL.event_type_allowed(M(role), "") is None
        assert AL.event_type_allowed(M(role), "*") is None
        assert AL.event_type_allowed(M(role), "state_changed") is None     # entity state: subscribe_entities only
        assert AL.event_type_allowed(M(role), "call_service") is None
    assert AL.event_type_allowed(M("owner"), "logging_changed") == "pass"
    assert AL.event_type_allowed(M("child", areas=["kids"]), "logging_changed") is None
    assert AL.event_type_allowed(M("child", areas=["kids"]), "themes_updated") == "pass"
    assert AL.event_type_allowed(M("child", areas=["kids"]), "entity_registry_updated") == "filter"
    assert AL.event_type_allowed(M("adult"), "device_registry_updated") == "filter"
    assert AL.event_type_allowed(M("owner"), "entity_registry_updated") == "pass"
    assert len(RAW["event_types"]["owner"]) == 15


# ------------------------------------------------------------------ scopes
def test_owner_and_support_see_everything():
    for r in ("owner", "support"):
        assert not M(r).scoped
        assert P.entity_in_scope(M(r), "person.me", None)


def test_adult_hides_person_and_trackers():
    a = M("adult")
    assert a.scoped
    assert not P.entity_in_scope(a, "person.me", "living")
    assert not P.entity_in_scope(a, "device_tracker.phone", None)
    assert P.entity_in_scope(a, "lock.front_door", None)


def test_child_and_guest_default_deny_without_areas():
    for r in ("child", "guest"):
        assert not P.entity_in_scope(M(r), "light.kitchen", "living")


def test_child_scope_by_area_and_domain():
    c = M("child", areas=["living", "kids"])
    assert P.entity_in_scope(c, "light.bed_light", "kids")
    assert not P.entity_in_scope(c, "light.porch", "outside")
    assert not P.entity_in_scope(c, "light.unassigned", None)
    assert not P.entity_in_scope(c, "lock.kids_door", "kids")          # domain not in the child list
    assert not P.entity_in_scope(c, "camera.kids", "kids")


def test_entity_grants_and_denies():
    c = M("child", areas=["kids"], entities=["light.porch"], deny_entities=["light.bed_light"])
    assert P.entity_in_scope(c, "light.porch", "outside")               # explicit entity grant
    assert not P.entity_in_scope(c, "light.bed_light", "kids")          # explicit deny wins
    assert not P.entity_in_scope(M("child", areas=["kids"], entities=["lock.x"]), "lock.x", "kids")  # domain still rules


CAMS = ["camera.bay", "camera.kitchen", "camera.kitchen_1", "camera.kitchen_2"]


@pytest.mark.parametrize("eid,on_device,want", [
    ("sensor.anything", ["camera.bay"], ("camera.bay",)),                 # same device: whatever it is called
    ("sensor.bay_status", [], ("camera.bay",)),                           # a template made for the camera has no device
    ("input_boolean.kitchen_1_busy", [], ("camera.kitchen_1",)),          # the longest name wins, not camera.kitchen
    ("sensor.kitchen_temperature", [], ("camera.kitchen",)),
    ("switch.bay", [], ("camera.bay",)), ("sensor.bayside_light", [], ()), ("sensor.temperature", [], ()),
    ("camera.kitchen_1", ["camera.kitchen_1"], ()), ("camera.bay", [], ()),
])
def test_whose_camera_a_value_belongs_to(eid, on_device, want):
    assert P.cameras_of(eid, on_device, CAMS) == want


def test_a_hidden_camera_takes_its_values_with_it():
    m = M("adult", deny_entities=["camera.bay"])
    assert not P.entity_in_scope(m, "sensor.bay_status", None, ("camera.bay",))
    assert P.entity_in_scope(m, "sensor.kitchen_1_people", None, ("camera.kitchen_1",))
    assert P.entity_in_scope(M("adult", deny_entities=["camera.bay"], entities=["sensor.bay_status"]), "sensor.bay_status", None, ("camera.bay",))
    assert P.entity_in_scope(M("adult"), "sensor.bay_status", None, ("camera.bay",))         # no limits: as before
    child = M("child", areas=["kids"])
    assert P.entity_in_scope(child, "sensor.kids_room_temp", "kids", ("camera.kids_room",))  # a child sees no camera; that alone hides no sensor


def test_owner_with_area_narrowing_becomes_scoped():
    o = M("owner", areas=["living"])
    assert o.scoped
    assert not P.entity_in_scope(o, "light.kids", "kids")


def test_control_rights_and_confirmation():
    assert P.may_control(M("adult"), "lock", None) is None
    assert P.may_control(M("child"), "lock", None) == P.UNAUTHORIZED
    assert P.may_control(M("guest"), "switch", None) == P.UNAUTHORIZED
    assert P.may_control(M("agent"), "lock", None) == P.CONFIRM
    assert P.may_control(M("agent"), "cover", "garage") == P.CONFIRM
    assert P.may_control(M("agent"), "cover", "blind") is None
    assert P.may_control(M("owner"), "lock", None) is None


# ------------------------------------------------------------------ members
def test_member_resolution_default_deny():
    assert P.resolve_member({}, "u1", False, False) is None
    assert P.resolve_member({}, "u1", True, False).role == "owner"
    assert P.resolve_member({}, "u1", False, True).role == "owner"
    assert P.resolve_member({"u1": {"role": "child", "areas": ["kids"]}}, "u1", False, True).role == "child"
    # a corrupt assignment never falls back to a wider role
    assert P.resolve_member({"u1": {"role": "superuser"}}, "u1", True, True) is None


def test_member_validation():
    assert P.validate_member({"role": "guest", "areas": ["living"]}) == []
    assert P.validate_member({"role": "root"})
    assert P.validate_member({"role": "adult", "areas": "living"})
    assert P.validate_member({"role": "adult", "extra": 1})
    m = P.Member.from_dict({"role": "child", "areas": ["b", "a"]})
    assert m.to_dict() == {"role": "child", "areas": ["a", "b"]}


def test_audit_classes():
    assert P.needs_audit("adult", "control")
    assert P.needs_audit("owner", "admin_read")
    assert not P.needs_audit("owner", "read_states")
    assert P.needs_audit("agent", "read_states")
    assert P.needs_audit("support", "read")


P5_NEVER = ("assist_pipeline/pipeline/list", "assist_pipeline/pipeline/create", "assist_pipeline/run", "assist_pipeline/device/list",
            "conversation/process", "conversation/agent/list", "conversation/agent/homeassistant/debug",
            "homeassistant/expose_entity", "homeassistant/expose_entity/list", "homeassistant/expose_new_entities/get",
            "homeassistant/expose_new_entities/set", "wyoming/info")


@pytest.mark.parametrize("t", P5_NEVER)
def test_ha_assist_commands_are_never_for_every_session(t):
    """TEZ-675 step 8 (TEZ-672 plan rev 1 sections 2 and 6 `ws`): HA Assist is out of every client session."""
    assert AL.is_refused(t) and AL.command_class(t) is None
    for role in ("owner", "support", "adult", "child", "guest", "agent"):
        cls, err = AL.decide(P.Member(role=role), t)
        assert err == P.NOT_ALLOWED, (role, t)
