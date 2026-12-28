"""hub_mgmt/vision_util.py: camera rights for the portal Cameras pages (TEZ-660 step 1, F2 plan §2.3).

Runs the real gateway policy (entity_in_scope) so the portal and the gateway can never disagree. Pure Python, no HA.
"""
import importlib.util
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1] / "custom_components"
sys.path.insert(0, str(ROOT / "sentinel_link" / "gateway"))
import policy as P  # noqa: E402

spec = importlib.util.spec_from_file_location("vision_util_t", ROOT / "hub_mgmt" / "vision_util.py")
vu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vu)

CAMS = [
    {"entity_id": "camera.front_door", "backend": "front_door", "area_id": "entrance"},
    {"entity_id": "camera.garden", "backend": "garden", "area_id": "garden"},
    {"entity_id": "camera.kids_room", "backend": "kids_room", "area_id": "kids"},
    {"entity_id": "camera.no_area", "backend": "no_area", "area_id": None},
]
ALL = [c["entity_id"] for c in CAMS]


def run(role, member=None):
    return vu.scope(role, member, CAMS, P.entity_in_scope, adult=P.Member(P.ADULT))


def ids(res):
    return [c["entity_id"] for c in res["cameras"]]


def M(role, **kw):
    return P.Member(role, **{k: frozenset(v) if v is not None else None for k, v in kw.items()})


# ------------------------------------------------------------------ backend name mapping
@pytest.mark.parametrize("platform,uid,want", [
    ("frigate", "01JABC:camera:front_door", "front_door"),
    ("frigate", "01JABC:camera:side-gate_2", "side-gate_2"),
    ("frigate", "01JABC:camera:birdseye", None),          # composite of every camera: never per camera
    ("frigate", "01JABC:camera_proxy:front_door", None),
    ("frigate", "01JABC:switch:front_door", None),
    ("frigate", "01JABC:camera:", None),
    ("frigate", "front_door", None),
    ("frigate", None, None),
    ("generic", "01JABC:camera:front_door", None),        # a non-vision camera is not a Cameras page camera
    (None, "01JABC:camera:front_door", None),
])
def test_backend_name(platform, uid, want):
    assert vu.backend_name(platform, uid) == want


# ------------------------------------------------------------------ fixed portal roles
def test_superadmin_is_support_all_rights_health_audited():
    r = run("superadmin")
    assert r["role"] == "support" and r["health"] is True and r["audit"] is True
    assert ids(r) == ALL and all(c["rights"] == {"live": True, "review": True, "report": True} for c in r["cameras"])


def test_admin_is_owner_all_rights_health_not_audited():
    r = run("admin")
    assert r["role"] == "owner" and r["health"] is True and r["audit"] is False
    assert ids(r) == ALL and all(all(c["rights"].values()) for c in r["cameras"])


def test_installer_live_only_every_camera_no_health():
    r = run("installer")
    assert r["role"] is None and r["health"] is False
    assert ids(r) == ALL and all(c["rights"] == {"live": True, "review": False, "report": False} for c in r["cameras"])


def test_fixed_roles_ignore_any_member_passed():
    assert ids(vu.scope("admin", M(P.CHILD, areas=["kids"]), CAMS, P.entity_in_scope)) == ALL


@pytest.mark.parametrize("role", ["user", "manager", "operator", "viewer", "", "owner", "support", "child"])
def test_other_portal_roles_have_no_camera_access(role):
    assert run(role) is None


# ------------------------------------------------------------------ homeowner: household roles
def test_homeowner_without_assignment_is_adult_all_cameras():
    r = run("homeowner", None)
    assert r["role"] == "adult" and ids(r) == ALL and r["health"] is False and r["audit"] is False
    assert all(c["rights"] == {"live": True, "review": True, "report": True} for c in r["cameras"])


def test_homeowner_without_assignment_and_no_adult_default_denies():
    r = vu.scope("homeowner", None, CAMS, P.entity_in_scope, adult=None)
    assert r["cameras"] == [] and r["reason"] == "no_role"


def test_homeowner_assigned_owner_sees_all():
    assert ids(run("homeowner", M(P.OWNER))) == ALL


def test_adult_narrowed_by_areas_sees_only_those_areas():
    r = run("homeowner", M(P.ADULT, areas=["entrance", "garden"]))
    assert ids(r) == ["camera.front_door", "camera.garden"]


def test_adult_narrowed_to_area_without_cameras_sees_none():
    assert ids(run("homeowner", M(P.ADULT, areas=["kitchen"]))) == []


def test_adult_area_narrowing_hides_cameras_without_area():
    assert "camera.no_area" not in ids(run("homeowner", M(P.ADULT, areas=["entrance"])))


def test_adult_deny_entities_removes_that_camera():
    r = run("homeowner", M(P.ADULT, deny_entities=["camera.kids_room"]))
    assert ids(r) == ["camera.front_door", "camera.garden", "camera.no_area"]


def test_adult_extra_entity_outside_areas_is_visible():
    r = run("homeowner", M(P.ADULT, areas=["entrance"], entities=["camera.garden"]))
    assert ids(r) == ["camera.front_door", "camera.garden"]


def test_deny_beats_extra_entity():
    r = run("homeowner", M(P.ADULT, entities=["camera.garden"], deny_entities=["camera.garden"]))
    assert "camera.garden" not in ids(r)


@pytest.mark.parametrize("role", [P.CHILD, P.GUEST, P.AGENT])
@pytest.mark.parametrize("areas", [None, ["entrance", "garden", "kids"]])
def test_child_guest_agent_never_see_cameras(role, areas):
    # G1: the camera domain is not in child/guest domains; agent denies it. Even an explicit entity grant does not add it.
    r = run("homeowner", M(role, areas=areas, entities=["camera.front_door"]))
    assert r["cameras"] == [] and r["role"] == role


def test_corrupt_assignment_denies_and_never_falls_back_to_adult():
    r = run("homeowner", vu.CORRUPT)
    assert r["cameras"] == [] and r["reason"] == "assignment_invalid" and r["role"] is None


def test_rule_error_denies_that_camera_only():
    def boom(m, eid, area):
        if eid == "camera.garden":
            raise RuntimeError("x")
        return True
    r = vu.scope("homeowner", P.Member(P.ADULT), CAMS, boom)
    assert ids(r) == ["camera.front_door", "camera.kids_room", "camera.no_area"]


def test_rows_without_backend_are_dropped_for_every_role():
    cams = CAMS + [{"entity_id": "camera.other", "backend": None, "area_id": None}]
    for role in ("superadmin", "admin", "installer", "homeowner"):
        assert "camera.other" not in ids(vu.scope(role, None, cams, P.entity_in_scope, adult=P.Member(P.ADULT)))


def test_rights_dicts_are_independent_copies():
    r = run("admin")
    r["cameras"][0]["rights"]["live"] = False
    assert vu.FULL["live"] is True and run("admin")["cameras"][0]["rights"]["live"] is True


def test_input_rows_are_not_mutated():
    before = [dict(c) for c in CAMS]
    run("homeowner", M(P.ADULT, areas=["entrance"]))
    assert CAMS == before


# ------------------------------------------------------------------ wiring (source checks; the HA side runs in the contract run)
SRC_VISION = (ROOT / "hub_mgmt" / "vision.py").read_text()
SRC_GW = (ROOT / "sentinel_link" / "gateway" / "__init__.py").read_text()


def test_command_is_cap_gated_and_homeowner_without_gateway_denies():
    assert '@_cap("vision"' in SRC_VISION and '"hub_mgmt/vision_scope"' in SRC_VISION
    assert '"reason": "no_policy"' in SRC_VISION


def test_gateway_remembers_invalid_assignments_and_command_uses_them():
    assert "self.invalid_members = frozenset(k for k in raw if k not in self.members)" in SRC_GW
    assert 'getattr(gs, "invalid_members", ())' in SRC_VISION and "return vu.CORRUPT, policy" in SRC_VISION
