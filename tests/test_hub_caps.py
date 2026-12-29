"""Capability matrix tests (evaluates CAPS/MANAGEABLE from __init__.py without importing the hub core)."""
import ast, pathlib

SRC = (pathlib.Path(__file__).resolve().parents[1] / "custom_components" / "hub_mgmt" / "__init__.py").read_text()


def _ns():
    """Run only the plain-data assignments we need (constants and set/dict expressions), nothing else from the module."""
    want = {"STORED_ROLES", "_ADMIN_CAPS", "CAPS", "MANAGEABLE", "ADMIN_ROLES"}
    ns = {}
    for n in ast.parse(SRC).body:
        if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") in want:
            exec(compile(ast.Module([n], []), "caps", "exec"), ns)
    return ns


NS = _ns()
CAPS, MANAGEABLE = NS["CAPS"], NS["MANAGEABLE"]


def test_superadmin_has_everything_admin_has_all_but_infra():
    allc = set().union(*CAPS.values())
    assert CAPS["superadmin"] == allc
    assert CAPS["admin"] == allc - {"infra"}


def test_infra_is_superadmin_only():
    assert [r for r, c in CAPS.items() if "infra" in c] == ["superadmin"]


def test_debug_download_is_admin_and_superadmin_only():
    assert sorted(r for r, c in CAPS.items() if "debug" in c) == ["admin", "superadmin"]


def test_installer_cannot_touch_users_system_or_debug():
    assert not ({"users", "system", "debug", "infra"} & CAPS["installer"])
    assert {"devices", "entities", "areas", "integrations", "scenes"} <= CAPS["installer"]


def test_homeowner_scope():
    assert CAPS["homeowner"] == {"users", "entities", "areas", "scenes", "profile", "logins", "vision", "phones"}
    assert not ({"devices", "integrations", "system", "debug", "infra"} & CAPS["homeowner"])


def test_system_is_admin_level_only():
    assert sorted(r for r, c in CAPS.items() if "system" in c) == ["admin", "superadmin"]


def test_superadmin_manages_the_same_roles_as_admin_and_cannot_be_assigned():
    assert MANAGEABLE["superadmin"] == MANAGEABLE["admin"]
    assert "superadmin" not in MANAGEABLE["admin"] and "superadmin" not in NS["STORED_ROLES"]


def test_superadmin_is_derived_from_config_not_from_a_stored_role():
    assert 'user.id in hass.data[DOMAIN].get("superadmins", ())' in SRC


def test_vendor_account_hidden_from_other_admins():
    seg = SRC[SRC.index("async def user_row("):]
    seg = seg[:seg.index("return {")]
    assert '_role(hass, u) == "superadmin" and _role(hass, caller) != "superadmin"' in seg and "return None" in seg


def test_whoami_reports_caps():
    assert '"caps": sorted(_caps_of(' in SRC


def test_every_portal_role_has_the_sign_in_history_capability():
    for role in ("superadmin", "admin", "installer", "homeowner"):
        assert "logins" in CAPS[role], role
    assert "logins" not in CAPS.get("viewer", set())      # roles without portal access never reach the commands at all


# ---- P2-B commands (activity, notifications, health): which capability guards each, and who that lets in
HM = pathlib.Path(__file__).resolve().parents[1] / "custom_components" / "hub_mgmt"
NEW_CMDS = {"hub_mgmt/activity": "entities", "hub_mgmt/notifications": "system", "hub_mgmt/notification_dismiss": "system",
            "hub_mgmt/health": "system"}


def _guards():
    """command type -> capability, read from the decorators (`_x = _cap("cap", ...)` then `@_x` on the handler)."""
    out = {}
    for f in ("activity.py", "notices.py"):
        tree = ast.parse((HM / f).read_text())
        guards = {n.targets[0].id: n.value.args[0].value for n in tree.body
                  if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and getattr(n.value.func, "id", "") == "_cap"}
        for n in tree.body:
            if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            typ = cap = None
            for d in n.decorator_list:
                if isinstance(d, ast.Call) and getattr(d.func, "attr", "") == "websocket_command":
                    for k, v in zip(d.args[0].keys, d.args[0].values):
                        if isinstance(k, ast.Call) and k.args and getattr(k.args[0], "value", None) == "type":
                            typ = v.value
                if isinstance(d, ast.Name) and d.id in guards:
                    cap = guards[d.id]
            if typ:
                out[typ] = cap
    return out


def test_new_commands_are_guarded_by_the_planned_capability():
    assert _guards() == NEW_CMDS


def test_new_commands_are_registered():
    assert "*activity.COMMANDS" in SRC and "*notices.COMMANDS" in SRC


def test_new_commands_role_matrix():
    allowed = lambda role, cmd: NEW_CMDS[cmd] in CAPS.get(role, set())
    for cmd in ("hub_mgmt/notifications", "hub_mgmt/notification_dismiss", "hub_mgmt/health"):
        assert not allowed("homeowner", cmd) and not allowed("installer", cmd), cmd
        assert allowed("admin", cmd) and allowed("superadmin", cmd), cmd
    for role in ("superadmin", "admin", "installer", "homeowner"):
        assert allowed(role, "hub_mgmt/activity"), role
    for role in ("manager", "operator", "viewer", "user"):      # API-only roles never reach portal commands
        assert not any(allowed(role, c) for c in NEW_CMDS), role


def test_p3_automate_cap_split():   # TEZ-670 plan rev 1 section 3.3, D-P3-2 / D-P3-3
    assert sorted(r for r, c in CAPS.items() if "automate" in c) == ["admin", "installer", "superadmin"]
    assert "automate" not in CAPS["homeowner"] and "scenes" in CAPS["homeowner"]   # members keep today's scenes and rules
    inv = (pathlib.Path(__file__).resolve().parents[1] / "custom_components/hub_mgmt/automations.py").read_text()
    # migration report: owner + Tez support only, although installers have `automate`
    assert 'role not in ("admin", "superadmin")' in inv and "@_automate" in inv


def test_vision_cap_every_portal_role():
    # which cameras and which rights come from hub_mgmt/vision_scope; the cap only lets the command run (TEZ-660)
    assert sorted(r for r, c in CAPS.items() if "vision" in c) == ["admin", "homeowner", "installer", "superadmin"]


def test_phones_are_for_the_home_owner_and_administrators():
    assert sorted(r for r, c in CAPS.items() if "phones" in c) == ["admin", "homeowner", "superadmin"]
