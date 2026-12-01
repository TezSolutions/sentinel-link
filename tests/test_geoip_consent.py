"""Public IP / location lookup (api.ip2location.io) is off unless the owner consents (TEZ-640 G1 decision 5). No HA needed:
const is imported, the rest is checked on the source tree (the live check on a real core is the P1-1 test run).
Run: python -m pytest tests/test_geoip_consent.py"""
import ast, importlib, os, sys, types

PKG = os.path.join(os.path.dirname(__file__), "..", "custom_components", "sentinel_link")
if not os.path.isdir(PKG):  # image copy: stack/regression -> stack/HA/config
    PKG = os.path.join(os.path.dirname(__file__), "..", "HA", "config", "custom_components", "sentinel_link")
pkg = types.ModuleType("sl_geoip_under_test"); pkg.__path__ = [PKG]; sys.modules["sl_geoip_under_test"] = pkg
const = importlib.import_module("sl_geoip_under_test.const")


def tree(name):
    return ast.parse(open(os.path.join(PKG, name)).read())


def guarded_by(t, call_attr, guard_attr):
    """Every call to `<x>.<call_attr>` sits inside an `if <x>.<guard_attr>:` body (not its else)."""
    found = []

    def walk(node, guarded):
        if isinstance(node, ast.If):
            g = isinstance(node.test, ast.Attribute) and node.test.attr == guard_attr
            for c in node.body:
                walk(c, guarded or g)
            for c in node.orelse:
                walk(c, guarded)
            walk(node.test, guarded)
            return
        if isinstance(node, ast.Attribute) and node.attr == call_attr and not isinstance(getattr(node, "ctx", None), ast.Store):
            found.append(guarded)
        for c in ast.iter_child_nodes(node):
            walk(c, guarded)

    walk(t, False)
    return found


def test_default_is_off():
    assert const.CONF_GEOIP_LOOKUP == "geoip_lookup"
    assert const.DEFAULT_GEOIP_LOOKUP is False


def test_lookup_only_with_consent():
    t = tree("coordinator.py")
    # _fetch_geoip_if_needed is referenced once as a definition (FunctionDef, not an Attribute) and used only under the guard
    uses = guarded_by(t, "_fetch_geoip_if_needed", "geoip_enabled")
    assert uses and all(uses), uses
    src = open(os.path.join(PKG, "coordinator.py")).read()
    assert "CONF_GEOIP_LOOKUP, DEFAULT_GEOIP_LOOKUP" in src


def test_sensors_only_with_consent():
    t = tree("sensor.py")
    for cls in ("SentinelGeoipSensor", "SentinelPublicIpSensor"):
        calls = []

        def walk(node, guarded):
            if isinstance(node, ast.If):
                g = isinstance(node.test, ast.Attribute) and node.test.attr == "geoip_enabled"
                for c in node.body:
                    walk(c, guarded or g)
                for c in node.orelse:
                    walk(c, guarded)
                return
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == cls:
                calls.append(guarded)
            for c in ast.iter_child_nodes(node):
                walk(c, guarded)

        walk(t, False)
        assert calls and all(calls), (cls, calls)


def test_both_flows_offer_the_switch_off_by_default():
    src = open(os.path.join(PKG, "config_flow.py")).read()
    assert src.count("CONF_GEOIP_LOOKUP, default=DEFAULT_GEOIP_LOOKUP") == 1                         # config flow
    assert src.count("default=self._options.get(CONF_GEOIP_LOOKUP, DEFAULT_GEOIP_LOOKUP)") == 1      # options flow
    for f in ("strings.json", os.path.join("translations", "en.json")):
        assert open(os.path.join(PKG, f)).read().count('"geoip_lookup"') >= 2, f


def test_withdraw_clears_retained_copies():
    src = open(os.path.join(PKG, "cloud_client.py")).read()
    assert "def clear_geoip" in src and 'payload=b""' in src and "retain=True" in src
