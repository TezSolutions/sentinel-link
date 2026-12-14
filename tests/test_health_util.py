"""Unit tests for hub_mgmt/health_util.py (repair keys, homeassistant_alerts hidden, failed integrations as display names)."""
import importlib.util, json, pathlib, re, sys

HM = pathlib.Path(__file__).resolve().parents[1] / "custom_components" / "hub_mgmt"
sys.path.insert(0, str(HM))     # health_util imports integ_util stand-alone


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


hu = _load("health_util_t", HM / "health_util.py")
BACKEND = re.compile(r"home assistant|home-assistant\.io|frigate|hass", re.I)


def rv(**kw):
    base = {"domain": "homeassistant", "issue_id": "x", "issue_domain": None, "translation_key": None, "severity": "warning", "data": None}
    base.update(kw)
    return hu.repair_view(**base)


def test_homeassistant_alerts_are_hidden_as_issuer_and_as_subject():
    assert rv(domain="homeassistant_alerts", issue_id="frigate.markdown_2026", issue_domain="frigate", translation_key="alert") is None
    assert rv(domain="homeassistant_alerts", issue_id="hue.markdown", issue_domain=None, translation_key="alert") is None
    assert rv(domain="something", issue_id="y", issue_domain="homeassistant_alerts") is None
    assert hu.hidden_issue("homeassistant_alerts", None) and not hu.hidden_issue("zha", "zha")


def test_known_keys():
    cases = [
        (dict(issue_id="integration_not_found.foo", translation_key="integration_not_found", issue_domain="homeassistant", data={"domain": "foo_bar"}),
         "component_failed", "Foo Bar"),
        (dict(issue_id="config_entry_reauth_hue_abc", translation_key="config_entry_reauth", issue_domain="hue"), "component_needs_sign_in", "Philips Hue"),
        (dict(domain="recorder", issue_id="backup_failed_out_of_resources", translation_key="backup_failed_out_of_resources"), "database_almost_full", "Database"),
        (dict(domain="recorder", issue_id="database_engine_too_old", translation_key="database_engine_too_old"), "database_needs_update", "Database"),
        (dict(domain="zha", issue_id="device_unavailable_0x1234", translation_key="device_unavailable", issue_domain=None), "device_not_answering", "Zigbee"),
        (dict(domain="frigate", issue_id="setup_failed", translation_key="setup_failed"), "component_failed", "AINVR"),
        (dict(domain="custom_thing", issue_id="low_disk_space", translation_key="low_disk_space"), "database_almost_full", "Custom Thing"),
        (dict(domain="tuya", issue_id="weird_unknown_issue", translation_key="weird_unknown_issue"), "needs_attention", "Tuya"),
    ]
    for kw, key, comp in cases:
        r = rv(**kw)
        assert r["key"] == key and r["component"] == comp and r["args"] == {"component": comp}, (kw, r)


def test_repair_rows_carry_no_text_or_links():
    r = rv(domain="frigate", issue_id="frigate_old", translation_key="deprecated", severity="error")
    assert set(r) == {"id", "severity", "key", "args", "component"}
    assert r["id"] == hu.repair_id("frigate", "frigate_old") and r["id"].startswith("r") and len(r["id"]) == 17 and r["severity"] == "error"
    blob = json.dumps(r)
    assert "http" not in blob and "learn_more" not in blob and "translation" not in blob
    assert not BACKEND.search(blob)
    r = rv(domain="homeassistant", issue_id="deprecated_yaml_x", translation_key="deprecated_yaml", issue_domain="homeassistant")
    assert r["component"] == "Hub" and r["key"] == "configuration_outdated"


def test_severity_values_and_order():
    class Sev:   # IssueSeverity is a StrEnum in the hub; anything with .value works
        value = "critical"
    assert rv(severity=Sev())["severity"] == "critical"
    assert rv(severity=None)["severity"] == "warning"
    rows = [rv(domain="a", issue_id="1", severity="warning"), rv(domain="b", issue_id="2", severity="critical"), rv(domain="c", issue_id="3", severity="error")]
    assert [r["severity"] for r in hu.sort_repairs(rows)] == ["critical", "error", "warning"]


def test_failed_integrations_are_display_names():
    entries = [("frigate", "setup_retry", False), ("hue", "setup_error", False), ("mqtt", "loaded", False), ("zha", "migration_error", False),
               ("tuya", "failed_unload", False), ("shelly", "setup_error", True), ("hue", "setup_retry", False), ("homeassistant_sky_connect", "setup_error", False)]
    out = hu.failed_integrations(entries)
    assert out == sorted({"AINVR", "Philips Hue", "Zigbee", "Tuya", "Hub"})
    assert not BACKEND.search(json.dumps(out))
