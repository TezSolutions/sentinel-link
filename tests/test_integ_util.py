"""Unit tests for hub_mgmt_work/integ_util.py."""
import importlib.util
import pathlib

import pytest

spec = importlib.util.spec_from_file_location("integ_util_t", pathlib.Path(__file__).resolve().parents[1] / "custom_components" / "hub_mgmt" / "integ_util.py")
iu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(iu)


def test_catalog_consistent():
    doms = [c[0] for c in iu.CATALOG]
    assert len(doms) == len(set(doms))
    assert not (set(doms) & iu.HIDDEN_DOMAINS), "hidden plumbing must not be addable"
    assert not ({"hub_mgmt", "sentinel_link", "tez_sentinel", "backup", "go2rtc", "hacs"} & set(doms))
    for dom, title, grp, blurb in iu.CATALOG:
        assert title and grp and blurb and dom.islower()
    groups = iu.catalog_view({"mqtt": 1})
    assert sum(len(g["items"]) for g in groups) == len(iu.CATALOG)
    assert next(i for g in groups for i in g["items"] if i["domain"] == "mqtt")["added"] == 1


def test_protection_rules():
    for d in ("hub_mgmt", "sentinel_link", "tez_sentinel", "backup", "frigate", "mqtt", "matter", "zha", "hacs"):
        assert not iu.can_remove(d), d
    assert iu.can_remove("tuya") and iu.can_remove("sonos")
    assert iu.can_reload("mqtt") and iu.can_reload("zha") and iu.can_reload("tuya")
    assert not iu.can_reload("hub_mgmt") and not iu.can_reload("sentinel_link") and not iu.can_reload("backup")
    assert iu.can_reconfigure("tuya", True) and not iu.can_reconfigure("tuya", False) and not iu.can_reconfigure("mqtt", True)


def test_health():
    assert iu.health("loaded", False)["ok"]
    assert iu.health("loaded", True)["level"] == "warn" and not iu.health("loaded", True)["ok"]
    assert iu.health("setup_error", False)["level"] == "bad"
    assert iu.health("setup_retry", False)["label"].startswith("Not reachable")
    assert iu.health("setup_in_progress", False)["level"] == "info"
    assert iu.health("weird_new_state", False)["label"] == "Weird new state"


@pytest.mark.parametrize("raw,expect_absent", [
    ("login failed password=hunter2 for user", "hunter2"),
    ("auth error token: abc123def456", "abc123def456"),
    ("GET http://admin:s3cr3t@192.168.1.5/x failed", "s3cr3t"),
    ("Authorization Bearer eyJhbGciOi.xxx", "eyJhbGciOi"),
    ("api_key=ZZZZ1111 invalid", "ZZZZ1111"),
    ("Authorization: Basic dXNlcjpwYXNz failed", "dXNlcjpwYXNz"),
    ("bad Bearer abcdef123456 here", "abcdef123456"),
    ('{"password": "p4ss-w0rd!"}', "p4ss-w0rd"),
])
def test_reason_scrubbed(raw, expect_absent):
    assert expect_absent not in iu.clean_reason(raw)


def test_reason_limits():
    assert iu.clean_reason(None) is None and iu.clean_reason("") is None
    assert len(iu.clean_reason("x" * 1000)) == 240 and "\n" not in iu.clean_reason("a\nb")


def test_user_input_bounds():
    assert iu.clean_user_input({"host": "10.0.0.5", "port": 80, "ssl": True, "n": None, "l": [1, "a"]}) == {"host": "10.0.0.5", "port": 80, "ssl": True, "n": None, "l": [1, "a"]}
    for bad in ({"a" * 100: 1}, {"x y": 1}, {"k": "x" * 5000}, {"k": [0] * 201}, {str(i): 1 for i in range(61)}, {"k": {"a": {"b": {"c": {"d": {"e": 1}}}}}}, {"k": object()}, {1: 2}):
        with pytest.raises(ValueError):
            iu.clean_user_input(bad)


def test_entry_view_hides_reason_when_ok_and_scrubs_when_not():
    ok = iu.entry_view("tuya", "me@x.com", "loaded", "password=zzz", False, 3, 9, True, "e1", "user", False)
    assert ok["reason"] is None and ok["name"] == "Tuya" and ok["can_remove"] and ok["can_reconfigure"] and not ok["protected"]
    bad = iu.entry_view("tuya", "me@x.com", "setup_error", "login failed password=zzz", False, 0, 0, True, "e1", "user", False)
    assert "zzz" not in bad["reason"] and bad["health"]["level"] == "bad"
    prot = iu.entry_view("frigate", "127.0.0.1:5000", "loaded", None, False, 1, 1, True, "e2", "user", False)
    assert prot["protected"] and not prot["can_remove"] and prot["can_reload"] and not prot["can_reconfigure"]
    off = iu.entry_view("sonos", "Sonos", "not_loaded", None, False, 0, 0, True, "e3", "zeroconf", True)
    assert off["disabled"] and not off["can_reload"] and not off["can_reconfigure"]
    assert iu.entry_view("zzz_unknown", "", "loaded", None, False, 0, 0, False, "e4", "user", False)["name"] == "Zzz Unknown"


def test_frigate_is_shown_as_ainvr():
    v = iu.entry_view("frigate", "127.0.0.1:5000", "loaded", None, False, 1, 1, True, "e", "user", False)
    assert v["name"] == "AINVR" and "rigate" not in v["name"]


# ---- integration diagnostics bundle (TEZ-617)
def test_integ_diag_view_keeps_only_safe_keys_and_counts():
    entry = iu.entry_view("tuya", "Home", "loaded", None, False, 2, 3, False, "e1", "user", False)
    devs = [{"id": "d1", "name": "Plug", "model": "X", "available": True, "disabled": False, "serial_number": "S123",
             "connections": [["mac", "aa:bb"]]},
            {"id": "d2", "name": "Lamp", "available": False, "disabled": False}]
    ents = [{"entity_id": "switch.plug", "state": "on", "attrs": {"token": "x"}, "disabled": False},
            {"entity_id": "light.lamp", "state": "unavailable", "disabled": False},
            {"entity_id": "sensor.x", "state": None, "disabled": True}]
    b = iu.integ_diag_view(entry, "1.2", devs, ents, "2026-12-14T00:00:00+00:00")
    flat = repr(b)
    assert "S123" not in flat and "aa:bb" not in flat and "token" not in flat
    assert b["integration"]["domain"] == "tuya" and b["integration"]["name"] == "Tuya" and b["version"] == "1.2"
    assert b["summary"] == {"devices": 2, "entities": 3, "entity_states": {"ok": 1, "unavailable": 1, "disabled": 1},
                            "devices_unavailable": 1}
    assert not b["truncated"] and set(b["devices"][0]) == set(iu._DIAG_DEVICE_KEYS)


def test_integ_diag_view_truncates():
    entry = iu.entry_view("tuya", "", "loaded", None, False, 0, 0, False, "e1", "user", False)
    ents = [{"entity_id": f"sensor.s{i}", "state": "1"} for i in range(iu.DIAG_MAX_ENTITIES + 5)]
    b = iu.integ_diag_view(entry, None, [], ents, "t")
    assert b["truncated"] and len(b["entities"]) == iu.DIAG_MAX_ENTITIES and b["summary"]["entities"] == len(ents)


# ---- USB adapter scan (TEZ-617)
def test_usb_kind():
    assert iu.usb_kind("1CF1", "0030", "") == "zigbee"
    assert iu.usb_kind("10c4", "8a2a", "") == "zigbee_zwave"
    assert iu.usb_kind("10c4", "ea60", "ITead Sonoff Zigbee 3.0 USB Dongle Plus") == "zigbee"
    assert iu.usb_kind("0658", "0200", "") == "zwave"
    assert iu.usb_kind("10c4", "ea60", "CP2102 USB to UART Bridge Controller") == "serial"


def test_dev_paths_only_paths():
    data = {"device": {"path": "/dev/serial/by-id/usb-X_123-if00", "baudrate": 115200}, "password": "/devnull-ish",
            "list": ["/dev/ttyACM0?x=1", 3], "deep": {"a": {"b": {"c": {"d": {"e": "/dev/ttyUSB9"}}}}}}
    assert iu.dev_paths(data) == {"/dev/serial/by-id/usb-X_123-if00", "/dev/ttyACM0"}


def test_usb_port_view_hides_by_id_and_skips_non_usb():
    v = iu.usb_port_view("/dev/serial/by-id/usb-ITead_Sonoff_SERIAL123-if00", "/dev/ttyUSB0", "10C4", "EA60", "ITead",
                         "Sonoff Zigbee 3.0 USB Dongle Plus", "Zigbee")
    assert v["path"] == "/dev/ttyUSB0" and "SERIAL123" not in repr(v)
    assert v["kind"] == "zigbee" and v["in_use"] and v["used_by"] == "Zigbee" and v["usb_id"] == "10c4:ea60"
    assert iu.usb_port_view("/dev/ttyS0", None, None, None, None, "n/a", None) is None
    assert iu.usb_port_view("/dev/serial/by-id/usb-x", None, "1a86", "7523", None, None, None) is None
    w = iu.usb_port_view("/dev/ttyACM1", None, "0451", "16a8", "n/a", None, None)
    assert w["name"] == "Zigbee or Thread radio" and w["manufacturer"] is None and not w["in_use"]


def test_display_name_never_shows_raw_ids():
    assert iu.display_name("frigate") == "AINVR"
    assert iu.display_name("some_vendor") == "Some Vendor"
    for d, row in iu.CATALOG_BY_DOMAIN.items():
        assert iu.display_name(d) == iu.DISPLAY_NAMES.get(d, row[1])
