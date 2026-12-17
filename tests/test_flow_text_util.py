"""Unit tests for hub_mgmt flow_text_util.py and discovery_util.py (TEZ-636 P2-C plan sections 3.2 and 5.2)."""
import gzip
import importlib
import json
import pathlib
import sys
import types

ROOT = pathlib.Path(__file__).resolve().parents[1]
if "hmu" not in sys.modules:   # load the pure helpers as a package without running hub_mgmt/__init__.py (needs the hub core)
    pkg = types.ModuleType("hmu")
    pkg.__path__ = [str(ROOT / "custom_components" / "hub_mgmt")]
    sys.modules["hmu"] = pkg
ft = importlib.import_module("hmu.flow_text_util")
du = importlib.import_module("hmu.discovery_util")

# Config-flow strings (en) of every integration the pinned hub core can discover (zeroconf/ssdp/dhcp/usb/bluetooth/homekit/mqtt
# matchers + the radios the product uses). Regenerate with tests/contract/flow_strings/extract.py when the pin moves.
FIXTURE = ROOT / "tests" / "fixtures" / "ha_flow_strings_2026.12.1.json.gz"


def _strings():
    d = json.load(gzip.open(FIXTURE))
    out = []

    def walk(x, path):
        if isinstance(x, dict):
            for k, v in x.items():
                walk(v, path + (k,))
        elif isinstance(x, str):
            out.append((path, x))

    walk(d["domains"], ())
    return d["ha_version"], out


def test_fixture_is_the_pinned_core():
    ver, strings = _strings()
    assert ver == "2026.12.1"
    assert len(strings) > 3000
    assert sum(1 for _, s in strings if ft.has_trace(s)) > 50, "the fixture should contain raw backend words"


def test_every_discoverable_flow_string_passes_the_gate():
    _, strings = _strings()
    bad = [(p, s, ft.sanitize(s)) for p, s in strings if ft.has_trace(ft.sanitize(s))]
    assert not bad, bad[:5]
    # and with every placeholder filled by a vendor name
    vendor = {"name": "Home Assistant Connect ZBT-1", "model": "Home Assistant SkyConnect", "host": "frigate.local",
              "url": "https://my.home-assistant.io/redirect/oauth"}
    tr = {}
    for p, s in strings:
        tr["component.%s.config.%s" % (p[0], ".".join(p[1:]))] = s
    for p, s in strings:
        if len(p) >= 4 and p[1] == "step" and p[3] in ("title", "description"):
            t = ft.flow_texts(tr, p[0], {"type": "form", "step_id": p[2], "description_placeholders": vendor})
            assert not ft.has_trace(t["title"] + t["description"]), (p, t)


def test_sanitize_words_and_articles():
    s = ft.sanitize
    assert s("Do you want to add the WLED named `{name}` to Home Assistant?") == "Do you want to add the WLED named `{name}` to the hub?"
    assert s("Home Assistant is not authorized to connect to this Samsung TV.") == "The hub is not authorized to connect to this Samsung TV."
    assert s("Select the folder where the automatic Home Assistant backup is stored.") == "Select the folder where the automatic hub backup is stored."
    assert s("Check your Home Assistant logs.") == "Check your hub logs."
    assert s("The address Home Assistant uses to reach it.") == "The address the hub uses to reach it."
    assert s("Use a new Home Assistant user.") == "Use a new hub user."
    assert s("Home Assistant's logs") == "The hub's logs"
    assert s("Home Assistant Connect ZBT-1") == "Zigbee adapter"
    assert s("Home Assistant SkyConnect") == "Zigbee adapter"
    assert s("Restart HA now") == "Restart the hub now"
    assert s("CHAIR and HAT") == "CHAIR and HAT"          # whole word only
    assert s("Frigate camera via go2rtc") == "AINVR camera via AINVR"
    assert s("Nabu Casa account") == "Tez Solutions account"
    assert s(None) == "" and s(42) == "42"


def test_sanitize_links_and_images():
    s = ft.sanitize
    assert s("See [the docs](https://www.home-assistant.io/integrations/hue) first.") == "See the docs first."
    assert s("Open [My](https://my.home-assistant.io/redirect/x) link") == "Open My link"
    assert s("Code on [GitHub](https://github.com/x/y).") == "Code on GitHub."
    assert s("Get a key at [Tuya IoT](https://iot.tuya.com).") == "Get a key at [Tuya IoT](https://iot.tuya.com)."
    assert s("Read https://www.home-assistant.io/docs now") == "Read now"
    assert s("![logo](https://brands.home-assistant.io/x.png)Pair it") == "Pair it"
    assert s('<a href="https://frigate.video/x">guide</a> here') == "guide here"
    assert "<img" not in s('<img src="x"> text')
    assert not ft.has_trace(s("[Home Assistant](https://www.home-assistant.io)"))


def test_needs_support():
    assert ft.needs_support("https://my.home-assistant.io/redirect/oauth?x=1")
    assert ft.needs_support("https://account.nabucasa.com/auth")
    assert not ft.needs_support("https://accounts.google.com/o/oauth2")
    assert not ft.needs_support(None)


def test_flow_texts_form_menu_abort_errors():
    tr = {
        "component.wled.config.flow_title": "{name}",
        "component.wled.config.step.zeroconf_confirm.title": "Discovered WLED",
        "component.wled.config.step.zeroconf_confirm.description": "Do you want to add the WLED named `{name}` to Home Assistant? [Docs](https://www.home-assistant.io/x)",
        "component.wled.config.step.user.data.host": "Host",
        "component.wled.config.step.user.data_description.host": "Hostname or IP address of your WLED.",
        "component.wled.config.error.cannot_connect": "Failed to connect",
        "component.wled.config.abort.already_configured": "Device is already configured",
        "component.wled.config.step.pick.menu_options.a": "Use Home Assistant Cloud",
    }
    t = ft.flow_texts(tr, "wled", {"type": "form", "step_id": "zeroconf_confirm", "description_placeholders": {"name": "Home Assistant Yellow"}})
    assert t["title"] == "Discovered WLED"
    assert t["description"] == "Do you want to add the WLED named `hub` to the hub? Docs"
    tr["component.wled.config.step.docs.description"] = "Read [the guide]({docs}) first."
    t = ft.flow_texts(tr, "wled", {"type": "form", "step_id": "docs", "description_placeholders": {"docs": "https://www.home-assistant.io/x"}})
    assert t["description"] == "Read the guide first."
    t = ft.flow_texts(tr, "wled", {"type": "form", "step_id": "docs", "description_placeholders": {"docs": "https://kb.wled.me/x"}})
    assert t["description"] == "Read [the guide](https://kb.wled.me/x) first."
    t = ft.flow_texts(tr, "wled", {"type": "form", "step_id": "user", "fields": ["host", "port"], "errors": {"base": "cannot_connect", "x": "nope"}})
    assert t["fields"]["host"] == {"label": "Host", "help": "Hostname or IP address of your WLED."}
    assert t["fields"]["port"]["label"] == "Port"
    assert t["errors"]["base"] == "Failed to connect" and t["errors"]["x"]
    assert t["title"] == ""        # flow_title "{name}" with no name
    t = ft.flow_texts(tr, "wled", {"type": "abort", "reason": "already_configured"})
    assert t["abort"] == "Device is already configured"
    assert ft.flow_texts(tr, "wled", {"type": "abort", "reason": "weird_thing"})["abort"] == "Weird thing"
    t = ft.flow_texts(tr, "wled", {"type": "menu", "step_id": "pick", "menu_options": ["a", "b_c"]})
    assert t["menu"] == {"a": "Use the Sentinel app", "b_c": "B c"}
    t = ft.flow_texts(tr, "wled", {"type": "form", "step_id": "user"}, overrides={"wled": {"user": {"title": "Add a WLED light strip"}}})
    assert t["title"] == "Add a WLED light strip"


def test_schema_keys():
    top, secs = ft.schema_keys([{"name": "host", "type": "string"}, {"name": "adv", "type": "expandable", "schema": [{"name": "port"}]}, "junk"])
    assert top == ["host"] and secs == {"adv": ["port"]}


def test_discovery_kind_and_names():
    assert du.kind("zeroconf", "cast") == "network" and du.kind("ssdp", "x") == "network" and du.kind("dhcp", "x") == "network"
    assert du.kind("homekit", "homekit_controller") == "network"
    assert du.kind("usb", "homeassistant_sky_connect") == "zigbee" and du.kind("usb", "zha") == "zigbee"
    assert du.kind("bluetooth", "x") == "bluetooth" and du.kind("usb", "x") == "usb" and du.kind(None, "matter") == "matter"
    # vendor names are never shown
    v = du.flow_view({"flow_id": "f1", "handler": "frigate", "context": {"source": "zeroconf", "title_placeholders": {"name": "Frigate"}, "unique_id": "u"}}, 5)
    assert v["name"] == "AINVR camera system" and "handler" not in v and v["can_ignore"] and v["first_seen"] == 5 and v["title"] == v["name"]
    v = du.flow_view({"flow_id": "f2", "handler": "homeassistant_sky_connect", "context": {"source": "usb", "title_placeholders": {"name": "Home Assistant Connect ZBT-1"}}}, None)
    assert v["name"] == "Zigbee adapter" and v["kind"] == "zigbee" and v["found_by"] == "Zigbee" and not v["can_ignore"]
    v = du.flow_view({"flow_id": "f3", "handler": "cast", "context": {"source": "zeroconf", "title_placeholders": {"name": "Living room TV"}}}, None, superadmin=True)
    assert v["name"] == "Living room TV" and v["type_name"] == "Google Cast device" and v["handler"] == "cast"
    v = du.flow_view({"flow_id": "f4", "handler": "someunknown_thing", "context": {"source": "bluetooth"}}, None)
    assert v["name"] == "Device (Bluetooth)" and v["found_by"] == "Bluetooth"
    v = du.flow_view({"flow_id": "f5", "handler": "esphome", "context": {"source": "zeroconf", "title_placeholders": {"name": "Home Assistant Voice 0a1b"}}}, None)
    assert v["name"] == "Voice assistant 0a1b"
    for h in list(du.DISPLAY) + ["sonos", "hue", "tuya"]:
        assert not ft.has_trace(du.type_name(h, "network")), h


def test_track_first_seen():
    seen, ch = du.track_first_seen({}, ["a|1"], 1000)
    assert seen == {"a|1": [1000, 1000]} and ch
    seen, ch = du.track_first_seen(seen, ["a|1"], 1500)
    assert seen["a|1"] == [1000, 1000] and not ch           # polling does not save
    seen, ch = du.track_first_seen(seen, ["a|1"], 1000 + 3600)
    assert seen["a|1"] == [1000, 4600] and ch
    seen, ch = du.track_first_seen(seen, [], 4600 + 86400)   # gone for a day: kept (restart / rescan)
    assert "a|1" in seen and not ch
    seen, ch = du.track_first_seen(seen, [], 4600 + 31 * 86400)
    assert seen == {} and ch
    seen, ch = du.track_first_seen({"bad": 3}, [], 1)
    assert seen == {} and ch
    assert du.flow_key({"handler": "cast", "flow_id": "x", "context": {"unique_id": "u"}}) == "cast|u"
    assert du.flow_key({"handler": "cast", "flow_id": "x", "context": {}}) == "cast|x"


def test_ignored_view():
    v = du.ignored_view("e1", "frigate", "Frigate", 1700000000.5)
    assert v["name"] == "AINVR camera system" and v["ignored_at"] == 1700000000 and "handler" not in v
    v = du.ignored_view("e2", "cast", "Kitchen speaker", None, superadmin=True)
    assert v["name"] == "Kitchen speaker" and v["handler"] == "cast"
    assert du.ignored_view("e3", "esphome", "Home Assistant Voice", None)["name"] == "Voice assistant"
