"""Unit tests for hub_mgmt/notify_util.py (notification types, URL and backend-name stripping, raw text for the vendor only)."""
import datetime, importlib.util, json, pathlib, re, sys

HM = pathlib.Path(__file__).resolve().parents[1] / "custom_components" / "hub_mgmt"
sys.path.insert(0, str(HM))     # notify_util imports integ_util stand-alone


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


nu = _load("notify_util_t", HM / "notify_util.py")
BACKEND = re.compile(r"home assistant|home-assistant\.io|frigate|hass", re.I)
T = datetime.datetime(2026, 12, 14, 10, 0, tzinfo=datetime.timezone.utc)
DOMS = {"frigate", "zha", "mqtt", "homeassistant", "recorder", "http"}


def n(nid, msg, title="t"):
    return {"notification_id": nid, "message": msg, "title": title, "created_at": T}


def test_hub_failed_login_maps_to_sign_in_with_address():
    it = nu.map_notification(n("http-login", "Login attempt or request with invalid authentication from host.lan (192.168.1.50). See the log for details.",
                               "Login attempt failed"), role="admin", domains=DOMS)
    assert it == {"id": nu.public_id("http-login"), "ts": T.isoformat(), "type": "sign_in", "key": "failed_sign_in",
                  "args": {"address": "192.168.1.50"}, "target": "sign_in_history"}


def test_ip_ban_and_ipv6_address():
    it = nu.map_notification(n("ip-ban", "Too many login attempts from 2001:db8::5"), role="admin", domains=DOMS)
    assert it["type"] == "sign_in" and it["key"] == "address_blocked"
    it = nu.map_notification(n("http-login", "Login attempt ... from x (2001:db8::5). See the log"), role="admin", domains=DOMS)
    assert it["args"]["address"] == "2001:db8::5"


def test_sentinel_login_alerts_use_the_history_entry():
    entries = {7: {"seq": 7, "ip": "100.64.0.9", "kind": "signin"}, 8: {"seq": 8, "ip": "10.1.1.1", "kind": "support_bundle"}}
    get = entries.get
    for nid, key, addr in (("sentinel_login_failed_7", "failed_sign_in", "100.64.0.9"), ("sentinel_login_new_ip_7", "new_sign_in", "100.64.0.9"),
                           ("sentinel_login_support_7", "support_access", "100.64.0.9"), ("sentinel_login_support_8", "support_file_downloaded", "10.1.1.1")):
        it = nu.map_notification(n(nid, "Asha signed in from a new address"), role="admin", domains=DOMS, login_entry=get)
        assert (it["type"], it["key"], it["args"].get("address"), it["target"]) == ("sign_in", key, addr, "sign_in_history"), nid


def test_discovery():
    it = nu.map_notification(n("config_entry_discovery", "We have discovered new devices on your network. [Check it out](/config/integrations)."),
                             role="admin", domains=DOMS)
    assert (it["type"], it["key"], it["target"], it["args"]) == ("discovery", "new_devices_found", "integrations", {})


def test_other_strips_links_and_backend_names():
    msg = ("The Frigate integration needs an update. See [the docs](https://www.home-assistant.io/integrations/frigate) or "
           "https://github.com/blakeblackshear/frigate-hass-integration and <a href=\"https://x.y\">this page</a>. "
           "Restart Home Assistant from /config/system. Visit home-assistant.io/blog. hass.io and HassOS too.")
    it = nu.map_notification(n("frigate_update_needed", msg, "Frigate"), role="admin", domains=DOMS)
    assert it["type"] == "other" and it["key"] == "component_message" and it["target"] is None
    assert it["args"]["component"] == "AINVR"
    txt = it["args"]["text"]
    assert not re.search(r"https?://|www\.|/config/|\.io\b", txt), txt
    assert not BACKEND.search(json.dumps(it)), txt
    assert "the docs" in txt and "this page" in txt and "AINVR" in txt
    assert "raw" not in it


def test_raw_title_and_message_only_for_the_vendor():
    msg = "Frigate at https://www.home-assistant.io"
    for role in ("admin", "homeowner", "installer"):
        assert "raw" not in nu.map_notification(n("x", msg, "Frigate"), role=role, domains=DOMS)
    it = nu.map_notification(n("x", msg, "Frigate"), role="superadmin", domains=DOMS)
    assert it["raw"] == {"title": "Frigate", "message": msg}


def test_component_of_picks_the_longest_domain_and_hides_the_hub_name():
    assert nu.component_of("zha_offline_3", {"zha", "z"}) == "zha"
    assert nu.component_of("nothing", DOMS) is None
    it = nu.map_notification(n("homeassistant_check_config", "Invalid config"), role="admin", domains=DOMS)
    assert it["args"]["component"] == "Hub"
    it = nu.map_notification(n("frigate_note", "x"), role="admin", domains=set())     # not loaded, still known by its display name
    assert it["args"]["component"] == "AINVR"
    assert nu.clean_text("Home Assistant (hass) will reload") == "The hub will reload"
    it = nu.map_notification(n("random", "hi"), role="admin", domains=DOMS)
    assert it["args"]["component"] is None


def test_public_id_is_opaque_and_stable():
    a = nu.public_id("frigate_update_needed")
    assert a == nu.public_id("frigate_update_needed") and a != nu.public_id("frigate_other")
    assert a.startswith("n") and len(a) == 17 and "frigate" not in a


def test_clean_text_bounds_and_empty():
    assert nu.clean_text(None) == "" and nu.clean_text("") == ""
    assert len(nu.clean_text("a " * 1000)) <= nu.MAX_TEXT
    assert nu.clean_text("**Bold** _x_ `code`") == "Bold x code"
