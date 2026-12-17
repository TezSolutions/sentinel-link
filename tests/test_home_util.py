"""Unit tests for hub_mgmt home_util.py: Home layout storage and the old-dashboard import (TEZ-636 P2-C plan section 3.3)."""
import importlib
import json
import pathlib
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if "hmu" not in sys.modules:
    pkg = types.ModuleType("hmu")
    pkg.__path__ = [str(ROOT / "custom_components" / "hub_mgmt")]
    sys.modules["hmu"] = pkg
hu = importlib.import_module("hmu.home_util")

# = what tez-admin-dash (image repo) writes into .storage/lovelace.admin, without the marker (older nodes)
ADMIN = {"title": "Admin", "views": [
    {"title": t, "path": p, "icon": "mdi:x", "panel": True, "cards": [{"type": "iframe", "url": "/api/ingress/t-abc/"}]}
    for t, p in (("Frigate", "frigate"), ("Music Assistant", "music"), ("Matter", "matter"), ("Zigbee", "zigbee"))]}
# = tez-music-dash config()
MUSIC = {"views": [{"type": "panel", "path": "music", "title": "Music", "icon": "mdi:music", "tez_managed": True,
                    "cards": [{"type": "custom:mass-player-card", "entities": ["media_player.kitchen"]}]}]}
CUSTOMER = {"title": "Our house", "views": [
    {"title": "Main", "badges": ["sensor.outside_temp", {"entity": "person.ana"}], "cards": [
        {"type": "entities", "entities": ["light.hall", {"entity": "switch.fan"}, {"type": "divider"}, "light.hall"]},
        {"type": "vertical-stack", "cards": [{"type": "tile", "entity": "climate.living"},
                                             {"type": "grid", "cards": [{"type": "button", "entity": "scene.movie"}]}]},
        {"type": "conditional", "conditions": [{"entity": "sun.sun", "state": "below_horizon"}],
         "card": {"type": "light", "entity": "light.porch"}},
        {"type": "picture-entity", "entity": "camera.door"},
        {"type": "picture-glance", "camera_image": "camera.yard", "entities": ["lock.front"]},
        {"type": "custom:advanced-camera-card", "cameras": [{"camera_entity": "camera.door"}]},
        {"type": "custom:mushroom-light-card", "entity": "light.desk"},
        {"type": "iframe", "url": "https://example.com"},
        {"type": "markdown", "content": "hi"},
        {"type": "history-graph", "entities": ["sensor.outside_temp"]},
        {"type": "energy-usage-graph"},
        {"type": "area", "area": "kitchen"},
        {"type": "area", "area": "ghost_room"},
        {"type": "thermostat", "entity": "climate.gone"},
    ]},
    {"title": "Sections", "type": "sections", "sections": [{"type": "grid", "cards": [
        {"type": "heading", "heading": "Lights"}, {"type": "tile", "entity": "light.bed"}]}]},
    {"title": "Web", "cards": [{"type": "iframe", "url": "/x"}]},
    {"title": "Auto", "strategy": {"type": "original-states"}},
]}
EXISTS = {"sensor.outside_temp", "light.hall", "switch.fan", "climate.living", "scene.movie", "light.porch", "lock.front", "light.bed",
          "light.desk"}
exists = EXISTS.__contains__
area_exists = {"kitchen", "living"}.__contains__


def test_vendor_dashboards_are_skipped():
    for up, cfg in (("admin", ADMIN), ("dashboard-music", MUSIC), ("intercom", {"views": []})):
        r = hu.scan_dashboard(up, "x", up, cfg, exists, area_exists)
        assert r["status"] == "vendor" and not r["found"], up
    # the marker that tez-admin-dash / tez-music-dash write (step 2) is enough on its own, whatever the url
    marked = dict(ADMIN, tez_managed=True)
    assert hu.scan_dashboard("x", "x", "renamed", marked, exists, area_exists)["status"] == "vendor"
    assert hu.scan_dashboard("x", "x", "renamed", MUSIC, exists, area_exists)["status"] == "vendor"
    # without key or marker, the Admin layout still brings nothing over (iframe-only views)
    r = hu.scan_dashboard("x", "x", "renamed", ADMIN, exists, area_exists)
    assert r["status"] == "empty" and r["skipped"] == {"web page": 4} and not r["found"]
    assert "Frigate" not in json.dumps(hu.preview_row(r))


def test_customer_dashboard_scan():
    r = hu.scan_dashboard("our-house", "Our house", "our-house", CUSTOMER, exists, area_exists)
    assert r["status"] == "import" and r["views"] == 4
    assert r["found"] == ["sensor.outside_temp", "light.hall", "switch.fan", "climate.living", "scene.movie", "light.porch",
                          "lock.front", "light.bed"]
    assert r["missing"] == ["person.ana", "climate.gone"]
    assert r["rooms"] == ["kitchen"]
    assert r["skipped"] == {"camera card": 2, "chart or map": 2, "custom card": 1, "text": 1, "web page": 2}
    p = hu.preview_row(r)
    assert p["devices_found"] == 8 and p["devices_missing"] == 2 and p["rooms"] == 1
    assert set(p) == {"id", "title", "status", "views", "devices_found", "devices_missing", "rooms", "cards_skipped", "missing"}


def test_auto_and_empty():
    assert hu.scan_dashboard("default", None, None, None, exists, area_exists)["status"] == "empty"
    assert hu.scan_dashboard("default", None, None, {"strategy": {"type": "original-states"}}, exists, area_exists)["status"] == "empty"
    assert hu.scan_dashboard("d", "D", "d", {"views": [{"cards": [{"type": "markdown"}]}]}, exists, area_exists)["status"] == "empty"
    assert hu.scan_dashboard("d", "D", "d", {"views": "junk"}, exists, area_exists)["status"] == "empty"


def test_scan_is_bounded():
    deep = {"type": "entity", "entity": "light.hall"}
    for _ in range(30):
        deep = {"type": "vertical-stack", "cards": [deep]}
    r = hu.scan_dashboard("d", "D", "d", {"views": [{"cards": [deep]}]}, exists, area_exists)
    assert r["found"] == []          # deeper than the limit: ignored, no recursion error


def test_layout_validation():
    assert hu.clean_layout({"favourites": ["light.a", "light.a", "switch.b"]})["favourites"] == ["light.a", "switch.b"]
    for bad in ({"favourites": ["nope"]}, {"favourites": [1]}, {"favourites": "light.a"}, {"rooms": [{"area_id": "a b"}]},
                {"rooms": [{"x": 1}]}, {"favourites": ["light.x%d" % i for i in range(201)]}, "junk"):
        with pytest.raises(ValueError):
            hu.clean_layout(bad)
    r = hu.clean_rooms([{"area_id": "b", "order": 5, "shown": False}, {"area_id": "a", "order": 1}, {"area_id": "a"}])
    assert r == [{"area_id": "a", "shown": True, "order": 0}, {"area_id": "b", "shown": False, "order": 1}]


def test_load_store_repairs():
    st = hu.load_store({"users": {"u1": {"favourites": ["light.a"]}, "u2": {"favourites": ["bad"]}, 3: {}},
                        "household": {"favourites": ["bad"]}, "sets": [{"id": "s", "title": "S", "favourites": []}, {"x": 1}],
                        "import_done": 1})
    assert st["users"] == {"u1": {"favourites": ["light.a"], "rooms": []}} and st["household"] is None
    assert [s["id"] for s in st["sets"]] == ["s"] and st["import_done"] is True and st["version"] == 1
    assert hu.load_store(None) == hu.empty_store() and hu.load_store([1]) == hu.empty_store()


def test_effective_and_view():
    st = hu.empty_store()
    assert hu.effective(st, "u1") == ("default", {"favourites": [], "rooms": []})
    st["household"] = {"favourites": ["light.hall"], "rooms": [{"area_id": "kitchen", "shown": False, "order": 0}]}
    assert hu.effective(st, "u1")[0] == "household"
    st["users"]["u1"] = {"favourites": ["switch.fan", "light.gone"], "rooms": [{"area_id": "living", "shown": True, "order": 0},
                                                                             {"area_id": "deleted", "shown": True, "order": 1}]}
    scope, lay = hu.effective(st, "u1")
    assert scope == "me"
    v = hu.view(lay, [("kitchen", "Kitchen"), ("living", "Living room")], exists)
    assert v["favourites"] == ["switch.fan"]
    assert v["rooms"] == [{"area_id": "living", "name": "Living room", "shown": True, "order": 0},
                          {"area_id": "kitchen", "name": "Kitchen", "shown": True, "order": 1}]


def test_apply_import_household_and_sets():
    row = hu.scan_dashboard("our-house", "Our house", "our-house", CUSTOMER, exists, area_exists)
    vend = hu.scan_dashboard("admin", "Admin", "admin", ADMIN, exists, area_exists)
    st = hu.empty_store()
    st["household"] = {"favourites": ["light.desk", "light.hall"], "rooms": [{"area_id": "kitchen", "shown": False, "order": 0}]}
    new, res = hu.apply_import(st, [row, vend], "household")
    assert new["household"]["favourites"][:2] == ["light.desk", "light.hall"]
    assert len(new["household"]["favourites"]) == 9 and res == {"favourites": 7, "dashboards": 1, "target": "household"}
    assert new["household"]["rooms"] == [{"area_id": "kitchen", "shown": True, "order": 0}] and new["import_done"]
    again, res2 = hu.apply_import(new, [row], "household")      # running it again changes nothing
    assert again["household"] == new["household"] and res2["favourites"] == 0
    new, res = hu.apply_import(hu.empty_store(), [row], "sets")
    assert new["sets"][0]["id"] == "import-our-house" and new["sets"][0]["title"] == "Our house" and res["favourites"] == 8
    new2, _ = hu.apply_import(new, [row], "sets")
    assert len(new2["sets"]) == 1
    none, res = hu.apply_import(hu.empty_store(), [vend], "household")
    assert not none["import_done"] and res["dashboards"] == 0
    with pytest.raises(ValueError):
        hu.apply_import(hu.empty_store(), [row], "weird")


# ------------------------------------------------------------------------------------------------- Home tiles (room_pick)
def _r(eid, name, primary=True, dc=None):
    return {"entity_id": eid, "domain": eid.split(".")[0], "name": name, "primary": primary, "device_class": dc}


def test_room_pick_orders_by_domain_then_name_and_skips_non_primary():
    rows = [_r("switch.kettle", "Kettle"), _r("light.b", "b lamp"), _r("light.a", "A lamp"), _r("sensor.power", "Power"),
            _r("light.diag", "Diag", primary=False), _r("lock.door", "Door"), _r("binary_sensor.m", "Motion")]
    tiles, temp = hu.room_pick(rows)
    assert tiles == ["light.a", "light.b", "switch.kettle", "lock.door"]
    assert temp is None


def test_room_pick_temperature_is_first_primary_temperature_sensor():
    rows = [_r("sensor.t2", "Zed temp", dc="temperature"), _r("sensor.t1", "Air temp", dc="temperature"),
            _r("sensor.t0", "Hidden temp", primary=False, dc="temperature"), _r("sensor.h", "Humidity", dc="humidity")]
    assert hu.room_pick(rows) == ([], "sensor.t1")


def test_room_pick_caps_tiles():
    rows = [_r(f"light.l{i:03d}", f"L{i:03d}") for i in range(hu.MAX_ROOM_TILES + 10)]
    assert len(hu.room_pick(rows)[0]) == hu.MAX_ROOM_TILES
