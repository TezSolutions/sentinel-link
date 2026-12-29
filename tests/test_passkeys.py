"""Passkeys as the second step (TEZ-1018): the parts that need no hub.  The check itself: tools/tez_passkey/test_tez_passkey.py; everything
together, on a real hub with the real portal: tests/lab_second_step_idp.sh <image checkout> <hub image> e2e_passkeys."""
import asyncio
import importlib.util
import pathlib
import re
import subprocess
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CC = next((p for p in (ROOT / "custom_components", ROOT / "HA/config/custom_components") if (p / "hub_mgmt").is_dir()), None)
if CC is None:
    pytest.skip("integrations not next to the tests", allow_module_level=True)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


@pytest.fixture(scope="module")
def page():
    pytest.importorskip("aiohttp")
    before = dict(sys.modules)
    sys.modules["homeassistant"] = types.ModuleType("homeassistant")
    sys.modules["homeassistant.core"] = core = types.ModuleType("homeassistant.core"); core.HomeAssistant = object
    yield _load("passkey_page_t", CC / "sentinel_link/api/passkey_page.py")
    for n in ("homeassistant", "homeassistant.core"):
        sys.modules.pop(n, None)
        if n in before:
            sys.modules[n] = before[n]


@pytest.mark.skipif(not (ROOT / "tools/tez_passkey").is_dir(), reason="tools not next to the tests")
def test_hub_copy_of_the_check_matches_the_pin():
    t = ROOT / "tools/tez_passkey"
    r = subprocess.run([sys.executable, str(t / "check_copy.py"), str(CC / "hub_mgmt/tez_passkey.py"), str(t / "tez_passkey.sha256")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_every_change_is_in_the_history_and_always_alerts():
    ll = _load("login_log_t", CC / "hub_mgmt/login_log.py"); log = ll.LoginLog()
    log.set_settings({"alerts": {"failed": False, "new_ip": False, "support": False}})
    kw = dict(kind="identity", user_id="u1", username="gina", name="Gina", role="homeowner", door="portal", ip=None, method="passkey")
    a = log.append(outcome="passkey_added", item="Phone", **kw); b = log.append(outcome="passkey_removed", item="Phone", by="Owner", **kw)
    assert a["outcome"] == "passkey_added" and a["item"] == "Phone" and b["by"] == "Owner" and log.verify()["ok"]
    assert log.alert_kinds(a) == log.alert_kinds(b) == ["passkey"]
    assert ll.alert_text(a, "passkey", "Home")[0] == "Passkey added" and "added to the account of Gina on Home." in ll.alert_text(a, "passkey", "Home")[1]
    assert "removed from the account of Gina on Home by Owner." in ll.alert_text(b, "passkey", "Home")[1]
    e = log.append(**{**kw, "kind": "signin"}, outcome="success"); assert log.alert_kinds(e) == []


CHROME = "Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36"
IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1"


@pytest.mark.parametrize("ua,yes", [(CHROME, True), (IPHONE, True), (CHROME.replace("Android 16", "Android 16; wv"), False), (IPHONE.replace(" Safari/604.1", ""), False), ("", True)])
def test_link_page_offers_a_passkey_only_where_it_can_work(page, ua, yes):
    assert page.offers(types.SimpleNamespace(headers={"User-Agent": ua})) is yes


def test_link_page_without_hub_mgmt_passkeys_keeps_the_code(page):
    hass, req = types.SimpleNamespace(data={"hub_mgmt": {}}), types.SimpleNamespace(headers={"User-Agent": CHROME}, host="lab.portal.tezsolutions.in")
    assert asyncio.run(page.page_options(hass, req, object(), "t")) is None and asyncio.run(page.page_check(hass, req, object(), "t", "{}")) is False
    assert asyncio.run(page.page_check(hass, req, object(), "t", "not json")) is False


def test_link_page_parts_cannot_break_out_of_the_page(page):
    out, nonce = page.page_parts({"challenge": "</script><script>alert(1)</script>", "allowCredentials": []}, '<input type="hidden" name="ticket" value="t">', first=True)
    assert "</script><script>alert" not in out and re.search(rf'<script nonce="{re.escape(nonce)}">', out) and out.count("<script") == 2
    assert page.page_parts({}, "", first=True)[1] != nonce
