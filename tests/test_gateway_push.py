"""Gateway notify path: sealing, relay body, relay URL and credential checks; audit log (TEZ-640 P1-3)."""
import json
import os
import pathlib
import sys

import pytest

GW = pathlib.Path(__file__).parents[1] / "custom_components/sentinel_link/gateway"
sys.path.insert(0, str(GW))
pytest.importorskip("cryptography")
import audit as A  # noqa: E402
import push  # noqa: E402

WID = "a" * 64
HA_BODY = {"message": "Front door opened", "title": "Door", "data": {"tag": "door"}, "push_token": "fcm-token-x",
           "registration_info": {"app_id": "solutions.tez.homesentinel", "app_version": "0.1", "webhook_id": WID}}


def test_sealed_by_default_relay_sees_no_text():
    key = push.new_key()
    body, sealed = push.build_relay_body(HA_BODY, WID, key, True)
    assert sealed
    d = json.loads(body)
    assert set(d) == {"push_token", "registration_info", "enc"}
    assert b"Front door" not in body and b"Door" not in body and b"tag" not in body
    plain = json.loads(push.open_sealed(key, push.b64u_dec(d["enc"]), WID.encode()))
    assert plain == {"message": "Front door opened", "title": "Door", "data": {"tag": "door"}}


def test_seal_bound_to_webhook_id():
    key = push.new_key()
    d = json.loads(push.build_relay_body(HA_BODY, WID, key, True)[0])
    with pytest.raises(Exception):
        push.open_sealed(key, push.b64u_dec(d["enc"]), b"b" * 64)       # replay to another device fails


def test_s4_envelope_format():
    """nonce(12) || ciphertext+tag(16), base64url without padding: what the Home Sentinel app's PushEnvelope opens."""
    key = push.new_key()
    pt = b'{"message":"x"}'
    sealed = push.seal(key, pt, WID.encode())
    assert len(sealed) == 12 + len(pt) + 16
    enc = push.b64u(sealed)
    assert "=" not in enc and "+" not in enc and "/" not in enc


def test_plain_when_seal_off():
    body, sealed = push.build_relay_body(HA_BODY, WID, push.new_key(), False)
    d = json.loads(body)
    assert not sealed and d["message"] == "Front door opened" and "enc" not in d


def test_relay_always_gets_the_bound_webhook_id():
    evil = {**HA_BODY, "registration_info": {**HA_BODY["registration_info"], "webhook_id": "other"}}
    d = json.loads(push.build_relay_body(evil, WID, None, False)[0])
    assert d["registration_info"]["webhook_id"] == WID


def test_size_fits_fcm_for_about_2_9kb():
    key = push.new_key()
    body, _ = push.build_relay_body({**HA_BODY, "message": "x" * 2800, "data": None}, WID, key, True)
    assert len(body) <= push.FCM_DATA_LIMIT
    body, _ = push.build_relay_body({**HA_BODY, "message": "x" * 3200}, WID, key, True)
    assert len(body) > push.FCM_DATA_LIMIT


@pytest.mark.parametrize("url,ok", [
    ("https://push.tezsolutions.in/v1/push", True),   # what the app registers
    ("https://api.tezsolutions.in/push/v1/send", False),   # retired default
    ("http://push.tezsolutions.in/push", False),
    ("https://evil.example/push", False),
    ("https://user:pw@push.tezsolutions.in/push", False),
    ("https://push.tezsolutions.in.evil.example/push", False),
    ("https://127.0.0.1/push", False),
    (None, False),
])
def test_relay_url_allowlist(url, ok):
    assert (push.relay_url_ok(url, push.DEFAULT_RELAY_HOSTS) is None) == ok


@pytest.mark.parametrize("saved,want", [
    (["api.tezsolutions.in"], ["push.tezsolutions.in"]),                       # a hub that saved the old default
    (["api.tezsolutions.in", "push.tezsolutions.in"], ["push.tezsolutions.in"]),
    (["relay.p1gw.test"], ["relay.p1gw.test"]),                                # set by hand: unchanged
    ([], []),                                                                  # relay turned off: stays off
])
def test_saved_retired_relay_host_is_replaced(saved, want):
    assert push.current_relay_hosts(saved) == want


def test_credential_format():
    assert push.credential_ok("node-abc.s3cr3t-value")
    assert not push.credential_ok("s3cr3tvalue")                 # bare secret (S4 finding 16)
    assert not push.credential_ok("node.abc def")
    assert push.relay_headers("n.s")["Authorization"] == "Bearer n.s"
    assert "Authorization" not in push.relay_headers(None)


# ------------------------------------------------------------------ audit
def test_audit_row_never_carries_values(tmp_path):
    r = A.row(actor_id="u", actor="Kid", role="child", kind="deny", command="call_service", result="denied:unauthorized",
              detail={"domain": "lock", "service": "unlock", "service_data": {"code": "1234"}, "template": "{{x}}",
                      "n_targets": 1})
    assert r["detail"] == {"domain": "lock", "service": "unlock", "n_targets": 1}
    assert "1234" not in json.dumps(r)


def test_audit_append_read_rotate(tmp_path):
    log = A.AuditLog(str(tmp_path / "a.jsonl"), max_bytes=400, keep=2)
    for i in range(20):
        log.write([A.row(actor_id="u", actor="A", role="agent", kind="agent", command=f"c{i}", result="passed")])
    rows = log.read(limit=5)
    assert [r["command"] for r in rows] == ["c19", "c18", "c17", "c16", "c15"]
    assert os.path.exists(str(tmp_path / "a.jsonl.1"))
    assert not os.path.exists(str(tmp_path / "a.jsonl.3"))
    assert oct(os.stat(tmp_path / "a.jsonl").st_mode & 0o777) == "0o600"
    assert all(r["kind"] == "agent" for r in log.read(kind="agent"))
