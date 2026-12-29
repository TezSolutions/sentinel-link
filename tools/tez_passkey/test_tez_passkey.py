"""The passkey check against a passkey in software that also cheats (TEZ-1018).

    python3 -m pytest -q tools/tez_passkey/test_tez_passkey.py
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("fido2")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tez_passkey as t  # noqa: E402
from soft_key import SoftKey, b64, raw  # noqa: E402

RP, OTHER = "node-a.portal.tezsolutions.in", "node-b.portal.tezsolutions.in"


class Clock:
    now = 1_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def pk():
    p = t.Passkeys(clock=Clock())
    p.clock = p._clock
    return p


def add(pk, key, user="u1", rp=RP, taken=(), **cheat):
    o = pk.begin_add(user_id=user, name=user, display="Person", rp_id=rp, rp_name="Home", keys=[], bound="s1")
    return pk.finish_add(key.create(json.loads(json.dumps(o)), **cheat), user_id=user, rp_id=rp, taken=set(taken), bound="s1")


def ask(pk, recs, user="u1", rp=RP, purpose="signin", bound="s1"):
    return json.loads(json.dumps(pk.begin_use(purpose, user_id=user, rp_id=rp, keys=recs, bound=bound)))


def use(pk, answer, recs, user="u1", rp=RP, purpose="signin", bound="s1"):
    return pk.finish_use(answer, purpose, user_id=user, rp_id=rp, keys=recs, bound=bound)


def refused(code, fn, *a, **k):
    with pytest.raises(t.PasskeyError) as e:
        fn(*a, **k)
    assert e.value.code == code, (e.value.code, str(e.value))


@pytest.mark.parametrize("alg", [-7, -8, -257])
def test_add_and_use(pk, alg):
    key = SoftKey(alg)
    rec = add(pk, key)
    assert rec["rp_id"] == RP and rec["synced"] is True and rec["transports"] == ["internal", "hybrid"] and json.dumps(rec)
    for _ in range(2):
        assert use(pk, key.get(ask(pk, [rec])), [rec]) == {"id": rec["id"], "count": 0, "synced": True}


def test_options(pk):
    rec = add(pk, SoftKey())
    o = pk.begin_add(user_id="u1", name="u1", display="", rp_id=RP, rp_name="Home", keys=[rec])
    assert o["rp"] == {"id": RP, "name": "Home"} and o["attestation"] == "none" and [p["alg"] for p in o["pubKeyCredParams"]] == [-7, -8, -257]
    assert o["authenticatorSelection"]["userVerification"] == "required" and "authenticatorAttachment" not in o["authenticatorSelection"]
    assert [c["id"] for c in o["excludeCredentials"]] == [rec["id"]] and len(raw(o["challenge"])) == 32 and "u1" not in raw(o["user"]["id"]).decode("latin1")
    g = ask(pk, [rec])
    assert g["rpId"] == RP and g["userVerification"] == "required" and [c["id"] for c in g["allowCredentials"]] == [rec["id"]]
    assert g["challenge"] != ask(pk, [rec])["challenge"]


def test_two_passkeys_each_works_and_a_removed_one_does_not(pk):
    a, b = SoftKey(), SoftKey(-257)
    ra, rb = add(pk, a), add(pk, b)
    assert use(pk, a.get(ask(pk, [ra, rb])), [ra, rb])["id"] == ra["id"] and use(pk, b.get(ask(pk, [ra, rb])), [ra, rb])["id"] == rb["id"]
    o = ask(pk, [ra, rb])
    refused("refused", use, pk, a.get(o), [rb])                                 # removed while the question was open
    refused("refused", use, pk, a.get(ask(pk, [rb])), [rb])


def test_a_challenge_works_once_and_not_late(pk):
    key = SoftKey(); rec = add(pk, key)
    ans = key.get(ask(pk, [rec])); use(pk, ans, [rec]); refused("expired", use, pk, ans, [rec])
    o = ask(pk, [rec]); refused("refused", use, pk, key.get(o, flags=0x01), [rec]); refused("expired", use, pk, key.get(o), [rec])        # a failed try uses it up as well
    o = ask(pk, [rec]); pk.clock.now += t.TTL - 1; use(pk, key.get(o), [rec])
    o = ask(pk, [rec]); pk.clock.now += t.TTL; refused("expired", use, pk, key.get(o), [rec])
    refused("expired", use, pk, key.get(ask(pk, [rec]), challenge=b64(b"x" * 32)), [rec])


@pytest.mark.parametrize("change", [{"user": "u2"}, {"purpose": "step"}, {"bound": "s2"}, {"rp": OTHER}])
def test_a_challenge_belongs_to_one_person_purpose_sign_in_and_address(pk, change):
    key = SoftKey(); rec = add(pk, key); key.handle = None
    recs = [rec, {**rec, "rp_id": OTHER}]
    refused("expired", use, pk, key.get(ask(pk, [rec])), recs, **change)


@pytest.mark.parametrize("cheat", [
    {"origin": "https://" + OTHER}, {"origin": "https://tezsolutions.in"}, {"origin": "https://x." + RP}, {"origin": "http://" + RP}, {"origin": "https://" + RP + ":8443"},
    {"origin": "https://" + RP + "/"}, {"origin": "https://" + RP + ".evil.example"}, {"rp_id": OTHER, "origin": "https://" + RP}, {"rp_id": "tezsolutions.in", "origin": "https://" + RP},
    {"crossOrigin": True}, {"topOrigin": "https://app.tezsolutions.in"}])
def test_only_this_exact_address(pk, cheat):
    key = SoftKey(); rec = add(pk, key)
    refused("refused", use, pk, key.get(ask(pk, [rec]), **cheat), [rec])
    refused("refused", add, pk, SoftKey(), **cheat)


def test_the_person_must_have_been_checked(pk):
    key = SoftKey(); rec = add(pk, key)
    refused("refused", use, pk, key.get(ask(pk, [rec]), flags=0x19), [rec]); refused("refused", use, pk, key.get(ask(pk, [rec]), flags=0x1C), [rec])
    refused("refused", add, pk, SoftKey(), flags=0x59)


def test_wrong_kind_signature_and_key(pk):
    key = SoftKey(); rec = add(pk, key)
    refused("refused", use, pk, key.get(ask(pk, [rec]), kind="webauthn.create"), [rec]); refused("refused", add, pk, SoftKey(), kind="webauthn.get")
    a = key.get(ask(pk, [rec])); s = bytearray(raw(a["response"]["signature"])); s[-1] ^= 1; a["response"]["signature"] = b64(bytes(s)); refused("refused", use, pk, a, [rec])
    thief = SoftKey(); thief.id = key.id; refused("refused", use, pk, thief.get(ask(pk, [rec])), [rec])
    refused("refused", use, pk, key.get(ask(pk, [rec]), handle=t.user_handle("u2")), [rec])
    refused("refused", add, pk, SoftKey(-36))
    refused("exists", add, pk, key, taken=[rec["id"]])


def test_add_and_use_challenges_do_not_mix(pk):
    key = SoftKey(); rec = add(pk, key)
    o = pk.begin_add(user_id="u1", name="u1", display="", rp_id=RP, rp_name="", keys=[], bound="s1")
    refused("expired", use, pk, key.get({**o, "rpId": RP}), [rec], purpose="signin")


def test_counter(pk):
    key = SoftKey(count=5); rec = add(pk, key); assert rec["count"] == 6
    copy_ = copy.copy(key)
    rec["count"] = use(pk, key.get(ask(pk, [rec])), [rec])["count"]; assert rec["count"] == 7
    refused("copied", use, pk, copy_.get(ask(pk, [rec])), [rec])


def test_passkeys_of_another_address_are_not_offered(pk):
    rec = add(pk, SoftKey(), rp=OTHER)
    assert pk.begin_use("signin", user_id="u1", rp_id=RP, keys=[rec]) is None and pk.begin_use("signin", user_id="u1", rp_id=RP, keys=[]) is None


@pytest.mark.parametrize("bad", [None, 5, "x", [], {}, {"id": "a"}, {"id": "a", "response": 5}, {"id": "a", "response": {}}, {"id": 7, "response": {"clientDataJSON": "e30", "authenticatorData": "e30", "signature": "e30"}},
                                 {"id": "a", "response": {"clientDataJSON": "%%%", "authenticatorData": "!!", "signature": "??"}}, {"id": "YQ", "response": {"clientDataJSON": "e30", "authenticatorData": "e30", "signature": "e30"}},
                                 {"id": "YQ", "response": {"clientDataJSON": "A" * 9000, "authenticatorData": "e30", "signature": "e30"}}])
def test_rubbish_is_refused_quietly(pk, bad):
    rec = add(pk, SoftKey())
    refused("refused", use, pk, bad, [rec])
    refused("refused", pk.finish_add, bad, user_id="u1", rp_id=RP, taken=set())


def test_open_challenges_are_limited(pk):
    rec = add(pk, SoftKey())
    for _ in range(50):
        ask(pk, [rec])
    assert len(pk._open) == t.MAX_OPEN_PER_USER
    for i in range(t.MAX_OPEN + 50):
        ask(pk, [rec], user=f"p{i}")
    assert len(pk._open) == t.MAX_OPEN
    pk.forget("p2049"); assert not any(v["user_id"] == "p2049" for v in pk._open.values())
    pk.clock.now += t.TTL; ask(pk, [rec]); assert len(pk._open) == 1


def test_without_the_library_nothing_is_offered(pk, monkeypatch):
    rec = add(pk, SoftKey()); monkeypatch.setattr(t, "_LIB", False)
    assert not t.available() and pk.begin_use("signin", user_id="u1", rp_id=RP, keys=[rec]) is None


def test_file_matches_its_pin():
    r = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "check_copy.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
