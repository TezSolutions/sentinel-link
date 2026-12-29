"""Unit tests for api/tokens.py (pure Python)."""
import base64
import hashlib
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "custom_components/sentinel_link/api"))
import tokens as T  # noqa: E402

VER = "A" * 64
CHAL = base64.urlsafe_b64encode(hashlib.sha256(VER.encode()).digest()).rstrip(b"=").decode()


def book_with_app():
    b = T.TokenBook()
    assert b.save_client("com.acme.app", "Acme", ["com.acme.app://cb", "https://acme.example/cb"]) == []
    return b


# ---------------------------------------------------------------- PKCE / redirect URIs
def test_pkce_roundtrip_and_rejects():
    assert T.valid_challenge(CHAL) and T.pkce_ok(VER, CHAL)
    assert not T.pkce_ok("B" * 64, CHAL)
    assert not T.pkce_ok("short", CHAL)                       # RFC 7636: 43-128 chars
    assert not T.valid_challenge("x" * 10) and not T.valid_challenge(None)


@pytest.mark.parametrize("uri,ok", [
    ("com.acme.app://cb", True), ("my-app://cb", True), ("https://a.example/cb", True),
    ("http://localhost:8080/cb", True), ("http://127.0.0.1/cb", True),
    ("http://evil.example/cb", False), ("javascript:alert(1)", False), ("data:text/html,x", False),
    ("file:///etc/passwd", False), ("myapp://cb", False), ("https://a.example/cb#frag", False),
    ("", False), ("https:///nohost", False), ("https://a.example/ cb", False), ("/relative", False),
])
def test_redirect_uri_rules(uri, ok):
    assert (T.validate_redirect_uri(uri) is None) is ok


def test_client_registration_validation_and_limits():
    b = T.TokenBook()
    assert b.save_client("x", "n", ["com.a.b://c"])                        # id too short
    assert b.save_client("good.id", "", ["com.a.b://c"])                   # empty name
    assert b.save_client("good.id", "n", [])                              # no redirect
    assert b.save_client("good.id", "n", ["http://evil.example/"])        # bad redirect
    assert b.save_client("good.id", "n", ["com.a.b://c"]) == []
    assert b.redirect_ok("good.id", "com.a.b://c") and not b.redirect_ok("good.id", "com.a.b://other")
    assert not b.redirect_ok("nope", "com.a.b://c")


# ---------------------------------------------------------------- authorization code
def test_code_flow_single_use_and_bound():
    b = book_with_app()
    code = b.new_code("com.acme.app", "com.acme.app://cb", CHAL, "u1")
    assert b.redeem_code(code, "com.acme.app", "com.acme.app://cb", VER)["user_id"] == "u1"
    assert b.redeem_code(code, "com.acme.app", "com.acme.app://cb", VER) is None      # single use
    # wrong verifier / client / redirect all consume the code too
    for args in (("com.acme.app", "com.acme.app://cb", "B" * 64), ("other", "com.acme.app://cb", VER),
                 ("com.acme.app", "https://acme.example/cb", VER)):
        c = b.new_code("com.acme.app", "com.acme.app://cb", CHAL, "u1")
        assert b.redeem_code(c, *args) is None
        assert b.redeem_code(c, "com.acme.app", "com.acme.app://cb", VER) is None


def test_code_expires():
    b = book_with_app()
    code = b.new_code("com.acme.app", "com.acme.app://cb", CHAL, "u1", now=1000)
    assert b.redeem_code(code, "com.acme.app", "com.acme.app://cb", VER, now=1000 + T.CODE_TTL + 1) is None


# ---------------------------------------------------------------- sessions: access + refresh
def test_session_access_then_refresh_rotation_and_replay():
    b = book_with_app()
    s = b.issue_session("u1", "com.acme.app", now=1000)
    assert b.authenticate(s["access_token"], now=1001)["user_id"] == "u1"
    assert b.authenticate(s["refresh_token"], now=1001) is None                        # refresh is not an API credential
    assert b.authenticate(s["access_token"], now=1000 + T.ACCESS_TTL + 1) is None      # access expires
    assert b.tokens[s["refresh_id"]]["expires"] is None                                # refresh never expires
    r1 = b.refresh(s["refresh_token"], "com.acme.app", now=5000)
    assert r1 and r1["refresh_token"] != s["refresh_token"]
    assert b.refresh(s["refresh_token"], "com.acme.app", now=5000 + 5)                  # inside grace: lost response retry
    assert b.refresh(s["refresh_token"], "com.acme.app", now=5000 + T.REFRESH_GRACE + 5) is None
    assert s["refresh_id"] not in b.tokens                                              # replay after grace revokes the session
    assert b.refresh(r1["refresh_token"], "com.acme.app", now=9999) is None


def test_refresh_requires_matching_client_and_valid_secret():
    b = book_with_app()
    s = b.issue_session("u1", "com.acme.app")
    assert b.refresh(s["refresh_token"], "someone.else") is None
    forged = s["refresh_token"][:-3] + "AAA"
    assert b.refresh(forged, "com.acme.app") is None
    assert b.refresh(s["refresh_token"], "com.acme.app")


def test_revoking_session_kills_its_access_tokens():
    b = book_with_app()
    s = b.issue_session("u1", "com.acme.app")
    b.revoke(s["refresh_id"])
    assert b.authenticate(s["access_token"]) is None
    assert b.refresh(s["refresh_token"], "com.acme.app") is None


def test_removing_client_revokes_everything():
    b = book_with_app()
    s = b.issue_session("u1", "com.acme.app")
    b.remove_client("com.acme.app")
    assert b.authenticate(s["access_token"]) is None and not b.tokens


# ---------------------------------------------------------------- long-lived tokens
def test_long_lived_ends_after_a_year_by_default():
    b = T.TokenBook()
    rec, tok = b.create_long_lived("u1", "Wall panel", max_role="operator", now=1000)
    assert rec["expires"] == 1000 + 365 * 86400 and tok.startswith("sll_")
    assert b.authenticate(tok, now=1000 + 364 * 86400)["user_id"] == "u1"
    assert b.authenticate(tok, now=1000 + 366 * 86400) is None
    assert b.authenticate(tok + "x", now=1001) is None and b.authenticate("sll_nope") is None
    assert b.authenticate(tok.replace("sll_", "sla_"), now=1001) is None


def test_long_lived_needs_an_end_and_a_limit():
    b = T.TokenBook()
    rec, tok = b.create_long_lived("u1", "Temp", expires_in_days=1, max_role="viewer", now=1000)
    assert rec["max_role"] == "viewer"
    assert b.authenticate(tok, now=1000 + 86400 + 1) is None
    good = {"name": "x", "max_role": "viewer"}
    assert b.create_long_lived("u1", **good)[0]
    for bad in ({"name": ""}, {"expires_in_days": 0}, {"expires_in_days": True}, {"expires_in_days": 366}, {"expires_in_days": "30"},
                {"max_role": None}, {"max_role": ""}, {"max_role": "admin"}, {"max_role": "root"}):
        r, e = b.create_long_lived("u1", **{**good, **bad})
        assert r is None and e, bad


def test_admin_limit_only_for_a_token_made_to_manage_users():
    b = T.TokenBook()
    assert b.create_long_lived("u1", "x", max_role="admin")[0] is None
    assert b.create_long_lived("u1", "x", max_role="admin", scopes=["users:write"])[0]["max_role"] == "admin"


def test_custom_role_can_be_the_limit_for_its_own_user_only():
    b = T.TokenBook()
    assert b.create_long_lived("u1", "x", max_role="cleaner", own_role="cleaner")[0]["max_role"] == "cleaner"
    assert b.create_long_lived("u1", "x", max_role="cleaner", own_role="gardener")[0] is None
    assert b.create_long_lived("u1", "x", max_role="cleaner")[0] is None
    assert T.effective_role("cleaner", "cleaner") == "cleaner"
    assert T.effective_role("cleaner", "gardener") is None and T.effective_role("admin", "cleaner") is None


def test_old_tokens_keep_working_and_are_marked():
    b = T.TokenBook()
    rec, tok = b.create_long_lived("u1", "old panel", max_role="operator", now=1000)
    d = json.loads(json.dumps(b.to_dict()))
    for r in (d["tokens"].values() if isinstance(d["tokens"], dict) else d["tokens"]):
        r.update(expires=None, max_role=None)                                           # as they were made before TEZ-1017
    b2 = T.TokenBook()
    b2.load(d)
    assert b2.authenticate(tok, now=10 ** 11)["user_id"] == "u1"
    assert b2.list()[0]["old_rules"] == ["no_end_date", "no_role_limit"]
    assert b.list()[0]["old_rules"] == []
    b3 = book_with_app()
    b3.issue_session("u1", "com.acme.app")
    assert b3.list()[0]["old_rules"] == []                                              # an app session is not a service token


def test_a_token_that_ran_out_is_kept_for_the_history():
    b = T.TokenBook()
    b.create_long_lived("u1", "panel", expires_in_days=1, max_role="viewer", now=1000)
    b.purge(now=1000 + 86399)
    assert b.expired == []
    b.purge(now=1000 + 86401)
    assert [r["name"] for r in b.expired] == ["panel"] and "hash" not in b.expired[0] and not b.tokens


def test_per_user_token_limit():
    b = T.TokenBook()
    for i in range(T.MAX_TOKENS_PER_USER):
        assert b.create_long_lived("u1", f"t{i}", max_role="viewer")[0]
    assert b.create_long_lived("u1", "one more", max_role="viewer")[0] is None
    assert b.create_long_lived("u2", "other user", max_role="viewer")[0]


def test_revoke_user_and_presented_revoke():
    b = book_with_app()
    _, t1 = b.create_long_lived("u1", "a", max_role="operator")
    s = b.issue_session("u1", "com.acme.app")
    _, t2 = b.create_long_lived("u2", "b", max_role="operator")
    assert b.revoke_presented("sll_aaaaaaaaaaaa.zzzzzzzzzzzzzzzzzzzzzzzz") == []        # wrong secret revokes nothing
    assert b.revoke_presented(t2)
    assert b.authenticate(t2) is None
    b.revoke_user("u1")
    assert b.authenticate(t1) is None and b.authenticate(s["access_token"]) is None and not b.tokens


# ---------------------------------------------------------------- secrets never stored / leaked
def test_removed_phone_is_told_so_and_its_session_is_over():
    b = book_with_app()
    first = b.issue_session("u1", "com.acme.app", now=1000)
    s = b.refresh(first["refresh_token"], "com.acme.app", now=1010)
    gone = b.revoke_phone(s["refresh_id"], now=1020)
    assert s["refresh_id"] in gone and s["access_id"] in gone
    b2 = T.TokenBook()
    b2.load(json.loads(json.dumps(b.to_dict())))                                   # also after a restart
    for x in (b, b2):
        assert x.refresh(s["refresh_token"], "com.acme.app", now=1030) is None
        assert x.phone_removed(s["refresh_token"], "com.acme.app")
        assert x.phone_removed(first["refresh_token"], "com.acme.app")             # the answer with the newer one was lost
        assert not x.phone_removed(s["refresh_token"], "other.app")
        assert not x.phone_removed(f"slr_{s['refresh_id']}.wrong", "com.acme.app")  # an id alone tells nothing
        assert not x.phone_removed("junk", "com.acme.app")
    assert s["refresh_token"].split(".")[1] not in json.dumps(b.to_dict())
    b.purge(now=1020 + T.REMOVED_TTL - 1)
    assert b.removed
    b.purge(now=1020 + T.REMOVED_TTL)
    assert not b.removed


def test_revoke_phone_leaves_other_sessions_and_long_lived_tokens():
    b = book_with_app()
    rec, tok = b.create_long_lived("u1", "script", max_role="operator")
    keep, end = b.issue_session("u1", "com.acme.app"), b.issue_session("u1", "com.acme.app")
    assert b.revoke_phone(rec["id"]) == [] and b.revoke_phone("") == []
    assert b.authenticate(tok) and not b.removed
    b.revoke_phone(end["refresh_id"])
    assert b.refresh(keep["refresh_token"], "com.acme.app")
    b.revoke(keep["refresh_id"])
    assert not b.phone_removed(keep["refresh_token"], "com.acme.app")              # ended, but not removed


def test_removed_phones_are_bounded():
    b = book_with_app()
    ids = [b.issue_session("u1", "com.acme.app")["refresh_id"] for _ in range(T.MAX_REMOVED + 1)]
    for i, rid in enumerate(ids):
        b.revoke_phone(rid, now=1000 + i)
    assert len(b.removed) == T.MAX_REMOVED and ids[0] not in b.removed and ids[-1] in b.removed


def test_only_hashes_are_stored_or_listed():
    b = book_with_app()
    rec, tok = b.create_long_lived("u1", "Panel", max_role="operator")
    s = b.issue_session("u1", "com.acme.app")
    blob = json.dumps(b.to_dict()) + json.dumps(b.list())
    for secret in (tok.split(".", 1)[1], s["refresh_token"].split(".", 1)[1], s["access_token"].split(".", 1)[1]):
        assert secret not in blob
    assert all("hash" not in r for r in b.list())


def test_persistence_roundtrip_keeps_tokens_not_access():
    b = book_with_app()
    _, tok = b.create_long_lived("u1", "Panel", max_role="operator")
    s = b.issue_session("u1", "com.acme.app")
    b2 = T.TokenBook()
    b2.load(json.loads(json.dumps(b.to_dict())))
    assert b2.authenticate(tok)["user_id"] == "u1"
    assert b2.refresh(s["refresh_token"], "com.acme.app")                               # sessions survive a restart
    assert b2.authenticate(s["access_token"]) is None                                   # access tokens are memory only


def test_parse_token_rejects_garbage():
    for bad in ("", None, 5, "Bearer x", "sll_", "sll_zz.yy", "sll_" + "g" * 12 + "." + "a" * 30, "x" * 500):
        assert T.parse_token(bad) is None


# ---------------------------------------------------------------- throttle
def test_throttle_locks_and_expires():
    t = T.Throttle(max_fail=3, window=100, lock=50)
    assert not t.fail("u", 0) and not t.fail("u", 1) and t.fail("u", 2)
    assert t.locked("u", 3) and not t.locked("other", 3)
    assert not t.locked("u", 60)
    assert not t.fail("u", 61)
    t.ok("u")
    assert not t.fail("u", 62) and not t.fail("u", 63)


def guess(t, ip, user, n, outside=True, now=0.0):
    for i in range(n):
        for k in T.password_keys(ip, user, outside):
            t.fail(k, now + i)
        if outside:
            t.note_guess(user, now + i)


def shut(t, ip, user, outside, now=100.0):
    return any(t.locked(k, now) for k in T.password_keys(ip, user, outside))


def test_a_stranger_cannot_lock_a_person_out():
    t = T.Throttle()
    guess(t, "203.0.113.7", "nora", 5)
    assert shut(t, "203.0.113.7", "nora", True)
    assert not shut(t, "198.51.100.1", "nora", True)                                    # nora on her phone, elsewhere
    assert not shut(t, "192.168.1.20", "nora", False)                                   # nora at home
    for i in range(60):                                                                # the same from sixty addresses
        guess(t, f"198.18.0.{i}", "nora", 5)
    assert not shut(t, "198.51.100.1", "nora", True) and not shut(t, "192.168.1.20", "nora", False)


def test_many_guesses_slow_the_answers_down_but_not_for_ever():
    t = T.Throttle()
    assert t.delay("nora", 0) == 0
    guess(t, "203.0.113.7", "nora", 9)
    assert t.delay("nora", 100) == 0
    guess(t, "203.0.113.8", "nora", 1)
    assert t.delay("nora", 100) == 0.5
    guess(t, "203.0.113.9", "nora", 500)
    assert t.delay("nora", 510) == 5.0 and t.delay("tina", 510) == 0
    assert t.delay("nora", 510 + 601) == 0


def test_one_address_on_many_names_is_shut_out():
    t = T.Throttle()
    for i in range(20):
        guess(t, "203.0.113.7", f"user{i}", 1)
    assert shut(t, "203.0.113.7", "nora", True) and not shut(t, "203.0.113.8", "nora", True)


def test_an_ipv6_customer_is_one_address():
    assert T.password_keys("2001:db8:1:2::1", "n", True) == T.password_keys("2001:db8:1:2:ffff::9", "n", True)
    assert T.password_keys("2001:db8:1:2::1", "n", True) != T.password_keys("2001:db8:1:3::1", "n", True)
    assert T.net_key("::ffff:203.0.113.7") == "203.0.113.7" and T.net_key("junk") == "?"


def test_codes_do_lock_the_code_step_and_only_from_that_side():
    t = T.Throttle()
    for i in range(10):
        for k in T.code_keys(f"203.0.113.{i}", "uid", True):
            t.fail(k, i)
    assert any(t.locked(k, 20) for k in T.code_keys("198.51.100.1", "uid", True))
    assert not any(t.locked(k, 20) for k in T.code_keys("192.168.1.20", "uid", False))


# ---------------------------------------------------------------- scopes (users:write / users:password)
def test_token_has_no_scopes_by_default():
    rec, _tok = book_with_app().create_long_lived("u1", "panel", max_role="operator")
    assert rec["scopes"] == [] and T.TokenBook.public(rec)["scopes"] == []


def test_scopes_are_stored_sorted_and_deduplicated():
    rec, _t = book_with_app().create_long_lived("u1", "cloud", scopes=["users:write", "users:password", "users:write"], max_role="admin")
    assert rec["scopes"] == ["users:password", "users:write"]


@pytest.mark.parametrize("bad", [["admin"], ["users:*"], ["users:write", "root"]])
def test_unknown_scope_refused(bad):
    rec, errs = book_with_app().create_long_lived("u1", "x", scopes=bad, max_role="admin")
    assert rec is None and any("scopes" in e for e in errs)


def test_scopes_survive_persistence_and_authenticate():
    b = book_with_app()
    rec, tok = b.create_long_lived("u1", "cloud", scopes=["users:write"], max_role="admin")
    b2 = T.TokenBook(); b2.load(json.loads(json.dumps(b.to_dict())))
    got = b2.authenticate(tok)
    assert got and got["scopes"] == ["users:write"]


def test_oauth_session_tokens_carry_no_scopes():
    b = book_with_app()
    s = b.issue_session("u1", "com.acme.app")
    assert not (b.authenticate(s["access_token"]) or {}).get("scopes")


def test_scope_list_is_closed():
    assert T.SCOPES == ("users:write", "users:password", "logins:settings", "cloud:manage")


# ---------------------------------------------------------------- phones (TEZ-1016)
def phone_book(now=1000):
    b = book_with_app()
    assert b.save_client(T.PHONE_CLIENT_ID, "Sentinel", ["in.tezsolutions.homesentinel://oauth"]) == []
    return b, b.issue_session("u1", T.PHONE_CLIENT_ID, now=now)


def test_is_phone_covers_both_tokens_of_the_app_and_nothing_else():
    b, s = phone_book()
    assert T.is_phone(b.authenticate(s["access_token"], now=1001)) and T.is_phone(b.tokens[s["refresh_id"]])
    other = b.issue_session("u1", "com.acme.app", now=1000)
    assert not T.is_phone(b.authenticate(other["access_token"], now=1001)) and not T.is_phone(None)


def test_phone_ends_after_90_days_without_use():
    b, s = phone_book()
    last = 1000 + T.PHONE_IDLE_TTL
    assert b.idle_phones(now=last - 1) == [] and [r["id"] for r in b.idle_phones(now=last)] == [s["refresh_id"]]
    assert b.refresh(s["refresh_token"], T.PHONE_CLIENT_ID, now=last) is None


def test_phone_in_use_never_ends():
    b, s = phone_book()
    t, tok = 1000, s["refresh_token"]
    for _ in range(4):
        t += T.PHONE_IDLE_TTL - 60
        out = b.refresh(tok, T.PHONE_CLIENT_ID, now=t)
        assert out is not None
        tok = out["refresh_token"]
    assert b.idle_phones(now=t + 1) == []


def test_other_apps_do_not_expire():
    b = book_with_app()
    s = b.issue_session("u1", "com.acme.app", now=1000)
    assert b.idle_phones(now=1000 + 10 * T.PHONE_IDLE_TTL) == []
    assert b.refresh(s["refresh_token"], "com.acme.app", now=1000 + 10 * T.PHONE_IDLE_TTL) is not None
