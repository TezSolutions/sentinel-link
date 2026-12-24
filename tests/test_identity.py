"""TEZ-790 H1: sign-in links, nonces, sign-in method on sessions, login log v2.  Pure modules only (no Home Assistant)."""
import hashlib
import importlib.util
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
API = ROOT / "custom_components" / "sentinel_link" / "api"
HUB = ROOT / "custom_components" / "hub_mgmt"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


I = _load("identity_under_test", API / "identity.py")
T = _load("tokens_under_test", API / "tokens.py")
L = _load("login_log_under_test_v2", HUB / "login_log.py")

NOW = 1_800_000_000.0


# ------------------------------------------------------------------ links
def test_email_link_binds_sub_on_first_verified_sign_in_then_only_sub_counts():
    s = I.IdentityStore()
    assert s.link_pending("u1", "google", "Alice@Gmail.com", by="owner", now=NOW) is None
    assert s.find("google", "g-1") is None
    assert s.for_user("u1", now=NOW)[0]["status"] == "pending"
    assert s.bind_pending("google", "g-1", "alice@gmail.com", True, now=NOW + 60) == "u1"
    assert s.find("google", "g-1") == "u1"
    r = s.for_user("u1", now=NOW)[0]
    assert r["status"] == "active" and r["email_hint"] == "a••••@gmail.com"
    # e-mail changed at Google: the link still works by sub
    assert s.find("google", "g-1") == "u1"
    # no e-mail address or its hash is kept once bound
    assert "email_key" not in s.links["u1"]["google"]
    assert "alice" not in str(s.to_dict())


def test_unverified_email_never_binds():
    s = I.IdentityStore()
    s.link_pending("u1", "google", "a@b.co", by="o", now=NOW)
    assert s.bind_pending("google", "g-1", "a@b.co", False, now=NOW) is None
    assert s.links["u1"]["google"]["status"] == "pending"


def test_pending_link_expires_after_seven_days():
    s = I.IdentityStore()
    s.link_pending("u1", "google", "a@b.co", by="o", now=NOW)
    assert s.bind_pending("google", "g-1", "a@b.co", True, now=NOW + I.PENDING_TTL + 1) is None
    assert s.for_user("u1", now=NOW + I.PENDING_TTL + 1) == []


def test_pending_store_keeps_only_a_hash_of_the_typed_email():
    s = I.IdentityStore()
    s.link_pending("u1", "google", "secret.person@example.org", by="o", now=NOW)
    dump = str(s.to_dict())
    assert "secret.person" not in dump
    assert hashlib.sha256(b"secret.person@example.org").hexdigest() in dump


def test_one_provider_account_links_to_one_person():
    s = I.IdentityStore()
    assert s.link_self("u1", "google", "g-1", "a@b.co", now=NOW) is None
    assert s.link_self("u2", "google", "g-1", "a@b.co", now=NOW) == "used_by_other"
    # a pending e-mail link for someone else cannot steal an already bound account either
    s.link_pending("u2", "google", "a@b.co", by="o", now=NOW)
    assert s.bind_pending("google", "g-1", "a@b.co", True, now=NOW) is None
    assert s.find("google", "g-1") == "u1"


def test_same_email_cannot_wait_for_two_people():
    s = I.IdentityStore()
    assert s.link_pending("u1", "google", "a@b.co", by="o", now=NOW) is None
    assert s.link_pending("u2", "google", "A@B.CO", by="o", now=NOW) == "email_pending_for_other"


def test_apple_is_self_link_only_and_bad_emails_are_refused():
    s = I.IdentityStore()
    assert s.link_pending("u1", "apple", "a@b.co", by="o", now=NOW) == "email_link_google_only"
    assert s.link_pending("u1", "google", "not-an-email", by="o", now=NOW) == "bad_email"
    assert s.link_self("u1", "apple", "001234.abcd", "x@privaterelay.appleid.com", now=NOW) is None
    assert s.find("apple", "001234.abcd") == "u1"


def test_active_link_must_be_unlinked_before_another_account():
    s = I.IdentityStore()
    s.link_self("u1", "google", "g-1", None, now=NOW)
    assert s.link_self("u1", "google", "g-2", None, now=NOW) == "already_linked"
    assert s.link_pending("u1", "google", "a@b.co", by="o", now=NOW) == "already_linked"
    assert s.unlink("u1", "google")["sub"] == "g-1"
    assert s.find("google", "g-1") is None
    assert s.link_self("u1", "google", "g-2", None, now=NOW) is None


def test_unlink_never_touches_local_credentials_and_unknown_unlink_is_none():
    s = I.IdentityStore()
    assert s.unlink("u1", "google") is None
    # the store holds provider links only: it has no way to remove a password or passkey
    assert not any(k for k in dir(s) if "password" in k.lower() or "passkey" in k.lower())


@pytest.mark.parametrize("role,allowed", [("owner", True), ("adult", True), ("support", True), ("child", False),
                                          ("guest", False), ("agent", False), (None, False)])
def test_children_and_guests_need_the_owner_switch(role, allowed):
    s = I.IdentityStore()
    assert s.allowed("u1", role) is allowed
    s.set_allowed("u1", True)
    assert s.allowed("u1", role) is (role != "agent")


def test_removed_person_is_forgotten_and_roundtrip():
    s = I.IdentityStore()
    s.link_self("u1", "google", "g-1", None, now=NOW)
    s.set_allowed("u2", True)
    s2 = I.IdentityStore()
    s2.load(s.to_dict())
    assert s2.find("google", "g-1") == "u1" and s2.allow == {"u2": True}
    assert s2.forget_user("u1") and s2.find("google", "g-1") is None


# ------------------------------------------------------------------ nonces (T3 at unit level)
def test_nonce_is_single_use_and_bound():
    b = I.NonceBook()
    nid, nonce = b.issue(I.app_binding("app", "c" * 43), now=NOW)
    assert b.consume(nid, I.app_binding("app", "d" * 43), now=NOW) is None      # other PKCE challenge: refused ...
    assert b.consume(nid, I.app_binding("app", "c" * 43), now=NOW) is None      # ... and the nonce is gone
    nid, nonce = b.issue(I.app_binding("app", "c" * 43), now=NOW)
    assert b.consume(nid, I.app_binding("app", "c" * 43), now=NOW) == nonce
    assert b.consume(nid, I.app_binding("app", "c" * 43), now=NOW) is None      # replay


def test_nonce_expires_after_five_minutes_and_book_is_capped():
    b = I.NonceBook()
    nid, _ = b.issue("x", now=NOW)
    assert b.consume(nid, "x", now=NOW + I.NONCE_TTL + 1) is None
    for _ in range(I.MAX_NONCES + 50):
        b.issue("y", now=NOW)
    assert len(b.items) <= I.MAX_NONCES


# ------------------------------------------------------------------ method on codes and sessions
def test_method_flows_from_code_to_session_and_unlink_ends_only_those_sessions():
    book = T.TokenBook()
    book.save_client("app", "App", ["in.tez://cb"])
    verifier = "v" * 50
    import base64
    ch = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    code = book.new_code("app", "in.tez://cb", ch, "u1", method="google")
    rec = book.redeem_code(code, "app", "in.tez://cb", verifier)
    g = book.issue_session("u1", "app", method=rec["method"])
    p = book.issue_session("u1", "app")                         # password session
    assert book.tokens[g["refresh_id"]]["method"] == "google"
    assert book.tokens[p["refresh_id"]]["method"] == "password"
    gone = book.revoke_user_method("u1", "google")
    assert g["refresh_id"] in gone and g["access_id"] in gone
    assert p["refresh_id"] in book.tokens
    assert book.public(book.tokens[p["refresh_id"]])["method"] == "password"


def test_password_code_defaults_to_password_method():
    book = T.TokenBook()
    code = book.new_code("app", "in.tez://cb", "c" * 43, "u1")
    assert book.codes[T._hash(code)]["method"] == "password"


# ------------------------------------------------------------------ login log v2
def _e(log, **kw):
    base = dict(user_id="u1", username="alice", name="Alice", role="adult", door="link_app", outcome="success", ip="10.0.0.2")
    base.update(kw)
    return log.append(**base)


def test_v1_entries_still_verify_next_to_v2_entries():
    log = L.LoginLog()
    e1 = _e(log, now=NOW)
    # turn the first entry into a version-1 entry exactly as an older hub wrote it
    for k in ("v", "method"):
        e1.pop(k)
    e1["hash"] = L._digest(e1["prev"], e1)
    log.entries[0] = e1
    e2 = _e(log, now=NOW + 1, method="google")
    e2["prev"] = e1["hash"]
    e2["hash"] = L._digest(e2["prev"], e2)
    assert log.verify()["ok"]
    assert e2["v"] == 2 and e2["method"] == "google"


def test_method_is_hashed_in_v2():
    log = L.LoginLog()
    _e(log, now=NOW, method="google")
    log.entries[0]["method"] = "password"
    assert not log.verify()["ok"]


def test_new_outcomes_and_failed_burst_for_provider_failures():
    log = L.LoginLog()
    for i in range(3):
        e = _e(log, now=NOW + i, outcome="not_linked", method="google", user_id=None, username=None)
    assert "failed_burst" in e["flags"]
    i = _e(log, now=NOW + 5, kind="identity", outcome="link", method="apple")
    assert i["kind"] == "identity" and i["outcome"] == "link"
    assert log.summary("u1", "homeowner", now=NOW + 10)["last_24h"]["failed"] == 3


def test_unknown_method_is_dropped_and_password_is_the_default_for_sign_ins():
    log = L.LoginLog()
    assert _e(log, now=NOW, method="carrier-pigeon")["method"] == "password"
    assert _e(log, now=NOW, door="support", kind="support_bundle", outcome="downloaded")["method"] is None


def test_query_filters_by_method():
    log = L.LoginLog()
    _e(log, now=NOW, method="google")
    _e(log, now=NOW + 1)
    assert [r["method"] for r in log.query("u1", "homeowner", method="google")["logins"]] == ["google"]


def test_alert_text_names_the_method():
    log = L.LoginLog()
    _e(log, now=NOW, ip="10.0.0.1")
    e = _e(log, now=NOW + 1, ip="10.0.0.9", method="apple")
    assert "new_ip" in e["flags"]
    assert "with Apple" in L.alert_text(e, "new_ip")[1]


# ------------------------------------------------------------------ the hub's copy of the verifier is the pinned one
def test_hub_copy_of_the_verifier_matches_the_pin():
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "tez_idtoken" / "check_copy.py"), str(API / "tez_idtoken.py"),
                        str(ROOT / "tools" / "tez_idtoken" / "tez_idtoken.sha256")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


# ---------------------------------------------------------------- TEZ-790 H2: portal sessions started with a provider
def test_portal_sessions_kept_capped_and_taken_once():
    s = I.IdentityStore()
    for i in range(I.MAX_PORTAL_SESSIONS + 5):
        s.note_portal_session("u1", "google", f"rt{i}")
    s.note_portal_session("u1", "apple", "rtA")
    got = s.take_portal_sessions("u1", "google")
    assert len(got) == I.MAX_PORTAL_SESSIONS and got[-1] == f"rt{I.MAX_PORTAL_SESSIONS + 4}"
    assert s.take_portal_sessions("u1", "google") == []
    assert s.take_portal_sessions("u1", "apple") == ["rtA"] and "u1" not in s.portal


def test_portal_sessions_survive_reload_and_forget_user():
    s = I.IdentityStore()
    s.note_portal_session("u1", "google", "rt1")
    s2 = I.IdentityStore()
    s2.load(s.to_dict())
    assert s2.portal == {"u1": {"google": ["rt1"]}}
    s2.load({"links": {}, "portal": {"u1": {"google": "not-a-list", "bogus": ["x"]}}})
    assert s2.portal == {"u1": {}}
    s.forget_user("u1")
    assert s.portal == {}
    I.IdentityStore().load({"links": {}})          # stores written by H1 (no "portal") still load


def test_portal_binding_differs_from_app_and_session():
    assert I.session_binding("portal:" + "a" * 64) != I.session_binding("ha:" + "a" * 64)
