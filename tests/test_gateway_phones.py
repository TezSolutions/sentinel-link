"""Home Sentinel phones: built-in app client, "Add phone" invites, pairing QR text (TEZ-671 P4, plan 5.1)."""
import base64
import pathlib
import sys

GW = pathlib.Path(__file__).parents[1] / "custom_components/sentinel_link/gateway"
API = pathlib.Path(__file__).parents[1] / "custom_components/sentinel_link/api"
sys.path.insert(0, str(GW))
sys.path.insert(0, str(API))
import phones  # noqa: E402
import tokens as T  # noqa: E402

PIN = "sha256/XPUrw75McGV2cZLz1A3IaBjOwWp6+jlwTteN8jvF5uI="
PIN_B = "sha256/" + "B" * 43 + "="
# Same vector as Home Sentinel CoreTest.qrTextMatchesTheHub
QR = ("in.tezsolutions.homesentinel://pair?id=mz6pe8&h=192.168.1.20&p=443"
      "&fp=sha256%2FXPUrw75McGV2cZLz1A3IaBjOwWp6%2BjlwTteN8jvF5uI%3D"
      "&fp2=sha256%2F" + "B" * 43 + "%3D"
      "&c=q7Hk2mPz9xWcLr4tYb8n&api=%2Fapi%2Fsentinel_link%2Fv1")


class U:
    def __init__(self, active=True, system=False, admin=False, uid="target"):
        self.is_active, self.system_generated, self.is_admin, self.id = active, system, admin, uid


class M:
    def __init__(self, role):
        self.role = role


def test_qr_text_matches_the_app():
    assert phones.pair_qr("mz6pe8", "192.168.1.20", 443, PIN, fp2=PIN_B, code="q7Hk2mPz9xWcLr4tYb8n") == QR
    assert "&r=" not in QR and "&fp2=" not in phones.pair_qr("a", "h", 443, PIN)


def test_builtin_client_is_registered_once():
    b = T.TokenBook()
    assert phones.ensure_client(b) is True
    assert b.redirect_ok(phones.HS_CLIENT_ID, phones.HS_REDIRECT)
    assert not b.redirect_ok(phones.HS_CLIENT_ID, "in.tezsolutions.homesentinel://evil")
    assert phones.ensure_client(b) is False


def test_invite_is_single_use_bound_and_expires():
    b = T.TokenBook()
    code, exp = b.new_invite("user-a", "owner-1", now=1000)
    assert exp == 1000 + T.INVITE_TTL and 16 <= len(code) <= 64
    assert b.peek_invite(code, now=1001)["user_id"] == "user-a"                  # peek does not consume
    assert b.redeem_invite(code, now=1002)["user_id"] == "user-a"
    assert b.redeem_invite(code, now=1003) is None                                # single use
    late, _ = b.new_invite("user-b", "owner-1", now=2000)
    assert b.redeem_invite(late, now=2000 + T.INVITE_TTL + 1) is None             # expired
    first, _ = b.new_invite("user-c", "owner-1", now=3000)
    second, _ = b.new_invite("user-c", "owner-1", now=3001)
    assert b.peek_invite(first, now=3002) is None and b.peek_invite(second, now=3002)   # newest replaces
    assert all(code not in str(r) for r in b.invites.values())                    # only hashes kept
    assert "invites" not in b.to_dict()                                           # never persisted


def why(role, user, by=None, support=False, manages=True):
    return phones.invite_target_error(M(role) if role else None, user, by or U(uid="by"), support=support, manages=manages)


def test_invite_targets():
    assert why("adult", U()) is None
    assert why("guest", U()) is None
    assert why("support", U())                          # plan section 9
    assert why("agent", U())
    assert why(None, U())                               # not a household member
    assert why("adult", U(active=False))
    assert why("adult", U(system=True))


def test_only_an_administrator_invites_an_administrator():
    """The code signs in as its person: a home owner's account must not become the administrator's (TEZ-1066)."""
    adm, home = U(admin=True, uid="adm"), U(uid="home")
    for manages in (True, False):
        assert why("owner", adm, home, manages=manages) == "only an administrator can add a phone for an administrator"
        assert why("owner", adm, adm, manages=manages) is None and why("owner", adm, U(admin=True, uid="adm2"), manages=manages) is None
        assert why("owner", home, home, manages=manages) is None           # one's own phone
    assert why("adult", home, adm) is None


def test_somebody_elses_phone_needs_the_right_to_manage_the_account():
    """TEZ-1075: what the caller says goes for every role; the doors are tested in test_phones_people.py."""
    for role in ("owner", "adult", "child", "guest"):
        assert why(role, U(), manages=False) and why(role, U(), manages=True) is None


def test_no_phone_for_the_support_account():
    vendor = U(admin=True, uid="vendor")
    assert why("owner", vendor, U(admin=True, uid="adm"), support=True) and why("owner", vendor, vendor, support=True)


def test_session_proof_same_vector_as_the_app():
    key = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode()
    token = "sla_0011223344aa." + "test-access-value"
    want = "cGVrdI6QEE6z_rpZMJ1T" + "LK-h767F2ZnxoK4qJlWiEME"      # Home Sentinel PhoneSessionTest.proofMatchesTheHub
    assert phones.session_proof(key, token) == want
    assert phones.session_proof_ok(key, token, want)
    other = base64.urlsafe_b64encode(bytes(32)).rstrip(b"=").decode()
    assert not phones.session_proof_ok(other, token, want)                        # another phone's key
    assert not phones.session_proof_ok(key, token + "x", want)                    # another session's token
    for bad in (None, "", 7, "\u00e9"):
        assert not phones.session_proof_ok(key, token, bad)


def test_google_and_apple_never_add_a_new_phone():
    b = T.TokenBook()
    phones.ensure_client(b)
    for method, ok in (("password", True), ("google", False), ("apple", False)):
        out = b.issue_session("user-a", phones.HS_CLIENT_ID, method=method)
        assert phones.may_register(b, b.authenticate(out["access_token"])) is ok
    assert phones.may_register(b, {"id": "long-lived", "refresh_id": None})


def test_remote_host_file(tmp_path):
    """Only a DNS name gets into the pairing code: the app refuses a code whose `r` is anything else."""
    f = tmp_path / "remote_host"
    assert phones.read_remote_host(str(f)) is None
    for raw, want in (("villa.home.tezsolutions.in\n", "villa.home.tezsolutions.in"), ("", None), ("x", None),
                      ("a.in&c=1", None), ("a.in:8443", None), ("1.2.3.4", None), ("a..in", None), ("-a.in", None), ("a.in\nb.in", None),
                      ("x" * 400, None)):
        f.write_text(raw)
        assert phones.read_remote_host(str(f)) == want, raw
    f.write_bytes(b"\xff\xfe")
    assert phones.read_remote_host(str(f)) is None
    assert "&r=villa.home.tezsolutions.in&c=" in phones.pair_qr("a", "h", 443, PIN, remote="villa.home.tezsolutions.in", code="q")


def test_portal_mark_same_vector_as_the_app():
    # Home Sentinel PortalTest.clientMarks
    assert phones.portal_mark("ab" * 32) == "5f466b01a3a9ba71f90e68478aaa3092"
    assert phones.portal_mark("ab" * 32) != phones.portal_mark("ac" * 32)


def test_the_token_book_knows_the_app_by_its_client_id():
    assert T.PHONE_CLIENT_ID == phones.HS_CLIENT_ID
