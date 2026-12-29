#!/usr/bin/env python3
"""Passkeys as the second step (TEZ-1018), on a real hub with the real portal: tests/lab_second_step_idp.sh <image checkout> <hub image> e2e_passkeys

A passkey in software (tools/tez_passkey/soft_key.py) answers as a browser does, and cheats when told to.  Six people, whose checks run side by side
because nothing of one touches the other: gina adds, uses and removes; max attacks; nora uses the Link sign-in page; lena loses the phone; ravi is
disabled and local only; tara runs into the limit.
Prints no password, code, token or key."""
import asyncio, base64, functools, hashlib, html, json, re, secrets, sys, time
import aiohttp, pyotp
sys.path[:0] = ["/r/tests", "/r/tools/tez_passkey"]
import e2e_second_step_idp as lab
from e2e_second_step_idp import APP, AUTH, CID, HUB, LAN, PW, REDIR, TAIL, fetch, ok, p, person
from soft_key import SoftKey

RP, OTHER = "lab.portal.tezsolutions.in", "other.portal.tezsolutions.in"
PEOPLE = ("gina", "max", "nora", "lena", "ravi", "tara")
for n in PEOPLE[1:]:
    PW[n] = secrets.token_urlsafe(18)
    lab.SUB["google", n] = f"google-{n}-{secrets.token_hex(4)}"
TOTP, IDS = {}, {}
code = lambda who: TOTP[who].now()  # noqa: E731
wrong = lambda who: f"{(int(code(who)) + 111111) % 1000000:06d}"  # noqa: E731
CHROME = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"}


async def ws(b, _t, **k):
    st, d = await p(b, "/portal/ws", type="hub_mgmt/" + _t, **k)
    return st, d


def err(d):
    e = d.get("error")
    return d.get("code") or (e.get("code") if isinstance(e, dict) else None)


async def get(b, path):
    async with b.get("http://portal" + path) as r:
        return r.status, await r.json(content_type=None)


async def alive(b):
    return (await get(b, "/portal/me"))[0] == 200


async def ended(b):
    """The hub has ended the session.  (/portal/me may repeat what it knew for half a minute; every action asks the hub.)"""
    return (await ws(b, "profile"))[0] == 401


async def first(b, who):
    """Password only: the answer with the handle for the second step, and the passkey question if there is one."""
    return await p(b, "/portal/login", username=who, password=PW[who])


async def by_code(b, who):
    st, d = await first(b, who)
    return await p(b, "/portal/login/mfa", token=d.get("token"), code=code(who)) if d.get("mfa") else (st, d)


async def step(b, who):
    return await p(b, "/portal/stepup", code=code(who))


async def add(b, who, key, name="", **cheat):
    st, d = await ws(b, "passkey_add_start", current_password=PW[who])
    if not d.get("ok"):
        return st, d
    return await ws(b, "passkey_add_finish", name=name, answer=key.create(d["result"]["options"], **cheat))


async def two_step(who):
    async with person(LAN) as b:
        await first(b, who); st, d = await ws(b, "mfa_start", current_password=PW[who]); TOTP[who] = pyotp.TOTP(d["result"]["secret"])
        st, d = await ws(b, "mfa_confirm", code=code(who)); ok(f"{who} turns on two-step", d.get("ok"), d)


async def gina():
    ip, a, c = "203.0.113.10", SoftKey(), SoftKey(-257)
    async with person(LAN) as b:
        await first(b, "gina"); st, d = await ws(b, "passkeys"); ok("list before two-step: nothing, and it says so", d["result"]["two_step"] is False and d["result"]["passkeys"] == [], d)
        st, d = await ws(b, "passkey_add_start", current_password=PW["gina"]); ok("no passkey without two-step", err(d) == "needs_two_step", d)
    await two_step("gina")
    async with person(LAN, "192.168.1.5") as b:
        await by_code(b, "gina"); st, d = await ws(b, "passkeys"); ok("site address: list works, no address for a passkey", d["ok"] and d["result"]["address"] is None, d)
        st, d = await ws(b, "passkey_add_start", current_password=PW["gina"], address=RP); ok("site address: no adding, whatever address the page claims", err(d) == "not_here", d)
    async with person(ip) as b, person(LAN) as old:
        await by_code(old, "gina")
        st, d = await first(b, "gina"); ok("sign-in before the first passkey: code only", d.get("mfa") and "passkey" not in d, d); st, d = await p(b, "/portal/login/mfa", token=d["token"], code=code("gina")); ok("and the code signs in", st == 200, st)
        st, d = await add(b, "gina", a); ok("adding asks for the second step again, right after signing in", st == 403 and d.get("code") == "step_up", (st, d))
        st, d = await p(b, "/portal/stepup", code=wrong("gina")); ok("a wrong code does not open it", st == 403, st)
        await step(b, "gina"); st, d = await ws(b, "passkey_add_start", current_password="wrong"); ok("nor the second step without the password", err(d) == "wrong_password", d)
        st, d = await add(b, "gina", a, " My  <b>phone</b> "); r = d.get("result") or {}; ok("password and second step: added, name cleaned", d.get("ok") and [k["name"] for k in r["passkeys"]] == ["My bphone/b"] and r["passkeys"][0]["here"], d)
        ok("the page gets no key material", not {"key", "count"} & set(r["passkeys"][0]), r)
        st, d = await add(b, "gina", a); ok("the same passkey twice is refused", err(d) == "exists", d)
        st, d = await add(b, "gina", c, "Laptop"); ok("a second passkey, other kind of key", d.get("ok") and len(d["result"]["passkeys"]) == 2, d)
        st, d = await ws(b, "passkey_rename", passkey_id=d["result"]["passkeys"][0]["id"], name="Laptop"); ok("two passkeys cannot have one name", err(d) == "invalid", d)
        st, d = await ws(b, "passkey_rename", passkey_id=base_id(a), name="Phone"); ok("rename", d.get("ok"), d)
        for i in range(3):
            st, d = await add(b, "gina", SoftKey(), "Spare")
        ok("five passkeys, each with its own name", d.get("ok") and len({k["name"] for k in d["result"]["passkeys"]}) == 5, d); st, d = await add(b, "gina", SoftKey()); ok("a sixth is refused", err(d) == "too_many", d)
        spare = [k["id"] for k in (await ws(b, "passkeys"))[1]["result"]["passkeys"] if k["name"].startswith("Spare")]
        for i in spare:
            st, d = await ws(b, "passkey_remove", passkey_id=i, current_password=PW["gina"])
        ok("removing works, and ends the other session", d.get("ok") and len(d["result"]["passkeys"]) == 2 and await ended(old) and await alive(b), d)
    for n, key in (("first", a), ("second", c)):
        async with person(ip) as b:
            st, d = await first(b, "gina"); o = d.get("passkey") or {}; ok(f"{n} passkey: the sign-in offers both", o.get("rpId") == RP and len(o.get("allowCredentials", [])) == 2 and o.get("userVerification") == "required", d)
            st, d = await p(b, "/portal/login/mfa", token=d["token"], passkey=key.get(o)); ok(f"{n} passkey signs in", st == 200 and d.get("ok") and await alive(b), (st, d))
            if n == "first":        # the second step again, with the passkey
                k = dict(name="Visitor", username="visitor1", password=PW["max"], role="viewer")
                st, d = await ws(b, "user_create", **k); ok("a risky action asks again", err(d) == "step_up", d)
                st, d = await get(b, "/portal/stepup?passkey=1"); st, d = await p(b, "/portal/stepup", passkey=key.get(d["passkey"])); ok("the passkey opens it", st == 200, (st, d))
                st, d = await ws(b, "user_create", **k); ok("and the action goes through", d.get("ok"), d)
                st, d = await ws(b, "passkey_add_start", current_password=PW["gina"]); ok("the same step counts for adding a passkey", d.get("ok"), d)
    async with person(ip) as b:
        await lab_google(b, "gina"); st, d = await lab_google(b, "gina"); ok("Google, then the passkey question", d.get("mfa") and d.get("passkey"), d)
        st, d = await p(b, "/portal/login/mfa", token=d["token"], passkey=a.get(d["passkey"])); ok("Google and passkey sign in", st == 200 and await alive(b), (st, d))
    async with person(ip, OTHER) as b:
        st, d = await first(b, "gina"); ok("another node's address: no passkey offered", d.get("mfa") and "passkey" not in d, d)
        st, d = await p(b, "/portal/login/mfa", token=d["token"], code=code("gina")); ok("and the code works there", st == 200, st)
    async with person(LAN, "192.168.1.5") as b:
        st, d = await first(b, "gina"); ok("site address: code only", d.get("mfa") and "passkey" not in d, d); st, d = await p(b, "/portal/login/mfa", token=d["token"], code=code("gina")); ok("site address: signed in with the code", st == 200)
        st, d = await ws(b, "passkey_remove", passkey_id=base_id(c), current_password=PW["gina"]); ok("site address: removing asks for the second step too", err(d) == "step_up", d)
        await step(b, "gina"); st, d = await ws(b, "passkey_remove", passkey_id=base_id(c), current_password=PW["gina"]); ok("site address: a passkey can be removed", d.get("ok"), d)
        st, d = await ws(b, "mfa_disable", current_password=PW["gina"]); st, d = await ws(b, "passkeys"); ok("two-step off: the passkeys are gone", d["result"]["passkeys"] == [], d)
    await two_step("gina")
    async with person(ip) as b:
        st, d = await first(b, "gina"); ok("two-step on again: old passkeys do not come back", d.get("mfa") and "passkey" not in d, d)


base_id = lambda key: base64.urlsafe_b64encode(key.id).rstrip(b"=").decode()  # noqa: E731


async def lab_google(b, who):
    st, n = await p(b, "/portal/login/google/start")
    return await p(b, "/portal/login/google", token=n.get("token"), id_token=lab.mint("google", who, n.get("nonce", ""), f"{who}@lab.test"))


async def max_attacks():
    ip, a = "203.0.113.20", SoftKey(count=3); await two_step("max")
    async with person(ip) as b, person("203.0.113.21") as b2:
        await by_code(b, "max"); await by_code(b2, "max"); await step(b, "max"); await step(b2, "max")
        for n, cheat in (("another address", {"origin": "https://" + OTHER}), ("the company name", {"origin": "https://tezsolutions.in", "rp_id": "tezsolutions.in"}), ("a name below it", {"origin": "https://x." + RP}),
                         ("no screen lock", {"flags": 0x59}), ("inside another page", {"crossOrigin": True})):
            st, d = await add(b, "max", SoftKey(), **cheat); ok(f"add, {n}: refused", err(d) == "refused", d)
        st, d = await ws(b, "passkey_add_start", current_password=PW["max"]); o = d["result"]["options"]
        st, d = await ws(b2, "passkey_add_finish", answer=a.create(o)); ok("add: the question of another session is refused", err(d) == "expired", d)
        st, d = await add(b, "max", a, "Key"); ok("max adds one", d.get("ok"), d)
        st, d = await ws(b, "passkey_add_finish", answer=SoftKey().create(o)); ok("add: a used question is refused", err(d) == "expired", d)
        st, d = await ws(b, "passkey_challenge"); ok("the browser cannot send the portal's own commands", st == 403, st); st, d = await ws(b, "step_up", code=code("max")); ok("nor the step itself", st == 403, st)
        st, d = await ws(b, "passkeys", address=OTHER); ok("nor choose the address", d["result"]["address"] == RP, d)
        st, d = await get(b, "/portal/stepup?passkey=1"); q = d["passkey"]

    async def one(n, make, **who):
        async with person(ip) as b:
            st, d = await first(b, "max"); o = d["passkey"]; st, x = await p(b, "/portal/login/mfa", token=d["token"], passkey=make(o))
            ok(f"sign-in, {n}: refused, no session", st == 401 and "Cookie" not in b.headers and x.get("passkey") and x["passkey"]["challenge"] != o["challenge"], (st, x)); return b, d, o, x
    await one("another address", lambda o: a.get(o, origin="https://" + OTHER)); await one("no screen lock", lambda o: a.get(o, flags=0x19)); await one("a question from the page's second step", lambda o: a.get(q))
    await one("somebody else's passkey", lambda o: SoftKey().get(o))
    st, d = None, None
    async with person("203.0.113.22") as b:         # a used question, and then the code in the same sign-in
        st, d = await first(b, "max"); tk, o = d["token"], d["passkey"]; bad = a.get(o); bad["response"]["signature"] = bad["response"]["signature"][:-8] + "AAAAAAAA"
        st, x = await p(b, "/portal/login/mfa", token=tk, passkey=bad); ok("sign-in, wrong signature: refused", st == 401, st)
        st, x = await p(b, "/portal/login/mfa", token=tk, passkey=a.get(o)); ok("sign-in, a used question: refused", st == 401, st)
        st, x = await p(b, "/portal/login/mfa", token=tk, code=code("max")); ok("the code still works in the same sign-in", st == 200 and await alive(b), (st, x))
        st, x = await p(b, "/portal/login/mfa", token=tk, passkey=a.get(o)); ok("and that sign-in is over", st == 401, st)
    copy_ = SoftKey(count=1); copy_.key, copy_.id, copy_.handle = a.key, a.id, a.handle
    async with person("203.0.113.23") as b:
        st, d = await first(b, "max"); st, x = await p(b, "/portal/login/mfa", token=d["token"], passkey=copy_.get(d["passkey"])); ok("a copied key with an old counter: refused", st == 401, st)
    async with person("203.0.113.24") as b, person("203.0.113.25") as thief:
        st, d = await first(b, "max"); st, e = await first(thief, "max"); st, x = await p(thief, "/portal/login/mfa", token=e["token"], passkey=a.get(d["passkey"])); ok("the question of another sign-in: refused", st == 401, st)
        r = await asyncio.gather(*(p(b, "/portal/login/mfa", token=d["token"], passkey=y) for y in [a.get(d["passkey"])] * 3)); ok("one question sent three times at once: at most one session", sum(x[0] == 200 for x in r) <= 1, [x[0] for x in r])
    async with aiohttp.ClientSession() as s:
        st, d = await fetch(s, "POST", AUTH + "/portal/passkey", json={"action": "start", "client_id": CID, "address": RP, "flow": "x"}, headers={"X-Sentinel-Client-IP": "203.0.113.28"}); ok("the hub's door for the portal does not exist for visitors", st == 404, st)
        st, d = await fetch(s, "POST", AUTH + "/portal/passkey", json={"action": "start", "client_id": CID, "address": RP, "flow": "x"}); ok("nor for a made-up sign-in", st == 401, st)


async def with_key(who, key, ip):
    await two_step(who)
    async with person(ip) as b:
        await by_code(b, who); await step(b, who); st, d = await add(b, who, key, "Key"); ok(f"{who} adds a passkey", d.get("ok"), d)


async def ravi(owner):
    a = SoftKey(); await with_key("ravi", a, "203.0.113.60")
    async with person("203.0.113.26") as b:         # removed or disabled while the question is open
        st, d = await first(b, "ravi"); st, x = await ws(owner, "user_set_active", user_id=IDS["ravi"], active=False); ok("owner disables ravi", x.get("ok"), x)
        st, x = await p(b, "/portal/login/mfa", token=d["token"], passkey=a.get(d["passkey"])); ok("disabled account: the passkey is refused", st == 403 and x.get("code") == "inactive" and x.get("restart") and "Cookie" not in b.headers, (st, x))
        await ws(owner, "user_set_active", user_id=IDS["ravi"], active=True)
    async with person(LAN) as b, aiohttp.ClientSession() as s:      # password at the site, passkey from the internet, and the account becomes local only
        st, d = await first(b, "ravi"); await hub_ws(s, "config/auth/update", user_id=IDS["ravi"], local_only=True); b.headers["X-Real-IP"] = "203.0.113.27"
        st, x = await p(b, "/portal/login/mfa", token=d["token"], passkey=a.get(d["passkey"])); ok("local-only account from the internet: the passkey is refused", st == 403 and x.get("code") == "site_only" and "site network" in str(x) and "Cookie" not in b.headers, (st, x))
        await hub_ws(s, "config/auth/update", user_id=IDS["ravi"], local_only=False)
    async with person(LAN) as b, aiohttp.ClientSession() as s:      # the hub does not take the tailnet for the site (TEZ-1068), and its refusal is not a wrong try
        got = []
        for _ in range(6):
            b.headers["X-Real-IP"] = LAN; st, d = await first(b, "ravi"); await hub_ws(s, "config/auth/update", user_id=IDS["ravi"], local_only=True)
            b.headers["X-Real-IP"] = TAIL; st, x = await p(b, "/portal/login/mfa", token=d["token"], passkey=a.get(d["passkey"])); got.append((st, x.get("code"), "Cookie" in b.headers))
            st, x = await first(b, "ravi"); got.append("passkey" in x)
            await hub_ws(s, "config/auth/update", user_id=IDS["ravi"], local_only=False)
        ok("local-only account on the tailnet: refused six times, as with the code, and no passkey is offered", got == [(403, "site_only", False), False] * 6, got)
        st, d = await first(b, "ravi"); st, x = await p(b, "/portal/login/mfa", token=d["token"], passkey=a.get(d["passkey"])); ok("not local only any more: the passkey works at once, so nothing was counted", st == 200, (st, x))
    app = {"User-Agent": "HomeSentinel/1.0 SentinelPhone/" + "0" * 32}
    async with person("203.0.113.28") as b:         # the page inside the phone app of a phone the hub does not know (removed, TEZ-1016)
        b.headers.update(app); st, d = await first(b, "ravi"); st, x = await p(b, "/portal/login/mfa", token=d["token"], passkey=a.get(d["passkey"]))
        ok("a passkey brings no removed phone back into the portal", st == 403 and x.get("code") == "phone_removed" and "Cookie" not in b.headers, (st, x))


async def tara():
    a = SoftKey(); await with_key("tara", a, "203.0.113.70")
    n, st = 0, 0
    async with person("203.0.113.29") as b, person("203.0.113.30") as b2:
        st, d = await first(b2, "tara")
        while st != 429 and n < 14:                 # wrong passkeys and wrong codes count together
            y, z = await first(b, "tara")
            for i in range(2):
                n += 1; st, x = await p(b, "/portal/login/mfa", token=z.get("token"), **({"code": wrong("tara")} if n % 2 else {"passkey": a.get({"rpId": RP, "challenge": "AAAA"})}))
        ok("wrong passkeys count towards the limit of wrong codes", st == 429 and 10 <= n <= 12, (n, st))
        st, x = await p(b2, "/portal/login/mfa", token=d["token"], passkey=a.get(d["passkey"])); ok("then a right passkey has to wait too", st == 429, (st, x))


async def hub_ws(s, _t, **k):
    async with s.ws_connect(HUB + "/api/websocket") as w:
        await w.receive_json(); await w.send_json({"type": "auth", "access_token": k.pop("_as", None) or TOKEN[0]}); await w.receive_json()
        await w.send_json({"id": 1, "type": _t, **k}); return await w.receive_json()
TOKEN = [""]


async def nora():
    """The Link sign-in page in a normal browser."""
    a, ip = SoftKey(), "203.0.113.40"; await two_step("nora")
    async with person(ip) as b:
        await by_code(b, "nora"); await step(b, "nora"); st, d = await add(b, "nora", a, "Laptop"); ok("nora adds a passkey", d.get("ok"), d)
        st, d = await get(b, "/portal/stepup?passkey=1"); other = d["passkey"]
    async with aiohttp.ClientSession() as s:
        async def page(form=None, ip=ip, host=RP, client=(APP, REDIR), ua=CHROME):
            v = secrets.token_urlsafe(48); base = {"client_id": client[0], "redirect_uri": client[1], "state": "s", "response_type": "code", "code_challenge_method": "S256",
                                                   "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()}
            async with s.post(AUTH + "/authorize", data=form or {**base, "username": "nora", "password": PW["nora"]}, headers={"X-Sentinel-Client-IP": ip, "Host": host, **ua}, allow_redirects=False) as r:
                t = await r.text(); m = re.search(r'id="pko">(.*?)</script>', t); f = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', t))
                loc = r.headers.get("Location", ""); return types_(status=r.status, text=t, csp=r.headers.get("Content-Security-Policy", ""), options=json.loads(m[1]) if m else None,
                                                                   form={k: html.unescape(x) for k, x in f.items()}, code=loc.split("code=")[1].split("&")[0] if "code=" in loc else "", v=v)
        x = await page(); nonce = re.search(r"script-src 'nonce-([^']+)'", x.csp)
        ok("Link page: passkey first, the code below it", x.status == 200 and x.options and x.options["rpId"] == RP and 0 < x.text.find('id="pkb"') < x.text.find('name="code"'), x.status)
        ok("Link page: only its own script may run", nonce and f'<script nonce="{nonce[1]}">' in x.text and "unsafe-inline'; script" not in x.csp and "script-src 'unsafe" not in x.csp, x.csp)
        y = await page({**x.form, "passkey": json.dumps(a.get(x.options, origin="https://" + OTHER))}); ok("Link page: another address is refused, with a new question", y.status == 401 and not y.code and y.options["challenge"] != x.options["challenge"], y.status)
        z = await page({**y.form, "passkey": json.dumps(a.get(other))}); ok("Link page: a question from the portal is refused", z.status == 401 and not z.code, z.status)
        z = await page({**y.form, "passkey": "{bad"}); ok("Link page: rubbish is refused", z.status == 401 and not z.code, z.status)
        w = await page({**z.form, "passkey": json.dumps(a.get(z.options))}); ok("Link page: the passkey gives a one-time code", w.status == 302 and w.code, w.status)
        st, d = await fetch(s, "POST", AUTH + "/token", data={"grant_type": "authorization_code", "client_id": APP, "redirect_uri": REDIR, "code": w.code, "code_verifier": x.v}, headers={"X-Sentinel-Client-IP": ip}); ok("and that a session", st == 200 and d.get("access_token"), st)
        w = await page({**z.form, "code": code("nora")}); ok("Link page: that sign-in is over", w.status == 400 and not w.code, w.status)
        x = await page(); w = await page({**x.form, "code": code("nora")}); ok("Link page: the code works as before", w.status == 302 and w.code, w.status)
        x = await page(host="192.168.1.5", ip=LAN); ok("Link page on the site address: code only, no script", x.status == 200 and not x.options and "script" not in x.text + x.csp and 'name="code"' in x.text, x.status)
        x = await page(client=("in.tezsolutions.homesentinel", "in.tezsolutions.homesentinel:/oauth")); ok("phone app: the code stays first", x.options and 0 < x.text.find('name="code"') < x.text.find('id="pkb"'), (x.status, x.text[:0]))
        x = await page(ua={"User-Agent": "Mozilla/5.0 (Linux; Android 16; wv) AppleWebKit/537.36 Version/4.0 Chrome/143.0.0.0 Mobile Safari/537.36"}); ok("inside an app's own web view: code only", x.status == 200 and not x.options, x.status)


class types_:
    def __init__(self, **k):
        self.__dict__.update(k)


async def lena(owner):
    """The lost phone."""
    a, ip = SoftKey(), "203.0.113.50"; await two_step("lena")
    async with person(ip) as b, person("203.0.113.51") as late, aiohttp.ClientSession() as s:
        await by_code(b, "lena"); await step(b, "lena"); st, d = await add(b, "lena", a, "Lost phone"); ok("lena adds a passkey", d.get("ok"), d)
        v = secrets.token_urlsafe(48); f = {"client_id": APP, "redirect_uri": REDIR, "state": "s", "response_type": "code", "code_challenge_method": "S256", "username": "lena", "password": PW["lena"],
                                            "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()}
        h = {"X-Sentinel-Client-IP": ip}
        async with s.post(AUTH + "/authorize", data=f, headers=h) as r:
            tk = re.search(r'name="ticket" value="([^"]+)"', await r.text())[1]
        async with s.post(AUTH + "/authorize", data={**f, "ticket": tk, "code": code("lena")}, headers=h, allow_redirects=False) as r:
            c = r.headers.get("Location", "code=").split("code=")[1].split("&")[0]
        st, app = await fetch(s, "POST", AUTH + "/token", data={"grant_type": "authorization_code", "client_id": APP, "redirect_uri": REDIR, "code": c, "code_verifier": v}, headers=h); ok("lena's phone app has a session", st == 200, st)
        api = lambda: fetch(s, "GET", AUTH.replace("/auth", "/me"), headers={"Authorization": "Bearer " + app["access_token"], **h})  # noqa: E731
        ok("and it works", (await api())[0] == 200); st, q = await first(late, "lena")
        st, d = await ws(owner, "user_detail", user_id=IDS["lena"]); ok("the Users page counts the passkeys", d["result"]["passkeys"] == 1, d)
        st, d = await ws(owner, "user_mfa_reset", user_id=IDS["lena"]); ok("lost phone: reset", d.get("ok") and d["result"]["passkeys"] == 1, d)
        ok("the portal session is over", await ended(b)); ok("the phone app session too", (await api())[0] == 401)
        st, d = await fetch(s, "POST", AUTH + "/token", data={"grant_type": "refresh_token", "client_id": APP, "refresh_token": app["refresh_token"]}, headers=h); ok("and it cannot renew", st == 400, st)
        st, d = await p(late, "/portal/login/mfa", token=q["token"], passkey=a.get(q["passkey"])); ok("the lost passkey is refused, also for a sign-in that had begun", st == 401 and "Cookie" not in late.headers, (st, d))
    async with person("203.0.113.52") as b:
        st, d = await first(b, "lena"); ok("from the internet lena waits for a new two-step", st == 403 and d.get("code") == "needs_2fa", (st, d))
    await two_step("lena")          # and the same through the hub's own page, which knows nothing of passkeys
    async with person(ip) as b, aiohttp.ClientSession() as s:
        await by_code(b, "lena"); await step(b, "lena"); await add(b, "lena", a, "New phone")
        st, fl = await fetch(s, "POST", HUB + "/auth/login_flow", json={"client_id": CID, "handler": ["homeassistant", None], "redirect_uri": CID})
        for body in ({"username": "lena", "password": PW["lena"]}, {"code": code("lena")}):
            st, r = await fetch(s, "POST", f"{HUB}/auth/login_flow/{fl['flow_id']}", json={**body, "client_id": CID})
        st, t = await fetch(s, "POST", HUB + "/auth/token", data={"grant_type": "authorization_code", "code": r.get("result", ""), "client_id": CID})
        r = await hub_ws(s, "auth/depose_mfa", _as=t.get("access_token"), mfa_module_id="totp"); st, d = await ws(owner, "user_detail", user_id=IDS["lena"])
        ok("two-step turned off on the hub's own page: the passkeys go too", r.get("success") and d["result"]["passkeys"] == 0, (r, d))


async def main():
    await lab.idp(); await lab.broker()
    async with aiohttp.ClientSession() as s, person(LAN) as owner:
        TOKEN[0] = await lab.new_hub(s); st, d = await first(owner, "owner"); ok("owner signs in on the site", st == 200, st)
        for n in PEOPLE:
            st, d = await ws(owner, "user_create", name=n.title(), username=n, password=PW[n], role="homeowner"); IDS[n] = (d.get("result") or {}).get("id")
        await ws(owner, "signin_link_email", user_id=IDS["gina"], email="gina@lab.test", current_password=PW["owner"]); await ws(owner, "signin_allow", user_id=IDS["gina"], allowed=True, current_password=PW["owner"])
        for cid, uri in ((APP, REDIR), ("in.tezsolutions.homesentinel", "in.tezsolutions.homesentinel:/oauth")):
            st, d = await p(owner, "/portal/ws", type="sentinel_link/client_save", client_id=cid, name="Lab", redirect_uris=[uri]); ok(f"app {cid} registered", d.get("ok"), d)
        for name, r in zip(PEOPLE, await asyncio.gather(gina(), max_attacks(), nora(), lena(owner), ravi(owner), tara(), return_exceptions=True)):
            if isinstance(r, BaseException):
                import traceback
                ok(f"{name}: all checks ran", False, repr(r)); print("".join(traceback.format_exception(r)[-2:])[-500:])
        st, d = await ws(owner, "login_list", limit=500); L = d["result"]; E = L["logins"]
        have = lambda **k: any(all(e.get(x) == y for x, y in k.items()) for e in E)  # noqa: E731
        ok("history: signed in with a passkey, portal and Link page", have(username="gina", method="passkey", outcome="success", door="portal") and have(username="nora", method="passkey", outcome="success", door="link_app"))
        ok("history: refused passkeys", have(username="max", method="passkey", outcome="wrong_2fa")); ok("history: added and removed, with name and who did it", have(username="gina", outcome="passkey_added", item="Laptop") and have(username="lena", outcome="passkey_removed", item="Lost phone", by="Owner"))
        ok("history verifies", L["integrity"]["ok"])
        r = await hub_ws(s, "persistent_notification/get"); ok("alert for a change", any(x["title"] == "Passkey removed" and "Lost phone" in x["message"] for x in r["result"]))
        await ws(owner, "user_remove", user_id=IDS["nora"]); await asyncio.sleep(.5); f = json.load(open("/c/.storage/hub_mgmt_passkeys")); ok("a removed person leaves no passkey behind", IDS["nora"] not in f["data"]["users"], list(f["data"]["users"]))


if __name__ == "__main__":
    asyncio.run(main())
    lab.result()
