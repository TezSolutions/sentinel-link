#!/usr/bin/env python3
"""Google and Apple stand in for the password only (TEZ-1017): from the internet everybody needs the second step after them, too.

Run by tests/lab_second_step_idp.sh in a throwaway container: a new hub core on 127.0.0.1:8123, the shipped portal.py on its socket, and a fake
Google and Apple in this process.  "gina" has two-step sign-in, "nora" has not.  Prints no password, code or token."""
import asyncio, base64, functools, hashlib, itertools, json, re, secrets, ssl, sys, time
from urllib.parse import unquote, urlsplit
import aiohttp, jwt, pyotp
from aiohttp import web
from cryptography.hazmat.primitives.asymmetric import ec, rsa

HUB, SOCK = "http://127.0.0.1:8123", "/run/tez-portal/portal.sock"
AUTH, CID = HUB + "/api/sentinel_link/v1/auth", HUB + "/"
AUD = {"google": "lab-web.apps.googleusercontent.com", "apple": "in.tezsolutions.homesentinel"}
ISS = {"google": "https://accounts.google.com", "apple": "https://appleid.apple.com"}
KEY = {"google": rsa.generate_private_key(public_exponent=65537, key_size=2048), "apple": ec.generate_private_key(ec.SECP256R1())}
APP, REDIR = "lab.homesentinel", "in.tezsolutions.homesentinel:/oauth"
NET, NET2, LAN, TAIL = "203.0.113.10", "203.0.113.99", "192.168.1.20", "100.101.102.103"
TOWER = "https://node.controltower.lab.test"
PW = {n: secrets.token_urlsafe(18) for n in ("owner", "gina", "nora")}
SUB = {(p, n): f"{p}-{n}-{secrets.token_hex(4)}" for p in AUD for n in ("gina", "nora")}
R = []


def ok(n, c, x=""):
    x = re.sub(r"('(?:[a-z_]*token|ticket|code|secret|nonce)': ')[^']{12,}'", r"\1***'", str(x))
    R.append(bool(c)); print(("PASS " if c else "FAIL ") + n + (f"  [{x[:220]}]" if x and not c else ""), flush=True)


def certs(folder):
    """A lab CA and the certificate of the fake Google and Apple."""
    import datetime, ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    now, ca, key = datetime.datetime.now(datetime.timezone.utc), ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    name = lambda n: x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, n)])  # noqa: E731

    def cert(subject, pub, is_ca, *ext):
        b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name("lab-ca")).public_key(pub).serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=2))
             .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False))
        if is_ca:
            b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        for e in ext:
            b = b.add_extension(e, critical=False)
        return b.sign(ca, hashes.SHA256()).public_bytes(ser.Encoding.PEM)
    open(f"{folder}/ca.pem", "wb").write(cert("lab-ca", ca.public_key(), True))
    open(f"{folder}/idp.pem", "wb").write(cert("lab-idp", key.public_key(), False, x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])))
    open(f"{folder}/idp.key", "wb").write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))


async def idp():
    async def keys(req):
        p = req.match_info["p"]
        alg = jwt.algorithms.RSAAlgorithm if p == "google" else jwt.algorithms.ECAlgorithm
        d = json.loads(alg.to_jwk(KEY[p].public_key())); d.update(kid="k-" + p, alg="RS256" if p == "google" else "ES256", use="sig")
        return web.json_response({"keys": [d]}, headers={"Cache-Control": "public, max-age=3600"})
    app = web.Application(); app.router.add_get("/{p}", keys); run = web.AppRunner(app); await run.setup()
    c = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH); c.load_cert_chain("/t/idp.pem", "/t/idp.key")
    await web.TCPSite(run, "127.0.0.1", 9443, ssl_context=c).start()


async def broker():
    """Just enough MQTT for Sentinel Link's set-up: accepts the connection and answers subscriptions and pings."""
    async def client(r, w):
        v5 = False
        try:
            while True:
                kind, n, shift = (await r.readexactly(1))[0], 0, 0
                while True:
                    b = (await r.readexactly(1))[0]; n |= (b & 127) << shift; shift += 7
                    if not b & 128:
                        break
                body = await r.readexactly(n)
                if kind >> 4 == 1:
                    v5 = body[6] == 5; w.write(b"\x20\x03\x00\x00\x00" if v5 else b"\x20\x02\x00\x00")
                elif kind >> 4 == 8:
                    w.write(b"\x90\x04" + body[:2] + b"\x00\x00" if v5 else b"\x90\x03" + body[:2] + b"\x00")
                elif kind >> 4 == 12:
                    w.write(b"\xd0\x00")
                elif kind >> 4 == 14:
                    break
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        w.close()
    await asyncio.start_server(client, "127.0.0.1", 1883)


async def camera():
    """Stands in for the stream server: video without an end for whoever the portal lets through."""
    async def client(r, w):
        try:
            await r.readuntil(b"\r\n\r\n")
            while True:
                w.write(b"video" * 100); await w.drain(); await asyncio.sleep(.2)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        w.close()
    await asyncio.start_server(client, "127.0.0.1", 8554)


def mint(p, who, nonce, email=None):
    now = int(time.time())
    c = {"iss": ISS[p], "aud": AUD[p], "sub": SUB[p, who], "iat": now, "exp": now + 600, "nonce": hashlib.sha256(nonce.encode()).hexdigest() if p == "apple" else nonce}
    if email:
        c.update(email=email, email_verified=True)
    return jwt.encode(c, KEY[p], algorithm="RS256" if p == "google" else "ES256", headers={"kid": "k-" + p})


async def fetch(s, method, url, **k):
    async with s.request(method, url, **k) as r:
        try:
            return r.status, await r.json(content_type=None)
        except ValueError:
            return r.status, None


async def new_hub(s):
    """Waits for the hub, makes its owner and sets up Sentinel Link.  Returns the owner's hub token."""
    j = functools.partial(fetch, s)
    for _ in range(80):
        try:
            if (await j("GET", HUB + "/api/onboarding"))[0] == 200:
                break
        except aiohttp.ClientError:
            pass
        await asyncio.sleep(.5)
    st, d = await j("POST", HUB + "/api/onboarding/users", json={"client_id": CID, "name": "Owner", "username": "owner", "password": PW["owner"], "language": "en"})
    st, t = await j("POST", HUB + "/auth/token", data={"grant_type": "authorization_code", "code": d["auth_code"], "client_id": CID}); ok("new hub has its owner", st == 200, st)
    H = {"Authorization": "Bearer " + t["access_token"]}
    for step, b in (("core_config", {}), ("integration", {"client_id": CID, "redirect_uri": HUB + "/?auth_callback=1"})):
        await j("POST", f"{HUB}/api/onboarding/{step}", json=b, headers=H)
    st, f = await j("POST", HUB + "/api/config/config_entries/flow", json={"handler": "sentinel_link", "show_advanced_options": False}, headers=H)
    br = lambda p: {f"{p}_host": "127.0.0.1", f"{p}_port": 1883, f"{p}_username": "", f"{p}_password": "", f"{p}_tls": False}  # noqa: E731
    for _ in range(4):
        if not isinstance(f, dict) or f.get("type") != "form":
            break
        st, f = await j("POST", f"{HUB}/api/config/config_entries/flow/{f['flow_id']}", headers=H,
                        json={"local_broker": br("local"), "cloud_broker": {**br("cloud"), "node_id": "lab"}}.get(f["step_id"], {}))
    ok("Sentinel Link is set up", isinstance(f, dict) and f.get("type") == "create_entry", (st, f)); await asyncio.sleep(4)
    return t["access_token"]


def person(ip, host="lab.portal.tezsolutions.in"):       # a browser: own cookies, and the address nginx would report
    return aiohttp.ClientSession(connector=aiohttp.UnixConnector(SOCK), cookie_jar=aiohttp.CookieJar(unsafe=True),
                                 headers={"X-Real-IP": ip, "X-Requested-With": "portal", "Host": host})


async def p(b, path, **body):
    async with b.post("http://portal" + path, json=body) as r:
        if "tez_session" in r.cookies:         # it is a Secure cookie, and this socket is not TLS: carry it by hand
            b.headers["Cookie"] = "tez_session=" + r.cookies["tez_session"].value
        return r.status, await r.json(content_type=None)


async def main():
    await idp(); await broker(); await camera()
    async with aiohttp.ClientSession() as s:
        j = functools.partial(fetch, s); t = {"access_token": await new_hub(s)}; H = {"Authorization": "Bearer " + t["access_token"]}

        async def google(b, who, email=None):
            st, n = await p(b, "/portal/login/google/start")
            return (st, n) if st != 200 else await p(b, "/portal/login/google", token=n["token"], id_token=mint("google", who, n["nonce"], email))

        async def me(b):
            async with b.get("http://portal/portal/me") as r:
                return r.status

        def is_in(b):
            return "Cookie" in b.headers
        async with person(LAN) as own, person(LAN) as gl:
            st, d = await p(own, "/portal/login", username="owner", password=PW["owner"]); ok("owner signs in on the site", st == 200, (st, d))
            st, d = await j("GET", AUTH + "/methods"); ok("hub offers Google and Apple", d.get("google") and d.get("apple"), d)
            ids = {}
            for n in ("gina", "nora"):
                st, d = await p(own, "/portal/ws", type="hub_mgmt/user_create", name=n.title(), username=n, password=PW[n], role="homeowner"); ids[n] = (d.get("result") or {}).get("id")
                st, d = await p(own, "/portal/ws", type="hub_mgmt/signin_link_email", user_id=ids[n], email=f"{n}@lab.test", current_password=PW["owner"]); ok(f"owner links Google for {n}", d.get("ok"), d)
                if n == "gina":
                    async with person(NET) as b:
                        st, d = await google(b, "gina", "gina@lab.test"); ok("Google is off for a person until the owner allows it", st == 401 and not is_in(b), (st, d))
                st, d = await p(own, "/portal/ws", type="hub_mgmt/signin_allow", user_id=ids[n], allowed=True, current_password=PW["owner"]); ok(f"owner allows it for {n}", d.get("ok"), d)
            await p(gl, "/portal/login", username="gina", password=PW["gina"]); st, d = await p(gl, "/portal/ws", type="hub_mgmt/mfa_start", current_password=PW["gina"])
            totp = pyotp.TOTP(d["result"]["secret"]); st, d = await p(gl, "/portal/ws", type="hub_mgmt/mfa_confirm", code=totp.now()); ok("gina turns on two-step", d.get("ok"), d)
        wrong = lambda: f"{(int(totp.now()) + 111111) % 1000000:06d}"  # noqa: E731

        print("-- portal")
        async with person(NET) as b:
            st, d = await google(b, "nora", "nora@lab.test"); ok("internet, no two-step: Google alone is refused", st == 403 and d.get("code") == "needs_2fa" and not is_in(b), (st, d))
        async with person(LAN) as b:
            st, d = await google(b, "nora", "nora@lab.test"); ok("on the site, no two-step: Google signs in as before", st == 200 and d.get("ok") and is_in(b), (st, d))
            b.headers["X-Real-IP"] = NET; ok("that session is worth nothing from the internet", await me(b) == 401)
        async with person(NET) as b, person(NET2) as thief:
            st, d = await google(b, "gina", "gina@lab.test"); ok("internet, two-step: Google asks for the code, no session yet", st == 200 and d.get("mfa") is True and not is_in(b) and set(d) == {"mfa", "token"}, (st, d)); tk = d.get("token")
            st, d = await p(b, "/portal/login/mfa", token=tk, code=wrong()); ok("wrong code refused", st == 401 and not is_in(b), (st, d))
            st, d = await p(thief, "/portal/login/mfa", token=tk, code=wrong()); ok("wrong code from another address refused", st == 401 and not is_in(thief), (st, d))
            st, d = await p(b, "/portal/login/mfa", token=tk, code=totp.now()); ok("right code signs in", st == 200 and d.get("ok") and is_in(b) and await me(b) == 200, (st, d))
            st, d = await p(b, "/portal/login/mfa", token=tk, code=totp.now()); ok("the same sign-in works once", st == 401, (st, d))
            st, d = await p(b, "/portal/ws", type="hub_mgmt/user_create", name="X", username="xx1", password=PW["nora"], role="viewer"); ok("risky actions ask for the code again", st == 403 and d.get("code") == "step_up", (st, d))

        print("-- phone app and connected services")
        st, _ = await j("PUT", AUTH + "/clients", json={"client_id": APP, "name": "Lab", "redirect_uris": [REDIR]}, headers=H)
        async with person(LAN) as own:
            await p(own, "/portal/login", username="owner", password=PW["owner"]); st, d = await p(own, "/portal/ws", type="sentinel_link/client_save", client_id=APP, name="Lab", redirect_uris=[REDIR])
            if not d.get("ok"):
                st, d = await p(own, "/portal/ws", type="sentinel_link/client_save", client={"client_id": APP, "name": "Lab", "redirect_uris": [REDIR]})
            ok("app registered", d.get("ok"), d)

        async def app(prov, who, ip):
            v = secrets.token_urlsafe(48); ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
            base, h = {"client_id": APP, "redirect_uri": REDIR, "code_challenge": ch}, {"X-Sentinel-Client-IP": ip}
            st, n = await j("POST", AUTH + "/idtoken/nonce", json=base, headers=h)
            if st != 200:
                return st, n, base, h, v
            st, d = await j("POST", AUTH + "/idtoken", json={**base, "provider": prov, "nonce_id": n["nonce_id"], "id_token": mint(prov, who, n["nonce"], f"{who}@lab.test"), "state": "s"}, headers=h)
            return st, d, base, h, v
        # Apple can only be linked by the person: bind it through the person's own session on the site
        for n in ("gina", "nora"):
            async with person(LAN) as b:
                st, d = await p(b, "/portal/login", username=n, password=PW[n])
                if d.get("mfa"):
                    st, d = await p(b, "/portal/login/mfa", token=d["token"], code=totp.now())
                st, d = await p(b, "/portal/ws", type="hub_mgmt/signin_self_nonce"); r = d.get("result") or {}
                st, d = await p(b, "/portal/ws", type="hub_mgmt/signin_link_self", provider="apple", nonce_id=r.get("nonce_id"), id_token=mint("apple", n, r.get("nonce", "")), current_password=PW[n])
                ok(f"{n} links Apple", d.get("ok"), d)
        for i, prov in enumerate(("google", "apple")):
            st, d, *_ = await app(prov, "nora", f"203.0.113.{30 + i}"); ok(f"internet, no two-step: {prov} alone is refused", st == 403 and "needs_2fa" in str(d) and "code" not in d, (st, d))
            st, d, *_ = await app(prov, "nora", LAN); ok(f"on the site, no two-step: {prov} signs in as before", st == 200 and d.get("code"), (st, d))
            for where, ip in (("internet", f"203.0.113.{40 + i}"), ("site", LAN)):
                st, d, base, h, v = await app(prov, "gina", ip); tk = (d or {}).get("ticket")
                ok(f"{where}, two-step: {prov} asks for the code", st == 403 and "mfa_required" in str(d) and tk and "code" not in d, (st, list(d or {})))
                st, d = await j("POST", AUTH + "/idtoken/code", json={**base, "ticket": tk, "code": wrong()}, headers=h); ok(f"{where}: {prov}, wrong code refused", st in (400, 401, 403) and "code" not in (d or {}), (st, d))
                st, d = await j("POST", AUTH + "/idtoken/code", json={**base, "ticket": tk, "code": totp.now(), "code_challenge": "A" * 43}, headers=h); ok(f"{where}: {prov}, ticket taken to another app sign-in refused", st != 200, st)
                st, d, base, h, v = await app(prov, "gina", ip); tk = d.get("ticket")
                st, d = await j("POST", AUTH + "/idtoken/code", json={**base, "ticket": tk, "code": totp.now()}, headers=h); ok(f"{where}: {prov}, right code gives a one-time code", st == 200 and d.get("code"), (st, d))
                st, d = await j("POST", AUTH + "/token", data={"grant_type": "authorization_code", "code": (d or {}).get("code", ""), "client_id": APP, "redirect_uri": REDIR, "code_verifier": v}, headers=h); ok(f"{where}: {prov}, and that a session", st == 200 and d.get("access_token"), st)
        print("-- a \"local only\" account (TEZ-971): everything on the site, nothing from the internet")
        async def site_only(on):
            async with s.ws_connect(HUB + "/api/websocket") as ws:
                await ws.receive_json(); await ws.send_json({"type": "auth", "access_token": t["access_token"]}); await ws.receive_json()
                for i, n in enumerate(("gina", "nora")):
                    await ws.send_json({"id": i + 1, "type": "config/auth/update", "user_id": ids[n], "local_only": on}); r = await ws.receive_json()
                    ok(f"{n} is local only: {on}", r.get("success") and r["result"]["user"]["local_only"] is on, r)

        async def page(who, ip, **more):        # the password page of Sentinel Link
            v = secrets.token_urlsafe(48); ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
            f = {"client_id": APP, "redirect_uri": REDIR, "state": "s", "code_challenge": ch, "code_challenge_method": "S256", "response_type": "code", "username": who, "password": PW[who]}
            async with s.post(AUTH + "/authorize", data=f, headers={"X-Sentinel-Client-IP": ip}, allow_redirects=False) as r:
                loc = r.headers.get("Location", ""); return r.status, await r.text(), (loc.split("code=")[1].split("&")[0] if "code=" in loc else ""), v

        async def tokens(ip, **f):
            return await j("POST", AUTH + "/token", data={"client_id": APP, "redirect_uri": REDIR, **f}, headers={"X-Sentinel-Client-IP": ip})

        async def link_ws(token, ip, path="/api/sentinel_link/v1/ws"):
            async with s.ws_connect(HUB + path, headers={"X-Sentinel-Client-IP": ip}) as ws:
                m = await ws.receive_json()
                if m["type"] == "auth_required":
                    await ws.send_json({"type": "auth", "access_token": token}); m = await ws.receive_json()
                return m["type"]
        async with person(NET) as early:
            st, d = await p(early, "/portal/login", username="gina", password=PW["gina"]); st, d = await p(early, "/portal/login/mfa", token=d["token"], code=totp.now())
            ok("gina, internet: signed in with password and code", st == 200 and await me(early) == 200, (st, d)); await site_only(True); await asyncio.sleep(31)
            ok("local only turned on: that session ends within half a minute", await me(early) == 401)
        say = "only on the site network"
        for i, n in enumerate(("nora", "gina")):
            st, text, code, _v = await page(n, f"203.0.113.{60 + i}"); ok(f"{n}, internet: the right password is refused", st == 403 and say in text and not code, st)
            for prov in ("google", "apple"):
                st, d, *_ = await app(prov, n, f"203.0.113.{62 + i}"); ok(f"{n}, internet: {prov} is refused", st == 403 and d.get("error") == "site_only" and "code" not in d and "ticket" not in d, (st, d))
            async with person(f"203.0.113.{64 + i}") as b:
                st, d = await google(b, n, f"{n}@lab.test"); ok(f"{n}, internet: portal, Google is refused", st in (401, 403) and say in str(d) and not is_in(b), (st, d))
            async with person(f"203.0.113.{66 + i}") as b:
                st, d = await p(b, "/portal/login", username=n, password=PW[n])
                if d.get("mfa"):
                    st, d = await p(b, "/portal/login/mfa", token=d["token"], code=totp.now())
                ok(f"{n}, internet: portal, password is refused, and it says why", st == 403 and say in str(d) and not is_in(b), (st, d))
        async with person(TAIL) as b:           # the hub does not take the tailnet for the site network (TEZ-1068)
            got = []
            for _ in range(6):                  # a sixth try after five failed ones would get 429
                st, d = await p(b, "/portal/login", username="gina", password=PW["gina"]); st, d = await p(b, "/portal/login/mfa", token=d.get("token"), code=totp.now()); got.append((st, d.get("code"), say in str(d)))
            ok("gina, tailnet: password and right code get the right message, six times", got == [(403, "site_only", True)] * 6 and not is_in(b), got)
            st, d = await p(b, "/portal/login", username="nora", password=PW["nora"]); ok("nora, tailnet: the right password gets the same message", st == 403 and say in str(d) and not is_in(b), (st, d))
            got = []
            for _ in range(6):                  # a new sign-in for each code: the hub ends one after three wrong codes
                st, d = await p(b, "/portal/login", username="gina", password=PW["gina"])
                if d.get("mfa"):
                    st, d = await p(b, "/portal/login/mfa", token=d["token"], code=wrong())
                got.append((st, "code is not right" in str(d)))
            ok("gina, tailnet: wrong codes are still counted, five and then a pause", got == [(401, True)] * 5 + [(429, False)], got)
        async with person(LAN) as b:
            st, d = await p(b, "/portal/login", username="nora", password=PW["nora"]); ok("nora, site: portal signs in as before", st == 200 and is_in(b), (st, d))
        async with person(LAN) as b:            # password on the site, code from the internet (TEZ-1054)
            st, d = await p(b, "/portal/login", username="gina", password=PW["gina"]); tk = d.get("token"); b.headers["X-Real-IP"] = NET
            st, d = await p(b, "/portal/login/mfa", token=tk, code=totp.now()); ok("gina: portal, password on the site and code from the internet is refused", bool(tk) and st == 403 and say in str(d) and not is_in(b), (st, d.get("code")))
        async with person(LAN) as b:
            st, d = await google(b, "gina", "gina@lab.test"); tk = d.get("token"); b.headers["X-Real-IP"] = NET
            st, d = await p(b, "/portal/login/mfa", token=tk, code=totp.now()); ok("gina: portal, Google on the site and code from the internet is refused", bool(tk) and st in (401, 403) and not is_in(b), (st, d.get("code")))
        async with person(LAN) as b:
            st, d = await p(b, "/portal/login", username="gina", password=PW["gina"]); st, d = await p(b, "/portal/login/mfa", token=d["token"], code=totp.now()); ok("gina, site: portal session", st == 200 and await me(b) == 200, st)
            b.headers["X-Real-IP"] = NET; ok("gina: that session is worth nothing from the internet", await me(b) == 401)
            b.headers["X-Real-IP"] = LAN; ok("gina: and still works on the site", await me(b) == 200)
        for prov in ("google", "apple"):
            st, d, base, h, v = await app(prov, "gina", LAN); st, d = await j("POST", AUTH + "/idtoken/code", json={**base, "ticket": d.get("ticket"), "code": totp.now()}, headers={"X-Sentinel-Client-IP": NET})
            ok(f"gina: app, {prov} on the site and code from the internet is refused", st == 403 and d.get("error") == "site_only", (st, d.get("error")))
        st, _x, code, v = await page("nora", LAN); ok("nora, site: the password page works as before", st == 302 and code, st)
        st, d = await tokens(NET, grant_type="authorization_code", code=code, code_verifier=v); ok("its one-time code is refused from the internet", st == 403 and "access_token" not in d, (st, d))
        st, _x, code, v = await page("nora", LAN); st, d = await tokens(LAN, grant_type="authorization_code", code=code, code_verifier=v); ok("site: session", st == 200, st)
        acc, ref = d["access_token"], d["refresh_token"]; me_ = lambda tk, ip: j("GET", AUTH.replace("/auth", "/me"), headers={"Authorization": "Bearer " + tk, "X-Sentinel-Client-IP": ip})  # noqa: E731
        ok("site: the API answers", (await me_(acc, LAN))[0] == 200); ok("tailnet: the API answers", (await me_(acc, "100.101.102.103"))[0] == 200); ok("internet: the same session gets 401", (await me_(acc, NET))[0] == 401)
        ok("site: the live connection opens", await link_ws(acc, LAN) == "auth_ok"); ok("internet: the live connection is refused", await link_ws(acc, NET) == "auth_invalid")
        gw = "/api/sentinel_link/v1/gateway/websocket"; st, _x, code, v = await page("owner", LAN); st, o = await tokens(LAN, grant_type="authorization_code", code=code, code_verifier=v)
        st, d = await j("PUT", f"{HUB}/api/sentinel_link/v1/gateway/members/{ids['nora']}", json={"role": "adult"}, headers={"Authorization": "Bearer " + o["access_token"]}); ok("nora is an adult of the household", st == 200, (st, d))
        ok("internet: the phone connection is refused", await link_ws(acc, NET, gw) == "auth_invalid"); ok("site: the phone connection opens", await link_ws(acc, LAN, gw) == "auth_ok")
        st, d = await tokens(NET, grant_type="refresh_token", refresh_token=ref); ok("internet: no renewal", st == 403 and d.get("error") == "site_only", (st, d))
        st, d = await tokens(LAN, grant_type="refresh_token", refresh_token=ref); ok("site: the same session renews", st == 200 and d.get("access_token"), (st, d)); acc = d["access_token"]
        st, d = await j("POST", AUTH + "/tokens", json={"name": "panel", "expires_in_days": 30, "max_role": "viewer"}, headers={"Authorization": "Bearer " + acc, "X-Sentinel-Client-IP": LAN})
        svc = (d or {}).get("token", ""); ok("a new service token of that account works on the site", st == 201 and (await me_(svc, LAN))[0] == 200, st)
        ok("and not from the internet", (await me_(svc, NET))[0] == 401)
        await site_only(False); ok("local only off: the session works from the internet again", (await me_(acc, NET))[0] == 200); ok("and so does the service token", (await me_(svc, NET))[0] == 200)

        print("-- connections that are already open when \"local only\" is turned on (TEZ-1060)")
        live = {}           # (what, where) -> None while it is open, then when it ended

        async def tower(ip):                    # a sign-in on the hub's own page, as the Control Tower screen passes it on
            h = {"X-Forwarded-For": ip, "Host": urlsplit(TOWER).hostname, "X-Forwarded-Proto": "https"}; c = {"client_id": TOWER + "/"}
            st, d = await j("POST", HUB + "/auth/login_flow", json={**c, "handler": ["homeassistant", None], "redirect_uri": TOWER + "/?auth_callback=1"}, headers=h); f = f"{HUB}/auth/login_flow/{d.get('flow_id')}"
            st, d = await j("POST", f, json={**c, "username": "gina", "password": PW["gina"]}, headers=h); st, d = await j("POST", f, json={**c, "code": totp.now()}, headers=h)
            st, d = await j("POST", HUB + "/auth/token", data={**c, "grant_type": "authorization_code", "code": d.get("result", "")}, headers=h); return d.get("access_token", "")

        async def hub_api(token, ip):
            return (await j("GET", HUB + "/api/", headers={"Authorization": "Bearer " + token, "X-Forwarded-For": ip}))[0]

        async def link(key, token, ip, path, head="X-Sentinel-Client-IP"):
            async with s.ws_connect(HUB + path, headers={head: ip}) as ws:
                await ws.receive_json(); await ws.send_json({"type": "auth", "access_token": token})
                if (await ws.receive_json())["type"] == "auth_ok":
                    live[key] = None
                for n in itertools.count(1):
                    await ws.send_json({"id": n, "type": "ping"})
                    if (await ws.receive(timeout=5)).type != aiohttp.WSMsgType.TEXT:
                        return
                    await asyncio.sleep(1)

        async def events(key, token, ip):
            async with s.get(HUB + "/api/sentinel_link/v1/events", headers={"Authorization": "Bearer " + token, "X-Sentinel-Client-IP": ip}) as r:
                if r.status == 200:
                    live[key] = None
                async for _ in r.content.iter_any():
                    pass

        async def video(key, b):            # as nginx does it: a ticket, the viewer's own source, and from then on no request at all
            st, d = await p(b, "/portal/vision/live/ticket", camera="camera.front_door", quality="main")
            async with b.get("http://portal/portal/vision/_live_auth", headers={"X-Original-URI": d["ws"]}) as r:
                src = unquote(r.headers["X-Vision-Src"])
            r, w = await asyncio.open_connection(urlsplit(src).hostname, urlsplit(src).port); w.write(f"DESCRIBE {src} RTSP/1.0\r\n\r\n".encode())
            while await r.read(65536):
                live[key] = None
            w.close()

        async def hold(key, conn):
            try:
                await conn
            except aiohttp.ClientConnectionResetError:      # the other side ended it
                pass
            except (aiohttp.ClientError, ConnectionError, asyncio.TimeoutError, KeyError, TypeError) as e:
                print(f"     {key}: {type(e).__name__}")
            live[key] = time.monotonic()
        async with person(NET) as far, person(LAN) as near:
            held = []
            for where, ip, b in (("internet", NET, far), ("site", LAN, near)):
                st, d = await p(b, "/portal/login", username="gina", password=PW["gina"]); st, d = await p(b, "/portal/login/mfa", token=d["token"], code=totp.now())
                for what, conn in (("live connection, app session", lambda k: link(k, acc, ip, "/api/sentinel_link/v1/ws")), ("live connection, new service token", lambda k: link(k, svc, ip, "/api/sentinel_link/v1/ws")),
                                   ("phone connection", lambda k: link(k, acc, ip, gw)), ("event stream", lambda k: events(k, acc, ip)), ("portal live video", lambda k: video(k, b))):
                    held.append(asyncio.create_task(hold((what, where), conn((what, where)))))
                await asyncio.sleep(3)      # they run with this ip and b
            ct = await tower(NET)               # ONE Control Tower session, open in three places; the last one it was used from is on the site
            for where, ip in (("internet", NET), ("tailnet", TAIL), ("site", LAN)):
                k = ("Control Tower live connection", where); held.append(asyncio.create_task(hold(k, link(k, ct, ip, "/api/websocket", "X-Forwarded-For")))); await asyncio.sleep(1)
            ok("six connections from the internet, six on the site and one on the tailnet are open", len(live) == 13 and not any(live.values()), live)
            await site_only(True); t0 = time.monotonic(); await asyncio.sleep(66)
            for (what, where), end in list(live.items()):
                took = None if end is None else round(end - t0)
                ok(f"{where}: {what} " + ("stays open" if where != "internet" else f"ends within about a minute ({took} s)"), took is None if where != "internet" else took is not None and 0 <= took <= 63, took)
            ok("the Control Tower session is refused from the internet and still good on the site", [await hub_api(ct, ip) for ip in (NET, LAN)] == [401, 200])
            ok("site: the portal session goes on", await me(near) == 200)
            for h_ in held:
                h_.cancel()
            await asyncio.gather(*held, return_exceptions=True)

        async with person(LAN) as own:
            await p(own, "/portal/login", username="owner", password=PW["owner"]); st, d = await p(own, "/portal/ws", type="hub_mgmt/login_list", limit=200); L = d["result"]
            seen = {(e["username"], e["method"], e["outcome"]) for e in L["logins"]}
            ok("history: Google and Apple refusals of nora", {("nora", "google", "needs_2fa"), ("nora", "apple", "needs_2fa")} <= seen, sorted(map(str, seen))); ok("history verifies", L["integrity"]["ok"])


def result():
    print(f"{sum(R)}/{len(R)} passed")
    sys.exit(0 if R and all(R) else 1)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--certs"]:
        sys.exit(certs(sys.argv[2]))
    asyncio.run(main())
    result()
