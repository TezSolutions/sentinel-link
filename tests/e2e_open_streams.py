#!/usr/bin/env python3
"""TEZ-1078, on a real hub core behind the real nginx file of cloud-865: the paths of the hub that check an account only once, or never.
Started by lab_open_streams.sh in a throwaway container.   --setup: before the hub starts;  no argument: the test;  --restarted: after a restart of the hub."""
import asyncio, json, logging, pathlib, re, secrets, ssl, sys, time

import aiohttp
from aiohttp import web

HUB, SCREEN, CID = "http://127.0.0.1:8123", "https://controltower.cloud-screen.internal", "http://127.0.0.1:8123/"
CFG, KEEP = pathlib.Path("/s/HA/config"), pathlib.Path("/t/keep.json")
NET, LAN, TAIL = "203.0.113.10", "192.168.1.20", "100.101.102.103"
CAM = "camera.front_door"
R = []
logging.getLogger("aiohttp.server").disabled = True      # the pages below lose their viewers on purpose


def ok(n, c, x=""):
    R.append(bool(c)); print(("PASS " if c else "FAIL ") + n + (f"  [{re.sub(r'[0-9a-f]{32,}', '***', str(x))[:240]}]" if x != "" and not c else ""), flush=True)


def setup():
    import datetime, importlib.machinery, importlib.util
    import av
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec
    key, now, name = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.timezone.utc), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "lab")])
    crt = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2)).sign(key, hashes.SHA256())
    open("/n/lab.pem", "wb").write(crt.public_bytes(ser.Encoding.PEM)); open("/n/lab.key", "wb").write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    sys.path.insert(0, "/i/provision")
    ld = importlib.machinery.SourceFileLoader("tum", "/i/provision/tez-update-migrations"); sp = importlib.util.spec_from_loader("tum", ld); tum = importlib.util.module_from_spec(sp); ld.exec_module(tum)
    pathlib.Path("/n/conf.d/cloud-screens.conf").write_text(tum.screens_conf(["100.127.61.22"], ["controltower"], "/n/lab.pem", "/n/lab.key", guard=True))
    with av.open("/t/clip.ts", "w", format="mpegts") as out:        # two minutes of video, one key frame each second
        v = out.add_stream("libx264", rate=10); v.width, v.height, v.pix_fmt, v.gop_size = 320, 240, "yuv420p", 10
        for i in range(1200):
            f = av.VideoFrame(320, 240, "yuv420p")
            for k, p in enumerate(f.planes):
                p.update(bytes([(i * (k + 1)) % 200 + 20]) * p.buffer_size)
            out.mux(v.encode(f))
        out.mux(v.encode(None))


async def servers():
    """The camera (video at its real speed) and a service page, without a sign-in as Frigate's port 5000 is."""
    clip = open("/t/clip.ts", "rb").read()

    async def video(req):
        r = web.StreamResponse(headers={"Content-Type": "video/mp2t"}); await r.prepare(req); step = len(clip) // 1200
        for i in range(0, len(clip), step):
            await r.write(clip[i:i + step]); await asyncio.sleep(.08)
        return r

    async def page(req):
        if req.headers.get("Upgrade", "").lower() == "websocket":
            ws = web.WebSocketResponse(); await ws.prepare(req)
            while not ws.closed:
                await ws.send_str("x"); await asyncio.sleep(.2)
            return ws
        if req.path != "/slow":
            return web.Response(text="service page")
        r = web.StreamResponse(); await r.prepare(req)
        while True:
            await r.write(b"x"); await asyncio.sleep(.2)
    for port, h in ((9000, video), (5000, page), (8095, page)):
        app = web.Application(); app.router.add_get("/{p:.*}", h); run = web.AppRunner(app); await run.setup(); await web.TCPSite(run, "127.0.0.1", port).start()


class Lab:
    def __init__(self, s):
        self.s, self.tls = s, ssl.create_default_context()
        self.tls.check_hostname, self.tls.verify_mode = False, ssl.CERT_NONE

    async def get(self, path, ip, token=None, screen=False, method="GET", raw=False, **k):
        h = {"X-Forwarded-For": ip, **({"Authorization": "Bearer " + token} if token else {}), **k.pop("headers", {})}
        from yarl import URL
        async with self.s.request(method, URL((SCREEN if screen else HUB) + path, encoded=True), headers=h, ssl=self.tls, allow_redirects=False, **k) as r:
            return (r.status, await r.read()) if raw else r.status       # only the status: a stream that opens has no end

    async def json(self, *a, **k):
        st, b = await self.get(*a, raw=True, **k)
        return st, (json.loads(b) if b[:1] in b"{[" and b else None)

    async def sign_in(self, name, pw):        # on the site: from the internet it would need two-step sign-in
        st, d = await self.json("/auth/login_flow", LAN, method="POST", json={"client_id": CID, "handler": ["homeassistant", None], "redirect_uri": CID})
        st, d = await self.json(f"/auth/login_flow/{d['flow_id']}", LAN, method="POST", json={"client_id": CID, "username": name, "password": pw})
        st, d = await self.json("/auth/token", LAN, method="POST", data={"client_id": CID, "grant_type": "authorization_code", "code": d["result"]})
        return d["access_token"]

    async def ws(self, token, **msg):
        async with self.s.ws_connect(HUB + "/api/websocket", headers={"X-Forwarded-For": LAN}) as w:
            await w.receive_json(); await w.send_json({"type": "auth", "access_token": token}); assert (await w.receive_json())["type"] == "auth_ok"
            await w.send_json({"id": 1, **msg}); d = await w.receive_json()
            return d.get("result") if d.get("success") else {"error": d.get("error")}

    async def ready(self):
        for _ in range(100):
            got = []
            for path, scr in (("/api/hub_mgmt/signin_guard", False), ("/.tez-cloud-screen", True), (f"/api/camera_proxy/{CAM}", False)):
                try:
                    got.append(await self.get(path, LAN, screen=scr))
                except aiohttp.ClientError as e:
                    got.append(type(e).__name__)
            if got == [204, 200, 403]:
                return
            await asyncio.sleep(.25)
        print("the hub, nginx or the camera did not start:", got); sys.exit(3)

    async def cam_token(self, owner):
        return (await self.json(f"/api/states/{CAM}", LAN, owner))[1]["attributes"]["access_token"]

    async def links(self, owner):
        d = await self.ws(owner, type="lovelace/config", url_path="admin")
        return re.findall(r"/api/ingress/t-[0-9a-f]+/", json.dumps(d))


async def main():
    await servers()
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=0, resolver=Loop())) as s:
        lab = Lab(s); await lab.ready(); pw = secrets.token_urlsafe(16)
        st, d = await lab.json("/api/onboarding/users", LAN, method="POST", json={"client_id": CID, "name": "Owner", "username": "owner", "password": pw, "language": "en"})
        st, d = await lab.json("/auth/token", LAN, method="POST", data={"grant_type": "authorization_code", "code": d["auth_code"], "client_id": CID}); owner = d["access_token"]
        tok, uid = {}, {}
        for n, grp in (("ben", "system-users"), ("fay", "system-users"), ("ada", "system-admin"), ("carl", "system-admin"), ("dora", "system-admin"), ("eve", "system-admin")):
            uid[n] = (await lab.ws(owner, type="config/auth/create", name=n, group_ids=[grp], local_only=False))["user"]["id"]
            await lab.ws(owner, type="config/auth_provider/homeassistant/create", user_id=uid[n], username=n, password=pw); tok[n] = await lab.sign_in(n, pw)

        print("-- the Control Tower screen: what the gateway can reach")
        link = (await lab.links(owner))[0]
        ok("site: the fixed link of the service page opens", await lab.get(link, LAN) == 302 and (await lab.get(link.replace(link.split('/')[3], 'frigate'), LAN, raw=True, headers={"Cookie": "ingress_token=" + link.split('/')[3]}))[1] == b"service page")
        bad = {p: await lab.get(p, NET, tok["ada"], screen=True) for p in (link, link.replace("ingress", "%69ngress"), "/" + link, link.replace("/api/", "/api/./"), link.replace("/api/", "/api/x/../"), link.replace("/api/ingress/", "/api%2Fingress/"),
                                                                          "/api/ingress/frigate/", "/api/ingress/_/auth", "/api/stream", "/api/%73tream", "//api/stream", "/api/stream?restrict=x")}
        ok("screen: service pages and event stream are refused, also written differently", set(bad.values()) == {405}, sorted(bad.values()))
        try:
            async with s.ws_connect(SCREEN + link + "ws", headers={"X-Forwarded-For": NET}, ssl=lab.tls):
                ws = 101
        except aiohttp.WSServerHandshakeError as e:
            ws = e.status
        ok("screen: a service page's live connection is refused", ws == 405, ws)
        for step in ("core_config", "analytics", "integration"):        # until then the hub sends "/" to its set-up
            await lab.get(f"/api/onboarding/{step}", LAN, owner, method="POST", json={"client_id": CID, "redirect_uri": CID} if step == "integration" else {})
        t = await lab.cam_token(owner); st, page = await lab.get("/", NET, screen=True, raw=True)
        got = [st, b"<home-assistant" in page, await lab.get("/api/", NET, tok["ada"], screen=True), await lab.get(f"/api/camera_proxy/{CAM}?token={t}", NET, screen=True)]
        ok("screen: the hub's own page, its API and still pictures work", got == [200, True, 200, 200], got)
        async with s.ws_connect(SCREEN + "/api/websocket", headers={"X-Forwarded-For": NET}, ssl=lab.tls) as w:
            ok("screen: the hub's live connection works", (await w.receive_json())["type"] == "auth_required")

        ended, data, tasks = {}, {}, []        # data: when a stream last brought something

        async def hold(key, path, ip, token=None, screen=False):
            h = {"X-Forwarded-For": ip, **({"Authorization": "Bearer " + token} if token else {})}
            try:
                if key[1] == "service page":            # the link gives a cookie, and the page then streams
                    h["Cookie"] = "ingress_token=" + path.split("/")[3]; path = "/api/ingress/frigate/slow"
                async with s.get((SCREEN if screen else HUB) + path, headers=h, ssl=lab.tls, timeout=aiohttp.ClientTimeout(total=None)) as r:
                    if r.status == 200 and await r.content.readany():
                        ended[key] = None
                    while await r.content.readany():
                        data[key] = time.monotonic()
            except (aiohttp.ClientError, ConnectionError):
                pass
            ended[key] = time.monotonic()

        async def comes_back(link):            # a viewer who opens the service page again as soon as it is cut:  how often it was open, until it is refused
            n = 0
            while True:
                try:
                    async with s.get(HUB + "/api/ingress/frigate/slow", headers={"X-Forwarded-For": NET, "Cookie": "ingress_token=" + link.split("/")[3]}, timeout=aiohttp.ClientTimeout(total=None), allow_redirects=False) as r:
                        if r.status != 200 or not (await r.content.readany()).startswith(b"x"):     # for a dead link the hub may send a page of its own
                            return n
                        n += 1
                        while await r.content.readany():
                            pass
                except (aiohttp.ClientError, ConnectionError):
                    pass

        async def video():
            url = (await lab.ws(owner, type="camera/stream", entity_id=CAM, format="hls")).get("url", "/api/hls/none/master_playlist.m3u8")
            for _ in range(60):
                if await lab.get(url, NET, screen=True) == 200:
                    break
                await asyncio.sleep(.5)
            return url

        async def loses(who, what, admin_gone, portal=False, **change):
            print(f"-- {who}: {what}")
            ended.clear(); link, t, hls = (await lab.links(owner))[0], await lab.cam_token(owner), await video(); adm = tok["ada" if who in ("ben", "fay") else who]
            for where, ip, scr in (("internet", NET, False), ("internet, screen", NET, True), ("site", LAN, False), ("tailnet", TAIL, False)):
                for kind, path, tk in (("event stream", "/api/stream", tok["eve"] if where in ("site", "tailnet") else adm), ("moving picture", f"/api/camera_proxy_stream/{CAM}?token={t}", None), ("service page", link, None)):
                    if not (scr and kind != "moving picture"):
                        tasks.append(asyncio.create_task(hold((where, kind), path, ip, tk, scr)))
            back = asyncio.create_task(comes_back(link))
            await asyncio.sleep(1.5); n = len(ended)
            ok("ten streams and the live video are open", n == 10 and not any(ended.values()) and [await lab.get(hls, ip, screen=sc) for ip, sc in ((NET, True), (LAN, False))] == [200, 200], ended)
            await lab.ws(owner, type="config/auth/update", user_id=uid[who], name=who + " two"); await asyncio.sleep(1)
            ok("another change of the account ends nothing", not any(ended.values()) and await lab.get(hls, NET, screen=True) == 200, ended)
            res = await lab.ws(owner, **(dict(type="hub_mgmt/user_set_active", active=False) if portal else dict(type="config/auth/update", **change) if change else dict(type="config/auth/delete")), user_id=uid[who])
            t0 = time.monotonic(); await asyncio.sleep(3); t1 = time.monotonic()
            for (where, kind), end in sorted(ended.items()):
                far = where.startswith("internet")
                ok(f"{where}: {kind} " + ("ends within 3 s" if far else "goes on"), (end is not None) == far and (far or kind == "event stream" or t1 - data[where, kind] < 1.5), (res, end and round(end - t0, 1), round(t1 - data.get((where, kind), 0), 1)))
            pic = [await lab.get(f"/api/{p}/{CAM}?token={t}", NET, screen=True) for p in ("camera_proxy", "camera_proxy_stream")]
            ok("internet: the old picture and video addresses are refused", pic == [403, 403] and await lab.get(hls, NET, screen=True) == 404, pic)
            new = await lab.cam_token(owner)
            ok("site: pictures and live video open again with new addresses", await lab.get(f"/api/camera_proxy/{CAM}?token={new}", LAN) == 200 and await lab.get(await video(), LAN) == 200)
            now = await lab.links(owner); old = [await lab.get(link, ip) for ip in (NET, LAN)]
            if admin_gone:
                ok("the old service page link is dead, and the Admin dashboard has a new one that opens on the site", link not in now and 302 not in old and await lab.get(now[0], LAN) == 302, old)
                ok("internet: a service page that is opened again while the configuration is written is ended too", back.done() and back.result() > 1, back.result() if back.done() else "still open")
                ok("the hub's configuration has the new links and is otherwise unchanged", [x.split("t-")[1][:-1] for x in now] == re.findall(r"static_token: (\w+)", conf()) and re.sub("static_token: .*", "", conf()) == re.sub("static_token: .*", "", CONF0))
            else:
                ok("the service page links stay", now[0] == link and old[1] == 302, old)
            tasks.append(back)
            for x in tasks:
                x.cancel()
            await asyncio.gather(*tasks, return_exceptions=True); tasks.clear()
        conf = lambda: (CFG / "configuration.yaml").read_text()  # noqa: E731
        CONF0 = conf()
        await loses("ben", "becomes \"local only\"", False, local_only=True)
        await loses("fay", "is disabled on our Users page", False, portal=True)
        can = []
        for on in (None, True):
            if on:
                await lab.ws(owner, type="hub_mgmt/user_set_active", user_id=uid["fay"], active=True)
            try:
                can.append(bool(await lab.sign_in("fay", pw)))
            except (KeyError, TypeError):
                can.append(False)
        ok("a person disabled on our Users page can't sign in, and can again once enabled there", can == [False, True], can)
        await loses("ada", "an administrator becomes \"local only\"", False, local_only=True)
        await loses("carl", "an administrator is disabled", True, is_active=False)
        await loses("dora", "an administrator is removed", True)
        KEEP.write_text(json.dumps({"links": await lab.links(owner), "owner": pw}))


async def restarted():
    await servers(); k = json.loads(KEEP.read_text())
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=0, resolver=Loop())) as s:
        lab = Lab(s); await lab.ready(); owner = await lab.sign_in("owner", k["owner"]); now = await lab.links(owner)
        ok("after a restart: the same new links, and they open on the site", len(now) == 2 and now == k["links"] and [await lab.get(x, LAN) for x in now] == [302, 302], len(now))


class Loop(aiohttp.abc.AbstractResolver):
    async def resolve(self, host, port=0, family=0):
        return [{"hostname": host, "host": "127.0.0.1", "port": port, "family": 2, "proto": 0, "flags": 0}]

    async def close(self):
        pass


if sys.argv[1:] == ["--setup"]:
    setup(); sys.exit(0)
asyncio.run(restarted() if sys.argv[1:] == ["--restarted"] else main())
print(f"{sum(R)}/{len(R)} passed")
sys.exit(0 if R and all(R) else 1)
