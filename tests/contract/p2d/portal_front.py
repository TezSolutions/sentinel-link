#!/usr/bin/env python3
"""Test-only TLS front for run_e2e_portal.sh: 127.0.0.1:<port> (self-signed) -> portal.py unix socket, like the node's nginx
does for /portal/*. Sets X-Real-IP the way nginx does. Usage: portal_front.py <sock> <port> <cert> <key>. Never shipped."""
import ssl
import sys

import aiohttp
from aiohttp import web

SOCK, PORT, CERT, KEY = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
HOP = {"host", "content-length", "transfer-encoding", "connection"}


async def fwd(req: web.Request) -> web.StreamResponse:
    s: aiohttp.ClientSession = req.app["s"]
    h = {k: v for k, v in req.headers.items() if k.lower() not in HOP}
    h["X-Real-IP"] = req.remote or "127.0.0.1"
    async with s.request(req.method, "http://portal" + req.rel_url.path_qs, headers=h, data=await req.read(), allow_redirects=False) as r:
        body = await r.read()
        resp = web.Response(status=r.status, body=body)
        for k, v in r.headers.items():
            if k.lower() not in HOP:
                resp.headers.add(k, v)
        return resp


async def start(app):
    app["s"] = aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=SOCK))


async def stop(app):
    await app["s"].close()


app = web.Application(client_max_size=12 * 2**20)
app.router.add_route("*", "/{tail:.*}", fwd)
app.on_startup.append(start)
app.on_cleanup.append(stop)
ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
ctx.load_cert_chain(CERT, KEY)
web.run_app(app, host="127.0.0.1", port=PORT, ssl_context=ctx, access_log=None, print=None)
