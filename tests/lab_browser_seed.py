#!/usr/bin/env python3
"""People for the browser test of the portal's passkeys (tez-sentinel-image portal-ui/tests/visual/passkeys.sh), on a new hub in a throwaway container.
Writes their made-up passwords and authenticator secrets to /t/seed.json; they are worth nothing outside that container."""
import asyncio, json, sys
import aiohttp
sys.path[:0] = ["/r/tests", "/r/tools/tez_passkey"]
import e2e_passkeys as t
from e2e_second_step_idp import APP, LAN, PW, ok, p, person


async def main():
    await t.lab.broker()
    async with aiohttp.ClientSession() as s, person(LAN) as owner:
        await t.lab.new_hub(s); await t.first(owner, "owner")
        for n in ("gina", "max"):
            await t.ws(owner, "user_create", name=n.title(), username=n, password=PW[n], role="homeowner"); await t.two_step(n)
        st, d = await p(owner, "/portal/ws", type="sentinel_link/client_save", client_id=APP, name="Lab app", redirect_uris=["https://app.lab.test/back"]); ok("app registered", d.get("ok"), d)
        json.dump({"app": APP, "back": "https://app.lab.test/back", "people": {n: {"pw": PW[n], "totp": t.TOTP[n].secret} for n in ("gina", "max")}}, open("/t/seed.json.new", "w"))
        import os
        os.replace("/t/seed.json.new", "/t/seed.json"); print("seeded", flush=True)
    await asyncio.sleep(3600)           # the stand-in for the message broker stays

asyncio.run(main())
