#!/usr/bin/env python3
"""Test-only: onboard the throwaway contract HA with an owner account for run_e2e_portal.sh, then wait until hub_mgmt and the
P2-D members are loaded. Env: HA_URL, OWNER_USER, OWNER_PASS. Never shipped."""
import asyncio
import os
import sys

import aiohttp

BASE = os.environ.get("HA_URL", "http://127.0.0.1:18640")
CID = BASE + "/"
WANT = {"hub_mgmt", "energy", "recorder", "person", "zone", "media_source", "p2d_clips", "p2d_radio"}


async def main():
    async with aiohttp.ClientSession() as s:
        for _ in range(180):
            try:
                async with s.get(BASE + "/api/onboarding", timeout=aiohttp.ClientTimeout(total=3)) as r:
                    if r.status in (200, 401, 404):
                        break
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(2)
        else:
            sys.exit("HA did not come up")
        async with s.post(BASE + "/api/onboarding/users", json={"client_id": CID, "name": "E2E Owner", "username": os.environ["OWNER_USER"],
                                                               "password": os.environ["OWNER_PASS"], "language": "en"}) as r:
            if r.status != 200:
                sys.exit(f"onboarding failed: {r.status}")
            code = (await r.json())["auth_code"]
        async with s.post(BASE + "/auth/token", data={"grant_type": "authorization_code", "code": code, "client_id": CID}) as r:
            tok = (await r.json())["access_token"]
        h = {"Authorization": f"Bearer {tok}"}
        for step, body in (("core_config", {}), ("analytics", {}), ("integration", {"client_id": CID, "redirect_uri": CID})):
            async with s.post(f"{BASE}/api/onboarding/{step}", json=body, headers=h):
                pass
        for _ in range(90):
            async with s.get(BASE + "/api/config", headers=h) as r:
                c = await r.json()
            if WANT <= set(c.get("components", [])) and c.get("state") == "RUNNING":
                print("owner onboarded, P2-D members loaded")
                return
            await asyncio.sleep(2)
        sys.exit(f"missing components: {sorted(WANT - set(c.get('components', [])))}")


asyncio.run(main())
