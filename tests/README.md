# Sentinel regression suite

Lives in `sentinel-link/tests` (git) and ships inside every image as `stack/regression/` (-> `/home/<user>/TezSentinel/regression` on a node).
Run it after ANY change to the stack, the Sentinel OS, hub core, the portal, nginx, integrations or the Link API:

    HA_UI_PASS=... tests/run_all.sh <node-host> admin           # everything (about 15 min, paced for the login rate limit)
    tests/run_all.sh <node-host> admin --quick                  # unit tests only
    REGRESSION_PY=/path/to/venv/bin/python ...                  # needs pytest aiohttp pyotp pyyaml pillow

The hub core listens on 127.0.0.1:8123 only (TEZ-640 P1-1). `run_all.sh` reaches it through an SSH tunnel (key login as
`tez-admin@<node-host>`, override with `HUB_SSH`) and exports `HUB_URL`; set `HUB_URL` yourself to skip the tunnel.

What it covers: Link API (RBAC, OAuth, SSE/WS), portal login + two-step, devices, areas, users/2FA, integrations + network,
scenes/rules, System (settings, backups, logs). Rules: throwaway users and virtual template switches only; never real devices;
a real restore or restart is never run; always clean up in `finally`.

## Status updates while it runs
Off by default. Set a target and the script reports progress by itself:

    NOTIFY_TO=whatsapp tests/run_all.sh <node> admin            # `hermes send --to whatsapp` (home chat); or whatsapp:+91..., telegram:..., email
    NOTIFY_CMD='mail -s regression me@x.com' ...                # alternative: any command reading the message on stdin
    HEARTBEAT=300                                               # seconds between "still running" messages inside a long suite (0 = off)

Messages: start (with time estimate and finish time in IST), `[n/total] suite OK: x/x passed - ran 1m23s + 1m05s pause, 6m40s elapsed, ETA 9m10s (~09:41 IST)` per suite (run time, pacing pause and elapsed are shown separately; the ETA is the average finished-step time x steps left), `FAILED [n/total] suite` at once with the FAIL
lines, `...still running` heartbeats, and a final ALL GREEN / FAILED summary of every suite. A sender that fails never fails the run.
Run it detached (`nohup ... &` or tmux) so a closed session does not kill it.

## Keeping it current (do this with every feature or update)
1. New command/page -> add unit tests (`test_*_util.py`) and an `e2e_<feature>.py` that covers allowed AND forbidden roles.
2. A suite that fails after a stack/OS/hub update is either a real regression (fix the stack) or an intended change (fix the test, say why in the commit).
3. Add the new e2e to the list in `run_all.sh`.
4. Bump nothing silently: the suite output ("N/N passed") is the release gate for an ISO build.
5. `tools/sync-regression.sh` (image repo) copies tests + integrations into `stack/` before `build-iso.sh`.

## Contract runs against a throwaway hub core (no node needed)
`tests/contract/p2c_hub_mgmt/run.sh` starts the pinned hub-core image (`HA_IMAGE`, default 2026.12.1) with no network, this
branch's `hub_mgmt`, stub integrations that create discoveries (one named like a vendor Zigbee stick, one standing in for the
NVR) and seeded dashboards (the Admin and Music dashboards the image provisions, a customer dashboard). `check.py` drives the
New devices found, Home and dashboard-import commands as owner, installer, homeowner and a plain user, and scans every
result for backend words. Needs Docker and the image; nothing outside a temp dir is touched.

`tests/lab_open_streams.sh <tez-sentinel-image checkout>` (TEZ-1078, about a minute) runs the real hub core behind the real nginx file of
`cloud-865`, with a camera, live video and service pages. It checks what happens to open streams, old tokens and fixed links when a person
becomes "local only", is disabled (in the hub or on our Users page) or is removed. **Run it at every hub core upgrade**: `hub_mgmt/open_streams.py` uses internals of the hub.

`tests/fixtures/ha_flow_strings_<version>.json.gz` holds the config-flow strings of every integration the pinned hub core can
discover; `test_flow_text_util.py` runs all of them through the sanitiser. Regenerate it with
`tests/contract/flow_strings/extract.py` (run inside the hub-core image) when the pin moves.
