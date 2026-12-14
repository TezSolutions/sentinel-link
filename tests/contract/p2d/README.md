# P2-D contract run (TEZ-640, plan TEZ-636 p2d-plan rev 1 §9 step 1)

Checks hub_mgmt 0.14.0 (Energy, People & places, Calendar, To-do, Media) against a real HA release before it is pinned.
Not part of `run_all.sh` and not shipped to nodes (`tools/sync-regression.sh` drops `tests/contract`).

    PY=/path/to/python-with-aiohttp tests/contract/p2d/run_contract.sh 2026.12.1

- Starts a throwaway container from the image pinned in `../mdns/pins.txt` with this checkout's `hub_mgmt`, the fixtures
  and `configuration.yaml`. HA binds 127.0.0.1:18640 and loads no discovery, cloud or `default_config` members, so
  nothing is announced on the LAN and nothing calls out. The container and its state are removed at the end (`KEEP=1` keeps the state dir).
- Owner = HA administrator (caps incl. `system`); member = hub_mgmt `homeowner`.
- Fixtures: `p2d_clips` (a media source titled "Frigate" plus a test speaker that resolves media like a real player) and
  `p2d_radio` (a source titled "Radio Browser"). They make the local-only media checks meaningful.
- The test location is in the open ocean, far from any customer.

What it checks (106 checks): every new command for owner and member, refusals of the owner-only commands, writes read
back through HA's own APIs (`energy/get_prefs`, `zone/list`, `person/list`, `calendar.get_events`, list state, speaker
state), energy totals per day / week / month / year equal to the recorder's own `change` sums (incl. a Wh meter and a
negative step), presence Home / place / Away, local-only media (other sources refused, never listed), and a scan of
every member answer for coordinates and backend words (`Frigate`, `Radio Browser`, `Home Assistant`, `sensor.`, `zone.`,
`not_home`, `latitude`, ...).

Results: `results/contract-<tag>.txt` (last line `CONTRACT {json}`) and `results/ha-errors-<tag>.txt` (git-ignored).
The one expected error in the HA log is hub_mgmt's Zigbee2MQTT subscription, as this test HA has no MQTT broker.
