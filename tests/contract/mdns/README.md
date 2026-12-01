# mDNS contract tests (TEZ-669, plan P1-2)

These run on **every candidate HA release** before it is pinned, on the tez-demo build host. They are not part of
`run_all.sh`, and they are not shipped to nodes: the image's `tools/sync-regression.sh` drops `tests/contract`.

## What is tested

| # | Test | Pass when |
|---|---|---|
| 1 | `no_ha_service` | The node sends **zero** `_home-assistant._tcp` records from start-up: no probe, announcement, goodbye or known answer naming its own HA instance. No phone-style browse sees HA's service from the node. The HA log shows `route B: shim loaded, patched=True` and no route A withdrawal. |
| 2 | `sentinel_seen` | `_sentinel._tcp` is announced on the wire and every browse sees it. The TXT record has only `api ver id proto fp`. `fp` equals the SPKI pin of the TLS listener on :443. The addresses are the node's LAN addresses only (no Docker bridge, no loopback). |
| 3 | `discovery` | HA's own zeroconf view sees the three fake devices (ESPHome, Shelly, Cast). They are announced **by unicast to the test HA only**, at TEST-NET addresses. |
| 4 | `shim_call_site` | In the candidate image, `homeassistant.components.zeroconf._async_register_hass_zc_service` exists, and the built-in `async_setup` still reaches it by a module-global lookup (`custom_components/zeroconf.shim_check()`). |
| + | `periodic` | Unsolicited `_sentinel._tcp` announcements come in bursts every 60 s (±10 s). An answer to a query doesn't count. |

If test 4 fails for a new release, the node is still protected: the shim falls back to route A (withdraw after
start). The release must not be pinned until the shim is updated.

## How to run

The runner is the control host, on the same LAN as tez-demo. The test container is `tez640-p1-mdns` on tez-demo: macvlan LAN address, CPUs 0-3, 4 GiB, no autostart. Create it with step `p1mdns-create`.

```
export P1MDNS_RUN_PANE=<p1 > p1-2 > run> P1MDNS_LOG_PANE=<p1 > p1-2 > log>   # herdr --machine tez-demo pane list --workspace <p1>
tests/contract/mdns/run_contract.sh bundle                                  # this checkout -> tez-demo -> container
# release candidate N, on a NEW config: the shim is on disk before HA's very first start, and that start is captured
tests/contract/mdns/run_contract.sh run first-2026.11.3 cfg1 2026.11.3 first
# a restart, then an in-place upgrade to the next release (the S2 upgrade path)
tests/contract/mdns/run_contract.sh run cap-2026.11.3 cfg1 2026.11.3 cap
tests/contract/mdns/run_contract.sh run up-2026.12.0b3 cfg1 2026.12.0b3 cap
```

- **Image pins:** HA images are pinned by digest in `pins.txt`. Pull a new one with step `p1mdns-pull <ref@sha256:...>`.
- **Results:** in `results/<run>/` (git-ignored). The last line of `contract-<run>.txt` is the `CONTRACT {json}` verdict.
- **Throwaway data:** each run uses a throwaway owner, stored in the container only (`/opt/tez640/p1mdns/state`, mode 700). `lan-cleanup` removes any entry HA added by itself from real LAN discovery and ignores pending discovery flows.

## Files

`contract.py` (evaluator) · `mdnswatch.py` (wire sniff, LAN listen, phone-style browse, unicast fakes) · `ha.py` (loopback HA
helper) · `tlsstub.py` (stand-in for nginx on :443 with a throwaway certificate) · `shimcheck.py` (test 4 inside the image) ·
`compose.yaml`, `configuration.yaml`, `mosquitto.conf`, `pins.txt` · `tez-demo/` (job steps for `~/tez-640/steps`).
