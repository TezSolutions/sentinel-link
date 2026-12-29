# Sentinel Link

[![GitHub Release](https://img.shields.io/github/release/TezSolutions/sentinel-link.svg)](https://github.com/TezSolutions/sentinel-link/releases)

A Home Assistant custom integration that bridges external scripts into HA entities and forwards availability, system metrics, and notifications to a cloud MQTT broker (Flespi).

## Features

- **Script control** — expose any shell/Python script as a HA switch, button, or sensor via a 3-verb contract (`status` / `enable` / `disable`)
- **MQTT Discovery** — entities auto-register on the local Mosquitto broker; no HA YAML needed
- **Cloud availability beacon** — LWT publishes `online`/`offline` to Flespi so every node is remotely observable
- **System metrics** — CPU, RAM, HDD, and temperature published every 30s. Temperature collection is architecture-aware: x86 exposes CPU package / NVMe / ambient; Raspberry Pi exposes SoC (`cpu_thermal`) and RP1 southbridge (RPi 5); Jetson exposes junction/CPU/GPU/CV-accelerator zones; other aarch64 boards expose SoC / GPU zones. Thermal-zone key naming is normalized (dashes/underscores), multi-zone clusters collapse to their hottest reading, and unknown zones are still published under their raw sensor names.
- **Notification forwarding** — HA notifications relayed to the cloud broker
- **Bundled scripts** — ships with `vigi_alarm.py` (TP-Link VIGI camera sound alarm control)

## Installation

Sentinel Link ships inside the TezSentinel node image: the image build (`tools/sync-regression.sh` in
`tez-sentinel-image`) copies `custom_components/sentinel_link`, `hub_mgmt` and the `zeroconf` shim from this repo.
Nodes need nothing else.

This repo is **not** a HACS repository. It holds three integrations (`hub_mgmt`, `sentinel_link` and the `zeroconf`
shim), and HACS installs only the first folder under `custom_components`, which is `hub_mgmt`. Do not add it to HACS as a
custom repository.

To install by hand on another Home Assistant (2026.6.0 or later):

1. Copy `custom_components/sentinel_link` into the `custom_components` folder of your Home Assistant config.
   Copy `custom_components/zeroconf` only on a Sentinel node: it replaces the core zeroconf integration.
2. Restart Home Assistant.
3. Settings → Integrations → Add Integration → **Sentinel Link**

CI runs hassfest on `sentinel_link` and `hub_mgmt`. The `zeroconf` shim is left out of hassfest on purpose: it takes the
core `zeroconf` domain.

## Configuration

The wizard has three steps:

1. **Local MQTT broker** — your per-node Mosquitto (default: `localhost:1883`, user `nodered`; type the password of that broker)
2. **Sentinel Cloud broker** — Flespi token + host (`mqtt.flespi.io:1883`)
3. **Feature toggles** — availability beacon, system metrics, notification forwarding, script control

Scripts are added via the **Options Flow** (gear icon on the integration card) — no restart required.

## Script Contract

Any script added to the registry must implement three verbs:

```sh
<script> status   # stdout: parseable state, exit 0
<script> enable   # turns the thing on, exit 0
<script> disable  # turns the thing off, exit 0
```

### Bundled Scripts

| Script | Description |
|---|---|
| `vigi_alarm.py` | TP-Link VIGI C340-W camera sound alarm (enable/disable/status) |

## Cloud MQTT Topics

All published under `sentinel-link/<node_id>/`:

| Topic | Payload | Notes |
|---|---|---|
| `status` | `online` / `offline` | LWT retained |
| `heartbeat` | `{ts, uptime_s, ha_version, node_id}` | Every 60s |
| `system/cpu` | `{value, unit, ts}` | Every 30s |
| `system/ram` | `{percent, used_mb, total_mb, ts}` | Every 30s |
| `system/hdd` | `{mount, percent, used_gb, total_gb, ts}` | Every 30s |
| `system/temp` | `{sensors: [{label, current, high, critical}], ts}` | Every 30s |
| `notify` | `{title, message, ts, node_id}` | On HA notification |

## Sentinel Gateway v2 (household roles)

`/api/sentinel_link/v1/gateway/websocket` speaks the hub core's own WebSocket protocol. Sign in with a Sentinel Link
token (OAuth2 + PKCE, or a long-lived token). Each command is checked against allowlist v1
(`gateway/allowlist_v1.json`: 82 commands, 3 plumbing, 3 refused) and the caller's household role, then handed
in-process to the core's own handler.

- **Roles:** Owner, Adult, Child, Guest, Tez Support and Agent. Default deny.
  - The hub owner and administrators are Owner unless assigned otherwise.
  - Child and Guest see only the areas assigned to them.
  - Any member can be narrowed further by area, by entity and by command.
- **Managing roles:** `GET/PUT/DELETE .../gateway/members[/{user_id}]` (Owner only).
- **Settings:** `.../gateway/settings`. `maps_enabled` is off by default. `push_seal` is on by default.
- **Allowlist versioning:** the allowlist names the core versions it was checked against. On any other version, only
  plumbing passes.
- **Phones:** `POST .../gateway/mobile_app/registrations` uses the core's own `mobile_app` registration. The device's
  webhook (`.../gateway/mobile_app/webhook/{id}`) is bound to the session that registered it.
- **Remote push:** the gateway rewrites `push_url` to a loopback hook. The core gets its answer at once. The payload is
  sealed with the device key (AES-256-GCM, AAD = the webhook id), and the node's relay credential is added before the
  push goes to the Tez relay.
- **Audit:** `.../gateway/audit`. It covers admin commands, Tez Support sessions, Agent actions, denials and pushes,
  with no values.
- **Contract tests:**
  - `tests/test_gateway_*.py` (unit)
  - `tests/e2e_gateway.py` (against a throwaway core: RBAC matrix, the five S3 rules, `mobile_app` and the notify
    path, audit, latency)

## Part of TezSentinel

This integration is part of the [TezSentinel](https://github.com/TezSolutions/TezSentinel) smart home surveillance platform by [TezSolutions](https://tezsolutions.in).
