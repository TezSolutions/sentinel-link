# Changelog

Sentinel Link versions (`custom_components/sentinel_link/manifest.json`). This file starts at 1.10.4; for earlier versions see the git log.

## 1.10.5 (29 Dec 2026)

- **A phone may send only what the Home Sentinel app sends** (TEZ-1071). Before, the phone's own address on the gateway passed on
  every message type of the hub, so the phone of a child, a guest or a limited adult could read and switch the whole house. Now
  six types pass, for every role; the rest gets 403 and a line in the audit. A guest's phone can't report home or away.
- **A button on an alert counts only when that alert was sent to that phone.** The hub keeps a digest of the buttons of the last
  100 alerts with buttons per phone, not their text. A changed home role clears them. After this update, buttons on alerts that
  are already on a phone no longer work.
- **Two phones can't have the same name.** The second one gets "(2)". Before, it also took over the alerts of the first.

## 1.10.4 (29 Dec 2026)

- **Removed the site location lookup** (ip2location.io) and the key for it that was written in the code: the lookup itself, the
  "Sentinel IP Geolocation" and "Sentinel Public IP" sensors, the messages to the local and cloud brokers, and the
  "Public IP and location lookup" switch (TEZ-1069, TEZ-1065).
- **Clean-up at start:** the old switch and both sensors are removed from the hub, and the retained location messages are cleared
  on the local broker and the cloud broker. The clean-up for the cloud broker in earlier versions never ran: at the first
  update the hub did not know its cloud client yet.
- The local broker step of the set-up no longer fills in a default password. The installer types it. Existing sites keep their settings.
- New test `tests/test_no_secrets.py`: a secret scan of the code that goes to a site.
