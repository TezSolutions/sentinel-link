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
- **No alerts for a disabled person** (TEZ-1075): nothing goes to the relay for their phone, also not what still waited, and the direct
  channel on the home network closes at once. The hub gets no error, so an automation goes on to the next phone. After the account
  is enabled again, alerts come back.
- **Phone setup codes** (TEZ-1075): for somebody else's phone, the caller needs the right to manage that account, at the gateway as in the
  portal. A home owner can no longer make one for an installer or another home owner. Nobody can make one for the Tez Solutions support account.
  An administrator can still make one for another administrator.
- **Home roles** (TEZ-1075): only an administrator can set or remove the home role of an administrator or of the support account.
- **A removed person's phones** leave the list of phones, and the phone is told that it was removed. Portal sessions
  in its app end too, also those of somebody else. Phones left over from people who were removed earlier go at the next start (TEZ-1075).

## 1.10.4 (29 Dec 2026)

- **Removed the site location lookup** (ip2location.io) and the key for it that was written in the code: the lookup itself, the
  "Sentinel IP Geolocation" and "Sentinel Public IP" sensors, the messages to the local and cloud brokers, and the
  "Public IP and location lookup" switch (TEZ-1069, TEZ-1065).
- **Clean-up at start:** the old switch and both sensors are removed from the hub, and the retained location messages are cleared
  on the local broker and the cloud broker. The clean-up for the cloud broker in earlier versions never ran: at the first
  update the hub did not know its cloud client yet.
- The local broker step of the set-up no longer fills in a default password. The installer types it. Existing sites keep their settings.
- New test `tests/test_no_secrets.py`: a secret scan of the code that goes to a site.
