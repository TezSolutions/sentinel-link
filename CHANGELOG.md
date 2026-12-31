# Changelog

Sentinel Link versions (`custom_components/sentinel_link/manifest.json`). This file starts at 1.10.4; for earlier versions see the git log.

## 1.10.5 (29 Dec 2026)

- **A phone may send only what the Home Sentinel app sends** (TEZ-1071). Before, the phone's own address on the gateway passed on
  every message type of the hub, so the phone of a child, a guest or a limited adult could read and switch the whole house. Now
  six types pass, for every role; the rest gets 403 and a line in the audit. A guest's phone can't report home or away.
- **A button on an alert counts only when that alert was sent to that phone,** and for 24 hours. It ends earlier when the hub
  withdraws the alert or replaces it (same tag). The hub keeps a digest of the buttons of the last 100 alerts with buttons per
  phone, not their text. A changed home role clears them. After this update, buttons on alerts that are already on a phone no
  longer work.
- **A phone can't take the place of another phone.** One that asks for another phone's name gets "(2)" after it. One that registers with the
  device id of somebody else's phone gets a new id. Before, it took over the alerts of the first, with their buttons.
  **Before this update, look for two phones with the same name:** the first one to report in gets the "(2)", and automations
  then alert the other one.
- **The name of a renamed or removed phone stays with its person** (TEZ-1102). Before, a new phone could take the old name, and an automation that
  still alerted it then reached the new phone, with its buttons. Now somebody else's phone gets "(2)" after it, also when the first person is no longer on the hub.
  The same person gets the old name back. The device id of a removed phone is kept in the same way, for automations that alert the phone as a device.
  The hub remembers the last 50 names and ids of each person, from this update on: names given up before it are not known. **Before this
  update, look for automations that alert a phone that no longer exists.**
- **A withdrawn alert's button ends at once,** also when the withdrawal can't reach the phone (TEZ-1102).
- **A phone's name is cut to 100 characters** (TEZ-1102).
- **A phone reports only the app's five sensors** (battery level, battery state, charging, network type, app version), without extra data.
- **A guest's phone no longer gets the home's coordinates,** and no phone gets its internal alert address.
- **The audit log** keeps a refusal with a broken character in it; before, that line and others written with it were lost.
- **No alerts for a disabled person** (TEZ-1075): nothing goes to the relay for their phone, also not what still waited, and the direct
  channel on the home network closes at once. The hub gets no error, so an automation goes on to the next phone. After the account
  is enabled again, alerts come back.
- **Phone setup codes** (TEZ-1075): for somebody else's phone, the caller needs the right to manage that account, at the gateway as in the
  portal. A home owner can no longer make one for an installer or another home owner. Nobody can make one for the Tez Solutions support account.
  An administrator can still make one for another administrator.
- **Home roles** (TEZ-1075): only an administrator can set or remove the home role of an administrator or of the support account.
- **A removed person's phones** leave the list of phones, and the phone is told that it was removed. Portal sessions
  in its app end too, also those of somebody else. Phones left over from people who were removed earlier go at the next start (TEZ-1075).
- **A disabled administrator or Tez Solutions support account stays what it is** (TEZ-1083). While it was disabled, the portal took it for an
  ordinary account: a home owner could set a new password for it, enable it and sign in as administrator, and saw the support account in
  the list and in the sign-in history. Only the hub's own settings can enable such an account again.
  **Before you enable one there:** set a new password, remove its sign-in links and set up two-step sign-in again. In earlier versions a home
  owner could already have changed these while the account was disabled, and this version does not undo that.
- **A disabled account has no rights**, whatever its role, also on a connection that is still open (TEZ-1083).
- **The support account is not listed** by the gateway's `/members` either, and the sign-in methods page does not find it (TEZ-1083).

## 1.10.4 (29 Dec 2026)

- **Removed the site location lookup** (ip2location.io) and the key for it that was written in the code: the lookup itself, the
  "Sentinel IP Geolocation" and "Sentinel Public IP" sensors, the messages to the local and cloud brokers, and the
  "Public IP and location lookup" switch (TEZ-1069, TEZ-1065).
- **Clean-up at start:** the old switch and both sensors are removed from the hub, and the retained location messages are cleared
  on the local broker and the cloud broker. The clean-up for the cloud broker in earlier versions never ran: at the first
  update the hub did not know its cloud client yet.
- The local broker step of the set-up no longer fills in a default password. The installer types it. Existing sites keep their settings.
- New test `tests/test_no_secrets.py`: a secret scan of the code that goes to a site.
