# Changelog

Sentinel Link versions (`custom_components/sentinel_link/manifest.json`). This file starts at 1.10.4; for earlier versions see the git log.

## Not released yet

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
- **Somebody else's sign-in, through the Link API** (TEZ-1085): the API now asks whose sign-in is changed, as the portal does. Before, an
  administrator could link their own Google address to the Tez Solutions support account, or make an access key for it, and sign in as support.
  For an administrator that account is now not found. An administrator can no longer change the sign-in links of another administrator or make
  an access key for them either; everybody does that for their own account.
- **The Tez Solutions support account is signed out everywhere, once**, at the first start with this version (TEZ-1085). What somebody opened
  through the gap above cannot be told from support's own, so all of it goes: portal sessions, app sessions, access keys, phones, and Google or
  Apple links that support did not make. **After the update, support signs in again with its password, and makes new access keys and adds its
  phones again where it needs them. Before the update, check whether a service at the site uses an access key of support.** Tokens of the hub core
  itself stay: nobody could get one this way. The Link API log says how much was ended (`support_reset`). It happens once for each support
  account, also for one that is named in the configuration later.
- **Links and access keys that somebody else puts on the support account do not count**, whichever way they get there (TEZ-1085).
- **Removing a Google or Apple link through the Link API** now also ends the portal sessions started with it, for everybody, as in the portal (TEZ-1085).
- The list of a person's sign-in links no longer has `linked_by`, the id of who made the link (TEZ-1085).
- **The support account's name and id are no longer shown** in the lists of access keys, the Link API log, the gateway log, the gateway's
  `/devices`, the hub's list of people through the gateway (`config/auth/list`) and the cloud page, old entries
  included. The sign-in history names it "Tez Solutions support" when it adds or removes somebody else's key; entries from before keep the
  name. An administrator or home owner can still remove an access key of support (TEZ-1085).

## 1.10.4 (29 Dec 2026)

- **Removed the site location lookup** (ip2location.io) and the key for it that was written in the code: the lookup itself, the
  "Sentinel IP Geolocation" and "Sentinel Public IP" sensors, the messages to the local and cloud brokers, and the
  "Public IP and location lookup" switch (TEZ-1069, TEZ-1065).
- **Clean-up at start:** the old switch and both sensors are removed from the hub, and the retained location messages are cleared
  on the local broker and the cloud broker. The clean-up for the cloud broker in earlier versions never ran: at the first
  update the hub did not know its cloud client yet.
- The local broker step of the set-up no longer fills in a default password. The installer types it. Existing sites keep their settings.
- New test `tests/test_no_secrets.py`: a secret scan of the code that goes to a site.
