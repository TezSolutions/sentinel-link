# Changelog

Sentinel Link versions (`custom_components/sentinel_link/manifest.json`). This file starts at 1.10.4; for earlier versions see the git log.

## 1.10.4 (29 Dec 2026)

- **Removed the site location lookup** (ip2location.io) and the key for it that was written in the code: the lookup itself, the
  "Sentinel IP Geolocation" and "Sentinel Public IP" sensors, the messages to the local and cloud brokers, and the
  "Public IP and location lookup" switch (TEZ-1069, TEZ-1065).
- **Clean-up at start:** the old switch and both sensors are removed from the hub, and the retained location messages are cleared
  on the local broker and the cloud broker. The clean-up for the cloud broker in earlier versions never ran: at the first
  update the hub did not know its cloud client yet.
- The local broker step of the set-up no longer fills in a default password. The installer types it. Existing sites keep their settings.
- New test `tests/test_no_secrets.py`: a secret scan of the code that goes to a site.
