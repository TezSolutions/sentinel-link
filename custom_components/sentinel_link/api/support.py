"""The support account starts clean, once (TEZ-1085).

Before this version an administrator could link a Google address to the Tez Solutions support account, or make an access key for it. What somebody
opened that way says "support" everywhere: an access key made with the wrong key, a session started with the wrong link. Nothing tells it from
support's own, so all of it goes, once for each support account. Support signs in again with its password and makes new keys.

Left alone: links that support made (that takes its password), and tokens of the hub core, which nobody gets through the portal, the gateway or
this API."""
from __future__ import annotations

import logging
from typing import Any

_LOGGER = logging.getLogger(__name__)


async def reset_support_accounts(hass: Any, st: Any) -> None:
    """Called at start and by the minute sweep: hub_mgmt, which knows the support accounts, may load later. Can run again after a hub that stopped
    halfway: "done" is saved last."""
    for uid in sorted(st.support_ids() - st.support_reset):
        try:
            await _reset(hass, st, uid)
        except Exception:  # noqa: BLE001 - the hub must start; the sweep tries again
            _LOGGER.exception("could not end the old sign-ins of the support account, trying again in a minute")


async def _reset(hass: Any, st: Any, uid: str) -> None:
    gs, ids = hass.data.get("sentinel_link_gateway"), hass.data.get("sentinel_link_identity")
    user = await hass.auth.async_get_user(uid)
    if user is None or gs is None or ids is None:
        return
    # a phone first: its registration in the hub core works without any session
    phones = [wid for wid, d in gs.devices.items() if d.get("user_id") == uid]
    for entry in [e for e in hass.config_entries.async_entries("mobile_app") if e.data.get("user_id") == uid]:
        await hass.config_entries.async_remove(entry.entry_id)
    for wid in phones:
        d = gs.devices.pop(wid, None) or {}
        gs.hooks.pop(d.get("hook"), None)
        st.close_tokens(st.book.revoke_phone(d.get("session") or ""))
    links = [p for p in list(ids.store.links.get(uid) or {}) if not st.made_by_support(uid, ids.store.linked_by(uid, p))]
    for p in links:
        ids.store.unlink(uid, p)
    kinds = [t["kind"] for t in st.book.tokens.values() if t["user_id"] == uid]
    st.close_tokens(st.book.revoke_user(uid))
    for waiting in (st.pending, st.book.codes, st.book.invites):          # half-finished sign-ins
        for k in [k for k, v in waiting.items() if v["user_id"] == uid]:
            waiting.pop(k)
    portal = [t for t in list(user.refresh_tokens.values()) if t.token_type == "normal"]
    for t in portal:
        hass.auth.async_remove_refresh_token(t)
    ids.store.portal.pop(uid, None)
    ids.store.dirty = True
    st.support_reset.add(uid)
    n = {"links": len(links), "keys": kinds.count("long_lived"), "app_sessions": kinds.count("refresh"), "portal_sessions": len(portal), "phones": len(phones)}
    st.log(None, None, "support_reset", uid, "ok", n)
    gs.save()
    ids.persist()
    st.persist()               # written last, after the hub core has written its sessions
    _LOGGER.warning("The Tez Solutions support account was signed out everywhere, once (TEZ-1085): %s", n)
