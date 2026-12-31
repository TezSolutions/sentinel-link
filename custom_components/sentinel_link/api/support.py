"""The support account starts clean, once (TEZ-1085).

Before this version an administrator could link a Google address to the Tez Solutions support account, or make an access key for it. What somebody
opened that way says "support" everywhere: an access key made with the wrong key, a session started with the wrong link. Nothing tells it from
support's own, so all of it goes, once for each support account. Support signs in again with its password and makes new keys.

Left alone: links that support made (that takes its password), and tokens of the hub core, which nobody gets through the portal, the gateway or
this API."""
from __future__ import annotations

import logging
from datetime import datetime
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
    links = {p: r for p, r in (ids.store.links.get(uid) or {}).items() if not st.made_by_support(uid, r.get("linked_by"))}
    keys = [t for t in st.book.tokens.values() if t["user_id"] == uid and t["kind"] == "long_lived"]
    if links or keys:
        _note_found(st, uid, links, keys)         # before anything goes: afterwards nobody can tell whether the gap was used
    # everything that is only in memory first. The registrations of phones come last: the hub core removes those, which can fail
    for p in links:
        ids.store.unlink(uid, p)
    phones = [wid for wid, d in gs.devices.items() if d.get("user_id") == uid]
    for wid in phones:
        d = gs.devices.pop(wid)
        gs.hooks.pop(d.get("hook"), None)
        st.close_tokens(st.book.revoke_phone(d.get("session") or ""))         # before revoke_user, so that the phone is told
    apps = sum(t["user_id"] == uid and t["kind"] == "refresh" for t in st.book.tokens.values())
    st.close_tokens(st.book.revoke_user(uid))
    for waiting in (st.pending, st.book.codes, st.book.invites):          # half-finished sign-ins
        for k in [k for k, v in waiting.items() if v["user_id"] == uid]:
            waiting.pop(k)
    portal = [t for t in list(user.refresh_tokens.values()) if t.token_type == "normal"]
    for t in portal:
        hass.auth.async_remove_refresh_token(t)
    ids.store.portal.pop(uid, None)
    ids.store.dirty = True
    gs.save()
    ids.persist()
    failed = None
    for entry in [e for e in hass.config_entries.async_entries("mobile_app") if e.data.get("user_id") == uid]:
        try:
            await hass.config_entries.async_remove(entry.entry_id)
        except Exception as e:  # noqa: BLE001 - the others must go all the same
            failed = e
    if failed is not None:
        st.persist()
        raise failed
    st.support_reset.add(uid)
    # links and keys are in the entry of _note_found only: in a second attempt they are gone, and "0" here would mislead
    n = {"app_sessions": apps, "portal_sessions": len(portal), "phones": len(phones),
         "hub_tokens_left": sum(t.token_type == "long_lived_access_token" for t in user.refresh_tokens.values())}
    st.log(None, None, "support_reset", uid, "ok", n)
    st.persist()               # written last, after the hub core has written its sessions
    _LOGGER.warning("The Tez Solutions support account was signed out everywhere, once (TEZ-1085): %s", n)


def _note_found(st: Any, uid: str, links: dict[str, Any], keys: list[dict[str, Any]]) -> None:
    """Who made the links and access keys that are about to go, in both logs: the Link API log keeps few entries. No e-mail address, no key."""
    def maker(who: str | None) -> str:
        return "support" if st.is_support(who) else who or "unknown"

    def day(ts: float | None) -> str | None:
        return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="minutes") if ts else None
    found = {"links": [{"provider": p, "made_by": maker(r.get("linked_by")), "made": day(r.get("created") or r.get("linked_at")),
                        "first_used": day(r.get("linked_at"))} for p, r in links.items()],
             "keys": [{"name": t.get("name"), "made_by": maker(t.get("created_by")), "made": day(t.get("created")), "last_used": day(t.get("last_used"))}
                      for t in keys]}
    st.log(None, None, "support_reset_found", uid, "ok", found)
    _LOGGER.warning("Links that others made for the Tez Solutions support account, and its access keys; all of them end now (TEZ-1085): %s", found)
