"""Hub Mgmt: hub notifications and hub health for the node portal (capability `system`: administrators and the vendor).

  hub_mgmt/notifications        {count_only?}  -> {items:[{id, type, key, args, target, ts, read}], unread}   (id: opaque)
  hub_mgmt/notification_dismiss {notification_id | all:true} -> {ok, dismissed, unread}   (the only write; `id` is taken by
                                the websocket message id, so the notification's id travels as `notification_id`)
  hub_mgmt/health               -> {repairs:[{id, severity, key, args, component}], recorder{ok, db_bytes, oldest},
                                    integrations_failed:[display names], updates_pending}

Sources are in-process only: the hub's persistent notifications, its issue registry, the recorder instance, the config
entries and the update entities.  Mapping rules live in notify_util.py / health_util.py.

`read`: a notification counts as read for a user once that user has fetched the full list (count_only does not mark
anything).  The markers are kept per user in .storage/hub_mgmt_notices and pruned to notifications that still exist.
"""
from __future__ import annotations

import logging
import os
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.helpers.storage import Store

from . import health_util as hu
from . import notify_util as nu
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_sys = _cap("system", "Only administrators can see hub notifications and health")
SEEN_KEY = "hub_mgmt_notices"


def _role(hass, user) -> str:
    from . import _role as r
    return r(hass, user)


def _notifications(hass) -> dict[str, dict[str, Any]]:
    """The live notification dict of the persistent_notification integration. The accessor is in `helpers` on the hub versions we ship;
    on older ones (add-on sites before their hub update, TEZ-1019) it is in the integration itself."""
    try:
        from homeassistant.components.persistent_notification import helpers as pn
    except ImportError:
        from homeassistant.components import persistent_notification as pn
    return pn._async_get_or_create_notifications(hass)  # noqa: SLF001 - same accessor its own websocket command uses


async def _seen(hass) -> tuple[Store, dict[str, list[str]]]:
    st = hass.data.setdefault("hub_mgmt_notices", {})
    if "store" not in st:
        st["store"] = Store(hass, 1, SEEN_KEY)
        st["seen"] = (await st["store"].async_load() or {}).get("seen", {})
    return st["store"], st["seen"]


def _domains(hass) -> set[str]:
    return {c.split(".", 1)[0] for c in hass.config.components}


def _mark(nid: str, n: dict[str, Any]) -> str:
    """Seen-marker of one notification version (a notification re-raised under the same id counts as new again)."""
    c = n.get("created_at")
    return f"{nid}|{c.isoformat() if hasattr(c, 'isoformat') else c}"


def _unread(notes: dict[str, dict[str, Any]], mine: set[str]) -> int:
    return sum(1 for nid, n in notes.items() if _mark(nid, n) not in mine)


def _login_entry(hass):
    svc = hass.data.get("hub_mgmt", {}).get("logins")
    if svc is None:
        return None

    def get(seq: int):
        for e in reversed(svc.log.entries):
            if e.get("seq") == seq:
                return e
        return None
    return get


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/notifications", vol.Optional("count_only", default=False): bool})
@websocket_api.async_response
@_sys
async def ws_notifications(hass, connection, msg):
    notes = _notifications(hass)
    store, seen = await _seen(hass)
    uid = connection.user.id
    mine = set(seen.get(uid, []))
    unread = _unread(notes, mine)
    if msg["count_only"]:
        connection.send_result(msg["id"], {"unread": unread})
        return
    role, doms, login = _role(hass, connection.user), _domains(hass), _login_entry(hass)
    items = []
    for nid, n in notes.items():
        it = nu.map_notification(n, role=role, domains=doms, login_entry=login)
        it["read"] = _mark(nid, n) in mine
        items.append(it)
    items.sort(key=lambda x: x["ts"] or "", reverse=True)
    seen[uid] = sorted(_mark(nid, n) for nid, n in notes.items())[:500]        # everything listed is now seen by this user; ids that are gone drop out
    store.async_delay_save(lambda: {"seen": seen}, 5)
    connection.send_result(msg["id"], {"items": items, "unread": unread})


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/notification_dismiss",
    vol.Exclusive("notification_id", "what"): vol.All(str, vol.Length(min=1, max=255)),
    vol.Exclusive("all", "what"): True,
})
@websocket_api.async_response
@_sys
async def ws_notification_dismiss(hass, connection, msg):
    from homeassistant.components import persistent_notification as pn
    notes = _notifications(hass)
    if msg.get("all"):
        ids = list(notes)
    elif msg.get("notification_id"):
        ids = [nid for nid in notes if nu.public_id(nid) == msg["notification_id"]]
        if not ids:
            connection.send_error(msg["id"], "not_found", "That notification is gone")
            return
    else:
        connection.send_error(msg["id"], "invalid", "Give a notification_id or all: true")
        return
    for nid in ids:
        pn.async_dismiss(hass, nid)
    _audit(hass, connection.user, "notification_dismiss", "all" if msg.get("all") else msg["notification_id"], "ok", {"count": len(ids)})
    _store, seen = await _seen(hass)
    left = _notifications(hass)
    connection.send_result(msg["id"], {"ok": True, "dismissed": len(ids),
                                       "unread": _unread(left, set(seen.get(connection.user.id, [])))})


# ---------- health ----------
def _db_bytes(path: str | None) -> int | None:
    if not path:
        return None
    tot, found = 0, False
    for suffix in ("", "-wal", "-shm"):
        try:
            tot += os.path.getsize(path + suffix)
            found = True
        except OSError:
            pass
    return tot if found else None


async def _recorder(hass) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": False, "db_bytes": None, "oldest": None}
    try:
        from homeassistant.components.recorder import get_instance
        from homeassistant.components.recorder.util import dburl_to_path
        inst = get_instance(hass)
    except Exception:  # noqa: BLE001 - recorder not loaded
        return out
    try:
        ready = inst.async_db_ready.done() and inst.async_db_ready.result() is True
        out["ok"] = bool(ready and inst.recording and inst.is_alive() and not inst.migration_in_progress)
        url = str(inst.db_url or "")
        path = dburl_to_path(url) if url.startswith("sqlite") else None
        out["db_bytes"] = await hass.async_add_executor_job(_db_bytes, path)
        first = inst.recorder_runs_manager.first
        if first is not None and first.start is not None:
            from homeassistant.util import dt as dt_util
            out["oldest"] = dt_util.as_utc(first.start).isoformat()     # the runs table stores naive UTC
    except Exception:  # noqa: BLE001
        _LOGGER.debug("recorder health unavailable", exc_info=True)
    return out


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/health"})
@websocket_api.async_response
@_sys
async def ws_health(hass, connection, msg):
    from homeassistant.helpers import issue_registry as ir
    reg = ir.async_get(hass)
    repairs = []
    for issue in reg.issues.values():
        if not issue.active or issue.dismissed_version is not None or reg.async_is_hidden(issue):
            continue
        row = hu.repair_view(domain=issue.domain, issue_id=issue.issue_id, issue_domain=issue.issue_domain,
                             translation_key=issue.translation_key, severity=issue.severity, data=issue.data)
        if row is not None:
            repairs.append(row)
    entries = [(e.domain, e.state.value, e.disabled_by is not None) for e in hass.config_entries.async_entries()
               if e.source not in ("ignore",)]
    updates = sum(1 for s in hass.states.async_all("update") if s.state == "on")
    connection.send_result(msg["id"], {
        "repairs": hu.sort_repairs(repairs),
        "recorder": await _recorder(hass),
        "integrations_failed": hu.failed_integrations(entries),
        "updates_pending": updates,
    })


COMMANDS = (ws_notifications, ws_notification_dismiss, ws_health)
