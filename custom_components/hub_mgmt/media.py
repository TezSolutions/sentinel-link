"""Hub Mgmt P2-D: Media page for the node portal (TEZ-640, plan TEZ-636 p2d-plan rev 1 §3).

Cap `entities`. media_browse lists the hub's local media folders only (media_util refuses every other media source before
the hub core is asked). media_play plays a local file on a hub speaker or screen (D-D2 a: no in-browser playback and no
new media route in the portal). Folders are managed by the owner through the existing file paths (no upload in P2-D).
"""
from __future__ import annotations

import logging
import os
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api

from . import media_util as mu
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_entities = _cap("entities", "Not allowed to use media")
PLAY_MEDIA = 512   # media_player.MediaPlayerEntityFeature.PLAY_MEDIA


def _dirs(hass) -> dict[str, str]:
    return dict(hass.config.media_dirs or {})


def _players(hass) -> list[dict[str, Any]]:
    out = []
    for st in hass.states.async_all("media_player"):
        if st.state == "unavailable" or not int(st.attributes.get("supported_features") or 0) & PLAY_MEDIA:
            continue
        out.append({"entity_id": st.entity_id, "name": str(st.name)[:80]})
    out.sort(key=lambda p: p["name"].casefold())
    return out


def _sizes(base: str, rel: str, names: list[str]) -> dict[str, int]:
    out = {}
    root = os.path.realpath(base)
    for n in names:
        p = os.path.realpath(os.path.join(base, rel, n))
        if p.startswith(root + os.sep) and os.path.isfile(p):
            try:
                out[n] = os.path.getsize(p)
            except OSError:
                pass
    return out


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/media_browse", vol.Optional("path"): vol.Any(str, None)})
@websocket_api.async_response
@_entities
async def ws_media_browse(hass, connection, msg):
    if "media_source" not in hass.config.components:
        connection.send_error(msg["id"], "unavailable", "Media is not available on this hub")
        return
    dirs = _dirs(hass)
    try:
        d, rel = mu.clean_path(msg.get("path"), set(dirs))
    except mu.Refused as err:
        connection.send_error(msg["id"], "forbidden", str(err))
        return
    single = len(dirs) == 1
    if d is None and single:
        d = next(iter(dirs))
    if d is None:
        # several media folders: the root lists them; the hub's own root (all media sources) is never browsed
        items = [{"path": k, "name": k, "kind": "folder", "can_play": False} for k in sorted(dirs)]
        connection.send_result(msg["id"], {"path": "", "crumbs": [], "items": items, "players": _players(hass)})
        return
    from homeassistant.components.media_source import async_browse_media
    try:
        res = (await async_browse_media(hass, mu.source_id(d, rel))).as_dict()
    except Exception as err:  # noqa: BLE001
        _LOGGER.debug("media browse failed: %s", err)
        connection.send_error(msg["id"], "not_found", "That folder is not on this hub")
        return
    items = [v for c in res.get("children") or [] if (v := mu.child_view(c)) is not None]
    sizes = await hass.async_add_executor_job(_sizes, dirs[d], rel, [i["path"].rsplit("/", 1)[-1] for i in items if i["kind"] != "folder"])
    for i in items:
        if i["kind"] != "folder":
            i["size"] = sizes.get(i["path"].rsplit("/", 1)[-1])
    items.sort(key=lambda i: (i["kind"] != "folder", i["name"].casefold()))
    connection.send_result(msg["id"], {"path": f"{d}/{rel}".rstrip("/"), "crumbs": mu.crumbs(d, rel, single), "items": items,
                                       "players": _players(hass)})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/media_play", vol.Required("path"): str, vol.Required("player"): str})
@websocket_api.async_response
@_entities
async def ws_media_play(hass, connection, msg):
    if "media_source" not in hass.config.components:
        connection.send_error(msg["id"], "unavailable", "Media is not available on this hub")
        return
    try:
        d, rel = mu.clean_path(msg["path"], set(_dirs(hass)))
    except mu.Refused as err:
        connection.send_error(msg["id"], "forbidden", str(err))
        return
    if d is None or not rel:
        connection.send_error(msg["id"], "invalid", "Choose a file to play")
        return
    if msg["player"] not in {p["entity_id"] for p in _players(hass)}:
        connection.send_error(msg["id"], "invalid", "Choose a speaker or screen")
        return
    sid = mu.source_id(d, rel)
    from homeassistant.components.media_source import async_resolve_media
    try:
        play = await async_resolve_media(hass, sid, msg["player"])
    except Exception:  # noqa: BLE001
        connection.send_error(msg["id"], "not_found", "That file is not on this hub")
        return
    fpath = getattr(play, "path", None)
    if fpath is None or not await hass.async_add_executor_job(os.path.isfile, str(fpath)):
        connection.send_error(msg["id"], "not_found", "That file is not on this hub")
        return
    try:
        await hass.services.async_call("media_player", "play_media", {
            "entity_id": msg["player"], "media_content_id": sid, "media_content_type": play.mime_type}, blocking=True)
    except Exception as err:  # noqa: BLE001
        _LOGGER.info("media play failed: %s", err)
        _audit(hass, connection.user, "media_play", msg["player"], "error")
        connection.send_error(msg["id"], "failed", "The speaker could not play that file")
        return
    _audit(hass, connection.user, "media_play", msg["player"], "ok")
    connection.send_result(msg["id"], {"ok": True})


COMMANDS = (ws_media_browse, ws_media_play)
