"""Streams and links of the hub that check an account only once, or never (TEZ-1078).

The event stream and the moving camera picture check the account when they start and then have no end.  Live video, pictures and the service pages of the
Admin dashboard check a token or a fixed link, not an account.  So when a person may no longer come in from the internet ("local only", disabled, removed)
or is no longer an administrator:
  1. open streams from the internet are cut, whoever watches: a token does not say whose it is, and the others open theirs again;
  2. the camera, picture and live video tokens are renewed, so an address the person kept opens nothing;
  3. after an administrator, the service pages of the Admin dashboard get new links.
Streams on the site and the tailnet go on.  Only live video (HLS) that is open on the site stops too and has to be opened again: its token is its address.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import secrets
import shutil
import time

from .client_addr import from_internet

_LOGGER = logging.getLogger(__name__)
STREAMS = ("/api/stream", "/api/camera_proxy_stream/", "/api/image_proxy_stream/", "/api/hls/", "/api/frigate/", "/api/ingress/")
_LINK = re.compile(r"^(    static_token:[ \t]*)([0-9A-Za-z_-]{16,})(?=[ \t]*(?:#.*)?$)", re.M)      # as provision/tez-admin-dash writes it


def _outside(request) -> bool:
    """The request as it came in, before the hub reads the proxy's header.  One internet address anywhere on the way is enough."""
    way = [a for h in request.headers.getall("X-Forwarded-For", []) for a in h.split(",")]
    return any(from_internet(a) for a in (way or [request.remote]))


def cut_streams(hass) -> int:
    """Close the connections from the internet that carry one of STREAMS right now.  aiohttp has no public name for "the request in progress"."""
    n = 0
    for conn in hass.http.runner.server.connections:
        req = conn._current_request         # noqa: SLF001
        if req is not None and req.path.startswith(STREAMS) and _outside(req):
            if req.transport is not None:
                req.transport.abort()       # close() would first wait for a slow viewer to take what is still in the buffer
            n += 1
    return n


def renew_media_tokens(hass) -> None:
    for domain in ("camera", "image"):
        for ent in list(getattr(hass.data.get(domain), "entities", ())):
            ent.access_tokens.clear()       # the hub keeps the previous one valid too
            ent.async_update_token()
            ent.async_write_ha_state()      # open pages take the new address from the state
    for stream in (hass.data.get("stream") or {}).get("streams", ()):
        stream.access_token = None          # the hub makes a new one for the next viewer


def _swap_links(path: str) -> dict[str, str]:
    """New fixed links in the hub's configuration: {old: new}.  The file is replaced in one step and keeps its owner and mode."""
    path = os.path.realpath(path)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    new: dict[str, str] = {}
    out = _LINK.sub(lambda m: m[1] + new.setdefault(m[2], secrets.token_hex(16)), text)
    if new:
        tmp = path + ".tez-links"
        try:
            with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
                fh.write(out)
                fh.flush()
                os.fsync(fh.fileno())
            st = os.stat(path)
            os.chown(tmp, st.st_uid, st.st_gid)
            shutil.copymode(path, tmp)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    return new


def _swapped(value, new: dict[str, str]):
    if isinstance(value, dict):
        return {k: _swapped(v, new) for k, v in value.items()}
    if isinstance(value, list):
        return [_swapped(v, new) for v in value]
    if isinstance(value, str) and "/api/ingress/t-" in value:
        return re.sub(r"(/api/ingress/t-)([0-9A-Za-z_-]+)", lambda m: m[1] + new.get(m[2], m[2]), value)
    return value


def drop_service_sessions(hass, uid: str) -> None:
    """The service pages that are panels of their own keep a session per person, and every use makes it last longer."""
    store = (hass.data.get("ingress") or {}).get("config")
    tokens = getattr(store, "_user_tokens", {})
    for token in [k for k, v in tokens.items() if v["user_info"].get("id") == uid]:
        del tokens[token]


async def renew_service_links(hass) -> int:
    """The configuration first: if it cannot be written, the old links stay everywhere instead of coming back at the next start.  The running
    links are changed in place, not with `ingress.reload`: that would remove every service page if the configuration had a mistake anywhere."""
    store = (hass.data.get("ingress") or {}).get("config")
    if store is None:
        return 0
    new = await hass.async_add_executor_job(_swap_links, hass.config.path("configuration.yaml"))
    if not new:
        return 0
    for cfg in list(store._configs.values()):       # noqa: SLF001 - our own copy of the component
        if cfg.static_token in new:
            cfg.static_token = new[cfg.static_token]
            store.new_token(cfg, int(time.time()))
    for dash in list(getattr(hass.data.get("lovelace"), "dashboards", {}).values()):
        if dash.mode != "storage":
            continue
        try:
            conf = await dash.async_load(False)
        except Exception:  # noqa: BLE001 - a dashboard nobody has edited has no configuration
            continue
        if (fresh := _swapped(conf, new)) != conf:
            await dash.async_save(fresh)
    hass.bus.async_fire("panels_updated")
    return len(new)


def _rights(user) -> tuple[bool, bool]:
    """(may come in from the internet, is an administrator)"""
    return (bool(user and user.is_active and not user.local_only), bool(user and user.is_active and user.is_admin))


async def watch_lost_access(hass) -> None:
    known = {u.id: _rights(u) for u in await hass.auth.async_get_users()}
    one_at_a_time = asyncio.Lock()

    async def changed(event) -> None:
        uid = event.data["user_id"]
        user = await hass.auth.async_get_user(uid)
        before, now = known.get(uid, (False, False)), _rights(user)
        if user is None:
            known.pop(uid, None)
        else:
            known[uid] = now
        lost = [b and not n for b, n in zip(before, now)]
        if not any(lost):
            return              # another change, such as a new name: nobody's picture stops for that

        def end(what, step) -> int:
            try:
                return step(hass) or 0
            except Exception:  # noqa: BLE001 - one part must not stop the next
                _LOGGER.exception("An account lost access, but the %s from before could not be ended; a restart of the hub ends them", what)
                return 0

        end("sessions", lambda h: drop_service_sessions(h, uid))
        end("tokens", renew_media_tokens)
        n = end("streams", cut_streams)         # after the tokens, so nobody comes back with an old one
        if lost[1]:
            try:
                async with one_at_a_time:
                    links = await renew_service_links(hass)
                _LOGGER.info("An administrator lost access: %d service page(s) have a new link", links)
            except Exception:  # noqa: BLE001
                _LOGGER.exception("An administrator lost access, but the links of the service pages could not be renewed")
            n += end("streams", cut_streams)    # again: the old link still worked while the configuration was written, so a page could come back
        _LOGGER.info("An account lost access: ended %s open stream(s) from the internet", n)

    for event in ("user_added", "user_updated", "user_removed"):
        hass.bus.async_listen(event, changed)
