"""Sentinel zeroconf shim: HA's built-in zeroconf integration, without HA's own advertisement.

TEZ-640 route B (frozen at G1), with route A built in as its fallback. TEZ-669 / P1-2.

How it works
- HA's loader prefers a custom integration over a built-in one with the same domain, so this
  package (domain ``zeroconf``) is loaded in bootstrap stage 0 in place of the built-in.
- It copies no HA code. It imports the built-in module, replaces the one function that
  registers HA's own ``_home-assistant._tcp`` service (``TARGET``), then runs the built-in
  ``async_setup`` unchanged. Browsing (device discovery) is untouched.
- Route A fallback: if ``TARGET`` is missing (a release renamed it), the shim logs an error and
  withdraws any ``_home-assistant._tcp`` registration it finds (goodbye packets, TTL 0). The
  watch runs for the life of HA, so a late registration is withdrawn too.

It must be on disk before HA's very first start: the image build puts it into
``custom_components/`` next to ``sentinel_link`` (TEZ-640 S2, finding F3).

``requirements`` stay empty on purpose: the built-in's pinned zeroconf library is already in
the HA image, and pinning it here would fight HA upgrades.
"""
from __future__ import annotations

import asyncio
import logging
import types
from typing import Any

from homeassistant.components import zeroconf as _core
from homeassistant.core import HomeAssistant
from homeassistant.helpers.typing import ConfigType

DOMAIN = _core.DOMAIN
CONFIG_SCHEMA = _core.CONFIG_SCHEMA
HA_TYPE = "_home-assistant._tcp.local."
TARGET = "_async_register_hass_zc_service"
FAST_WATCH_S = 120.0     # after setup: look every 0.5 s (HA registers its service in stage 0)
FAST_EVERY_S = 0.5
SLOW_EVERY_S = 10.0      # afterwards: a cheap registry look every 10 s, for the life of HA
_LOGGER = logging.getLogger(__name__)

# Re-export everything the built-in exposes (async_get_instance, async_get_async_instance,
# ZeroconfServiceInfo where present, ...), so ``from homeassistant.components import
# zeroconf`` callers keep working whichever module HA hands them.
for _n in dir(_core):
    if not _n.startswith("_") and _n not in globals():
        globals()[_n] = getattr(_core, _n)


def _code_names(code: types.CodeType) -> set[str]:
    """Global names a code object (and every nested function or comprehension in it) uses."""
    names = set(code.co_names)
    for c in code.co_consts:
        if isinstance(c, types.CodeType):
            names |= _code_names(c)
    return names


def shim_check(core: Any = _core) -> dict[str, Any]:
    """Contract test 4: the target exists and the built-in's setup still reaches it through a
    module-global lookup, so replacing the module attribute takes effect.

    Returns a dict; ``ok`` is True only when both hold."""
    fn = getattr(core, TARGET, None)
    if fn is _suppressed:                     # already patched in this process
        fn = _ORIGINAL.get("fn")
    setup = getattr(core, "async_setup", None)
    present = callable(fn)
    call_site = bool(setup and hasattr(setup, "__code__") and TARGET in _code_names(setup.__code__))
    return {"target": TARGET, "present": present, "call_site": call_site, "ok": present and call_site}


async def _suppressed(*args: Any, **kwargs: Any) -> None:
    """Stands in for HA's own registration: registers nothing."""
    info = kwargs.get("local_service_info") or (args[-1] if args else None)
    _LOGGER.info("route B: %s advertisement suppressed (%s)", HA_TYPE, getattr(info, "name", "?"))


_ORIGINAL: dict[str, Any] = {}


def _patch(core: Any = _core) -> bool:
    check = shim_check(core)
    if not check["ok"]:
        _LOGGER.error("route B: built-in zeroconf has no %s at the expected call site (present=%s, call_site=%s);"
                      " falling back to route A (withdraw after start)", TARGET, check["present"], check["call_site"])
        return False
    if getattr(core, TARGET) is not _suppressed:
        _ORIGINAL["fn"] = getattr(core, TARGET)
        setattr(core, TARGET, _suppressed)
    return True


async def _withdraw_found(aiozc: Any, patched: bool) -> int:
    n = 0
    for info in list(aiozc.zeroconf.registry.async_get_infos_type(HA_TYPE)):
        await aiozc.async_unregister_service(info)
        n += 1
        _LOGGER.error("route A: %s was registered (patched=%s); withdrawn", info.name, patched)
    return n


async def _watch(aiozc: Any, patched: bool, fast_s: float = FAST_WATCH_S,
                 fast_every: float = FAST_EVERY_S, slow_every: float = SLOW_EVERY_S) -> None:
    loop = asyncio.get_running_loop()
    end = loop.time() + fast_s
    while True:
        try:
            await _withdraw_found(aiozc, patched)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - the watch must keep running
            _LOGGER.warning("route A: registry check failed: %s", exc)
        await asyncio.sleep(fast_every if loop.time() < end else slow_every)


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    patched = _patch()
    _LOGGER.warning("route B: shim loaded, patched=%s", patched)
    ok = await _core.async_setup(hass, config)
    try:
        aiozc = await _core.async_get_async_instance(hass)
        hass.async_create_background_task(_watch(aiozc, patched), "sentinel_zeroconf_shim_watch")
    except Exception as exc:  # noqa: BLE001 - never stop discovery because of the watch
        _LOGGER.error("route A: could not start the withdraw watch: %s", exc)
    return ok
