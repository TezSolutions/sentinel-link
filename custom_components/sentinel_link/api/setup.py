"""Wire the Sentinel Link API into the hub core (register once, toggle live)."""
from __future__ import annotations

import logging
import os
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.components import websocket_api

from . import discovery
from .core import API_DATA, ApiState
from .tokens import Throttle as tok_throttle
from .auth import AUTH_VIEWS
from .views import ALL_VIEWS
from .websocket import ALL_COMMANDS

_LOGGER = logging.getLogger(__name__)
_REGISTERED = "sentinel_link_api_registered"
CONF_API_ENABLED = "api_enabled"
DEFAULT_API_ENABLED = True


async def async_setup_api(hass: HomeAssistant, entry: ConfigEntry, cfg: dict[str, Any], node_id: str, version: str) -> ApiState:
    """Create the API state; HTTP views / WS commands are registered once per HA run."""
    enabled = bool(cfg.get(CONF_API_ENABLED, DEFAULT_API_ENABLED))
    old: ApiState | None = hass.data.get(API_DATA)
    if old is not None:
        old.async_stop()
    st = ApiState(hass, entry.entry_id, enabled, node_id, version)
    await st.async_load()
    hass.data[API_DATA] = st
    st.async_start()
    from ..gateway import async_setup_gateway
    await async_setup_gateway(hass, st)     # gateway v2 (TEZ-640 P1-3): same tokens, same on/off switch
    from .idtoken import async_setup_identity
    await async_setup_identity(hass)        # Google / Apple sign-in links (TEZ-790 H1)
    if enabled:
        await discovery.async_register(hass, version)
    else:
        await discovery.async_unregister(hass)
    if not hass.data.get(_REGISTERED):
        from ..gateway.views import GATEWAY_VIEWS
        from .idtoken import IDTOKEN_VIEWS
        from .passkey import PASSKEY_VIEWS
        for view in (*ALL_VIEWS, *AUTH_VIEWS, *IDTOKEN_VIEWS, *PASSKEY_VIEWS, *GATEWAY_VIEWS):
            hass.http.register_view(view)
        for command in ALL_COMMANDS:
            websocket_api.async_register_command(hass, command)
        # bundled Swagger UI (public library files, no data) so /docs works on an offline node
        from homeassistant.components.http import StaticPathConfig
        await hass.http.async_register_static_paths(
            [StaticPathConfig("/api/sentinel_link/v1/static", os.path.join(os.path.dirname(__file__), "static"), True)])
        hass.data[_REGISTERED] = True
    _LOGGER.warning("Sentinel Link API v1 %s (/api/sentinel_link/v1/docs)", "ENABLED" if enabled else "disabled")
    return st


async def async_unload_api(hass: HomeAssistant) -> None:
    await discovery.async_unregister(hass)
    from ..gateway import async_unload_gateway
    await async_unload_gateway(hass)
    ids = hass.data.pop("sentinel_link_identity", None)
    if ids is not None:
        ids.unload()
    st: ApiState | None = hass.data.pop(API_DATA, None)
    if st is not None:
        st.async_stop()
        await st.store.async_save(st._data_to_save())  # flush pending audit/config


async def async_set_enabled(hass: HomeAssistant, enabled: bool) -> None:
    """Flip the API live and persist the option WITHOUT reloading the integration."""
    st: ApiState | None = hass.data.get(API_DATA)
    if st is None:
        return
    st.enabled = enabled
    st.throttle = tok_throttle()      # switching the API off/on also clears sign-in lockouts and half-finished sign-ins
    st.pending.clear()
    if not enabled:
        for sub in list(st.subscribers.values()):
            try:
                sub["close"]()
            except Exception:  # noqa: BLE001
                pass
        st.subscribers.clear()
        from ..gateway import get as gw_get
        if (gs := gw_get(hass)) is not None:
            for s in list(gs.sessions):
                s.close("api disabled")
    try:
        st.cloud.restart()                # drops the stale event subscription id; the relay / events resume cleanly on re-enable
    except Exception:  # noqa: BLE001
        pass
    entry = hass.config_entries.async_get_entry(st.entry_id)
    if entry is not None:
        st.skip_reload = True
        hass.config_entries.async_update_entry(entry, options={**entry.options, CONF_API_ENABLED: enabled})
    if enabled:
        await discovery.async_register(hass, st.version)
    else:
        await discovery.async_unregister(hass)
