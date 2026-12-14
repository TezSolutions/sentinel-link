"""Hub Mgmt phase 4: integrations (curated add, reconfigure, health, reload, remove) for the node portal.

Capability `integrations` (admin, installer). Rules: only catalog domains can be started; a client may only continue or
abort flows it started itself (or discovered ones, exactly like the existing Hub Mgmt panel); user input is bounded;
protected integrations (the product's own plumbing) can never be removed here; error text is scrubbed of credentials;
every action is audited. Flow results never echo the saved credentials back (`_prepare` strips `data`).
"""
from __future__ import annotations

import logging
import time
from typing import Any

import voluptuous as vol

from homeassistant import data_entry_flow
from homeassistant.components import websocket_api
from homeassistant.helpers import area_registry as ar, device_registry as dr, entity_registry as er
from homeassistant.util import dt as dt_util

from . import flow_text_util as ft, integ_util as iu
from .entities import _audit, _cap

_LOGGER = logging.getLogger(__name__)
_integ = _cap("integrations", "Not allowed to manage integrations")
_usb = _cap("devices", "Not allowed to scan for adapters")
MAX_OWN_FLOWS = 20


def _own(hass) -> dict[str, dict[str, Any]]:
    d = hass.data.setdefault("hub_mgmt_portal_flows", {})
    now = time.time()
    for k in [k for k, v in d.items() if v["exp"] < now]:
        d.pop(k, None)
    return d


def _flow_alive(hass, flow_id: str) -> bool:
    return any(f["flow_id"] == flow_id for f in hass.config_entries.flow.async_progress())


def _allowed_flow(hass, connection, flow_id: str) -> bool:
    """Flows this user started, or discovered flows (same trust level as the existing Hub Mgmt panel)."""
    from . import _is_discovered
    own = _own(hass).get(flow_id)
    if own is not None:
        return own["user"] == connection.user.id
    return _is_discovered(hass, flow_id)


def _reauth_entries(hass) -> set[str]:
    out = set()
    for f in hass.config_entries.flow.async_progress():
        ctx = f.get("context") or {}
        if ctx.get("source") == "reauth" and ctx.get("entry_id"):
            out.add(ctx["entry_id"])
    return out


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/integ_overview"})
@websocket_api.async_response
@_integ
async def ws_integ_overview(hass, connection, msg):
    from . import _flow_rows
    dreg, ereg = dr.async_get(hass), er.async_get(hass)
    reauth = _reauth_entries(hass)
    entries, counts = [], {}
    for e in hass.config_entries.async_entries():
        if e.source in ("ignore", "system") or e.domain in iu.HIDDEN_DOMAINS:
            continue
        nd = len(dr.async_entries_for_config_entry(dreg, e.entry_id))
        ne = len(er.async_entries_for_config_entry(ereg, e.entry_id))
        counts[e.domain] = counts.get(e.domain, 0) + 1
        entries.append(iu.entry_view(e.domain, e.title, e.state.value, getattr(e, "reason", None), e.entry_id in reauth, nd, ne,
                                     bool(getattr(e, "supports_reconfigure", False)), e.entry_id, e.source, e.disabled_by is not None))
    entries.sort(key=lambda x: ({"bad": 0, "warn": 1, "info": 2, "ok": 3}[x["health"]["level"]], x["name"].casefold(), x["title"].casefold()))
    disc = await _flow_rows(hass, connection.user)
    connection.send_result(msg["id"], {"entries": entries, "catalog": iu.catalog_view(counts), "discovered": disc,
                                       "attention": sum(1 for x in entries if not x["health"]["ok"] and x["health"]["level"] in ("bad", "warn"))})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/integ_flow_start", vol.Required("domain"): str, vol.Optional("entry_id"): str})
@websocket_api.async_response
@_integ
async def ws_integ_flow_start(hass, connection, msg):
    from . import _flow_out
    dom = msg["domain"]
    entry = None
    if msg.get("entry_id"):
        entry = hass.config_entries.async_get_entry(msg["entry_id"])
        if entry is None or entry.domain != dom:
            connection.send_error(msg["id"], "not_found", "Unknown integration")
            return
        if not iu.can_reconfigure(dom, bool(getattr(entry, "supports_reconfigure", False))):
            connection.send_error(msg["id"], "forbidden", "This integration cannot be reconfigured here")
            return
        ctx = {"source": "reconfigure", "entry_id": entry.entry_id}
    else:
        if dom not in iu.CATALOG_BY_DOMAIN:
            connection.send_error(msg["id"], "forbidden", "That integration is not in the list")
            return
        ctx = {"source": "user"}
    own = _own(hass)
    mine = [k for k, v in own.items() if v["user"] == connection.user.id]
    if len(mine) >= MAX_OWN_FLOWS:
        connection.send_error(msg["id"], "busy", "Finish or cancel your open setups first")
        return
    try:
        res = await hass.config_entries.flow.async_init(dom, context=ctx)
    except data_entry_flow.UnknownHandler:
        connection.send_error(msg["id"], "unavailable", "This integration is not available on this node")
        return
    except Exception as err:  # noqa: BLE001
        connection.send_error(msg["id"], "flow_error", ft.sanitize(iu.clean_reason(err)) or "Could not start")
        return
    if res.get("flow_id") and res["type"] in (data_entry_flow.FlowResultType.FORM, data_entry_flow.FlowResultType.MENU,
                                               data_entry_flow.FlowResultType.EXTERNAL_STEP, data_entry_flow.FlowResultType.SHOW_PROGRESS):
        own[res["flow_id"]] = {"user": connection.user.id, "domain": dom, "exp": time.time() + 1800}
    _audit(hass, connection.user, "integ_flow_start", dom, "ok", {"reconfigure": bool(entry)})
    out = await _flow_out(hass, connection.user, res, dom)
    out["domain"] = dom          # a catalog domain the caller picked
    if res["type"] is data_entry_flow.FlowResultType.CREATE_ENTRY:
        _audit(hass, connection.user, "integ_added", dom, "ok")
    connection.send_result(msg["id"], out)


@websocket_api.websocket_command({
    vol.Required("type"): "hub_mgmt/integ_flow_step", vol.Required("flow_id"): str, vol.Optional("user_input"): vol.Any(dict, None),
})
@websocket_api.async_response
@_integ
async def ws_integ_flow_step(hass, connection, msg):
    from . import _flow_out, _is_super
    fid = msg["flow_id"]
    if not _allowed_flow(hass, connection, fid):
        connection.send_error(msg["id"], "forbidden", "Not your setup")
        return
    try:
        ui = iu.clean_user_input(msg.get("user_input"))
    except ValueError as err:
        connection.send_error(msg["id"], "invalid", str(err))
        return
    try:
        res = await hass.config_entries.flow.async_configure(fid, ui)
    except data_entry_flow.UnknownFlow:
        _own(hass).pop(fid, None)
        connection.send_error(msg["id"], "not_found", "That setup has expired. Start again")
        return
    except Exception as err:  # noqa: BLE001
        connection.send_error(msg["id"], "flow_error", ft.sanitize(iu.clean_reason(err)) or "Something went wrong")
        return
    own_dom = (_own(hass).get(fid) or {}).get("domain")
    dom = own_dom or str(res.get("handler") or "")
    if res["type"] in (data_entry_flow.FlowResultType.CREATE_ENTRY, data_entry_flow.FlowResultType.ABORT):
        _own(hass).pop(fid, None)
        if res["type"] is data_entry_flow.FlowResultType.CREATE_ENTRY:
            _audit(hass, connection.user, "integ_added", dom, "ok")
    out = await _flow_out(hass, connection.user, res, dom)
    if own_dom or _is_super(hass, connection.user):     # a discovered flow's raw handler is not shown
        out["domain"] = dom
    connection.send_result(msg["id"], out)


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/integ_flow_abort", vol.Required("flow_id"): str})
@websocket_api.async_response
@_integ
async def ws_integ_flow_abort(hass, connection, msg):
    fid = msg["flow_id"]
    if not _allowed_flow(hass, connection, fid):
        connection.send_error(msg["id"], "forbidden", "Not your setup")
        return
    try:
        hass.config_entries.flow.async_abort(fid)
    except data_entry_flow.UnknownFlow:
        pass
    _own(hass).pop(fid, None)
    connection.send_result(msg["id"], {"ok": True})


def _entry_or_err(hass, connection, msg):
    e = hass.config_entries.async_get_entry(msg["entry_id"])
    if e is None:
        connection.send_error(msg["id"], "not_found", "Unknown integration")
    return e


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/integ_reload", vol.Required("entry_id"): str})
@websocket_api.async_response
@_integ
async def ws_integ_reload(hass, connection, msg):
    e = _entry_or_err(hass, connection, msg)
    if e is None:
        return
    if not iu.can_reload(e.domain) or e.disabled_by is not None:
        connection.send_error(msg["id"], "forbidden", "This integration cannot be restarted here")
        return
    try:
        ok = await hass.config_entries.async_reload(e.entry_id)
    except Exception as err:  # noqa: BLE001
        _audit(hass, connection.user, "integ_reload", e.domain, "error")
        connection.send_error(msg["id"], "reload_failed", iu.clean_reason(err) or "Could not restart")
        return
    _audit(hass, connection.user, "integ_reload", e.domain, "ok" if ok else "error")
    connection.send_result(msg["id"], {"ok": bool(ok), "state": e.state.value, "reason": iu.clean_reason(getattr(e, "reason", None))})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/integ_remove", vol.Required("entry_id"): str, vol.Optional("dry_run", default=False): bool})
@websocket_api.async_response
@_integ
async def ws_integ_remove(hass, connection, msg):
    e = _entry_or_err(hass, connection, msg)
    if e is None:
        return
    if not iu.can_remove(e.domain):
        connection.send_error(msg["id"], "forbidden", "This integration is part of the system and cannot be removed here")
        return
    dreg, ereg = dr.async_get(hass), er.async_get(hass)
    info = {"devices": len(dr.async_entries_for_config_entry(dreg, e.entry_id)),
            "entities": len(er.async_entries_for_config_entry(ereg, e.entry_id)), "name": e.title[:80]}
    if msg["dry_run"]:
        connection.send_result(msg["id"], info)
        return
    dom, title = e.domain, e.title
    try:
        await hass.config_entries.async_remove(e.entry_id)
    except Exception as err:  # noqa: BLE001
        connection.send_error(msg["id"], "remove_failed", iu.clean_reason(err) or "Could not remove")
        return
    _audit(hass, connection.user, "integ_remove", dom, "ok", {"title": title, **{k: v for k, v in info.items() if k != "name"}})
    connection.send_result(msg["id"], info)


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/integ_set_disabled", vol.Required("entry_id"): str, vol.Required("disabled"): bool})
@websocket_api.async_response
@_integ
async def ws_integ_set_disabled(hass, connection, msg):
    from homeassistant.config_entries import ConfigEntryDisabler
    e = _entry_or_err(hass, connection, msg)
    if e is None:
        return
    if not iu.can_remove(e.domain):
        connection.send_error(msg["id"], "forbidden", "This integration is part of the system and cannot be switched off here")
        return
    await hass.config_entries.async_set_disabled_by(e.entry_id, ConfigEntryDisabler.USER if msg["disabled"] else None)
    _audit(hass, connection.user, "integ_disable" if msg["disabled"] else "integ_enable", e.domain, "ok")
    connection.send_result(msg["id"], {"ok": True})


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/integ_diagnostics", vol.Required("entry_id"): str})
@websocket_api.async_response
@_integ
async def ws_integ_diagnostics(hass, connection, msg):
    """Support bundle for one integration (the portal saves it as a JSON file). Registry facts and live states only:
    never the entry's saved data or options, never serial numbers or connection addresses."""
    from homeassistant.loader import async_get_integration
    from .entities import _device_row, _entity_row, _role
    e = _entry_or_err(hass, connection, msg)
    if e is None:
        return
    if e.source in ("ignore", "system") or e.domain in iu.HIDDEN_DOMAINS:
        connection.send_error(msg["id"], "not_found", "Unknown integration")
        return
    dreg, ereg, areg = dr.async_get(hass), er.async_get(hass), ar.async_get(hass)
    devs = dr.async_entries_for_config_entry(dreg, e.entry_id)
    ents = er.async_entries_for_config_entry(ereg, e.entry_id)
    row = iu.entry_view(e.domain, e.title, e.state.value, getattr(e, "reason", None), e.entry_id in _reauth_entries(hass), len(devs),
                        len(ents), bool(getattr(e, "supports_reconfigure", False)), e.entry_id, e.source, e.disabled_by is not None)
    version = None
    try:
        integ = await async_get_integration(hass, e.domain)
        version = None if integ.is_built_in else (str(integ.version) if integ.version else None)
    except Exception:  # noqa: BLE001
        pass
    role = _role(hass, connection.user)
    dev_rows = sorted((_device_row(hass, d, ereg, areg) for d in devs), key=lambda r: (r["name"] or "").casefold())
    ent_rows = []
    for ent in sorted(ents, key=lambda x: x.entity_id):
        r = _entity_row(hass, ent, role)
        r.setdefault("entity_id", ent.entity_id)
        r.setdefault("domain", ent.domain)
        r.setdefault("device_id", ent.device_id)
        ent_rows.append(r)
    _audit(hass, connection.user, "integ_diagnostics", e.domain, "ok")
    connection.send_result(msg["id"], iu.integ_diag_view(row, version, dev_rows, ent_rows, dt_util.utcnow().isoformat()))


# Who holds a USB radio, in portal words (only for the "in use" note on Add devices)
_USB_USER_NAMES = {"zha": "Zigbee", "zwave_js": "Z-Wave", "matter": "Matter", "otbr": "Thread", "mqtt": "MQTT"}
USB_SCAN_MIN_INTERVAL = 3.0


async def _serial_ports(hass) -> list[dict[str, Any]]:
    """Serial ports as plain dicts. Uses the hub core's USB scanner when it has one (that also re-runs USB discovery, so a
    newly plugged radio shows up under "Found on your network"); otherwise lists the ports directly."""
    try:
        from homeassistant.components import usb
    except ImportError:
        usb = None
    if usb is not None and "usb" in hass.config.components:
        try:
            await usb.async_request_scan(hass)
        except Exception:  # noqa: BLE001
            _LOGGER.debug("usb discovery rescan failed", exc_info=True)
        scan = getattr(usb, "async_scan_serial_ports", None)
        if scan is not None:
            return [{"device": p.device, "resolved": getattr(p, "resolved_device", None), "vid": getattr(p, "vid", None),
                     "pid": getattr(p, "pid", None), "manufacturer": p.manufacturer, "description": p.description}
                    for p in await scan(hass)]

    def _direct():
        from serial.tools import list_ports
        return [{"device": p.device, "resolved": None, "vid": f"{p.vid:04x}" if p.vid is not None else None,
                 "pid": f"{p.pid:04x}" if p.pid is not None else None, "manufacturer": p.manufacturer, "description": p.description}
                for p in list_ports.comports()]
    return await hass.async_add_executor_job(_direct)


@websocket_api.websocket_command({vol.Required("type"): "hub_mgmt/usb_scan"})
@websocket_api.async_response
@_usb
async def ws_usb_scan(hass, connection, msg):
    """USB radios and serial adapters plugged into the node, and which ones an integration already uses."""
    import os
    cache = hass.data.setdefault("hub_mgmt_usb_scan", {"at": 0.0, "result": None})
    if cache["result"] is not None and time.monotonic() - cache["at"] < USB_SCAN_MIN_INTERVAL:
        connection.send_result(msg["id"], cache["result"])
        return
    try:
        ports = await _serial_ports(hass)
    except ImportError:
        connection.send_error(msg["id"], "unavailable", "USB scanning is not available on this node")
        return
    except Exception as err:  # noqa: BLE001
        connection.send_error(msg["id"], "scan_failed", iu.clean_reason(err) or "Could not scan")
        return
    used: dict[str, str] = {}
    for e in hass.config_entries.async_entries():
        if e.source == "ignore":
            continue
        for p in iu.dev_paths(dict(e.data)) | iu.dev_paths(dict(e.options)):
            used.setdefault(p, _USB_USER_NAMES.get(e.domain) or iu.DISPLAY_NAMES.get(e.domain)
                            or (iu.CATALOG_BY_DOMAIN.get(e.domain) or (e.domain, e.domain.replace("_", " ").title()))[1])

    def _resolve():
        real = {}
        for p in list(used):
            try:
                real[os.path.realpath(p)] = used[p]
            except OSError:
                pass
        out = []
        for port in ports:
            res = port["resolved"]
            try:
                res = res or os.path.realpath(port["device"])
            except OSError:
                pass
            by = used.get(port["device"]) or used.get(res or "") or real.get(res or "") or real.get(port["device"])
            v = iu.usb_port_view(port["device"], res, port["vid"], port["pid"], port["manufacturer"], port["description"], by)
            if v is not None:
                out.append(v)
        return out
    adapters = await hass.async_add_executor_job(_resolve)
    order = {"zigbee_zwave": 0, "zigbee": 1, "zwave": 2, "serial": 3}
    adapters.sort(key=lambda a: (order[a["kind"]], a["path"]))
    result = {"adapters": adapters, "scanned": dt_util.utcnow().isoformat()}
    cache.update(at=time.monotonic(), result=result)
    _audit(hass, connection.user, "usb_scan", "usb", "ok", {"found": len(adapters)})
    connection.send_result(msg["id"], result)


COMMANDS = (ws_integ_overview, ws_integ_flow_start, ws_integ_flow_step, ws_integ_flow_abort, ws_integ_reload, ws_integ_remove,
            ws_integ_set_disabled, ws_integ_diagnostics, ws_usb_scan)
