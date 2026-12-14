"""Pure helpers for the "New devices found" inbox (no hub-core imports, unit-tested).

A discovered config flow is shown with a display name from the map below, never the raw handler (that is only in the
superadmin view), a kind ("Found by Zigbee / Matter / network / Bluetooth / USB") and the time it was first seen.
"""
from __future__ import annotations

from typing import Any

from . import flow_text_util as ft
from .integ_util import CATALOG_BY_DOMAIN

# discovery source -> kind
_SOURCE_KIND = {
    "zeroconf": "network", "ssdp": "network", "dhcp": "network", "homekit": "network", "discovery": "network",
    "integration_discovery": "network", "unignore": "network", "import": "network", "hassio": "network",
    "bluetooth": "bluetooth", "usb": "usb", "mqtt": "mqtt",
}
# handlers whose kind does not follow from the source
_HANDLER_KIND = {
    "zha": "zigbee", "homeassistant_sky_connect": "zigbee", "homeassistant_connect_zbt2": "zigbee",
    "homeassistant_yellow": "zigbee", "matter": "matter", "thread": "matter", "otbr": "matter",
}
KIND_LABEL = {"zigbee": "Zigbee", "matter": "Matter", "network": "network", "bluetooth": "Bluetooth", "usb": "USB", "mqtt": "network"}

# handler -> display name. Product plumbing and vendor hardware always use the mapped name (their own titles carry backend names).
DISPLAY = {
    "frigate": "AINVR camera system",
    "zha": "Zigbee adapter",
    "homeassistant_sky_connect": "Zigbee adapter",
    "homeassistant_connect_zbt2": "Zigbee adapter",
    "homeassistant_yellow": "Zigbee adapter",
    "otbr": "Thread border router",
    "thread": "Thread network",
    "matter": "Matter device",
    "homekit_controller": "HomeKit device",
    "cast": "Google Cast device",
    "ipp": "Printer",
    "brother": "Printer",
    "dlna_dmr": "Media player",
    "dlna_dms": "Media server",
    "upnp": "Router (UPnP)",
    "onvif": "Network camera",
    "esphome": "ESPHome device",
    "music_assistant": "Music server",
    "mqtt": "MQTT broker",
    "wyoming": "Voice service",
    "hassio": "System add-on",
    "go2rtc": "AINVR camera system",
}
# Product plumbing: set up by provisioning / support. Its forms carry internal host names (e.g. the NVR's URL default), so the
# portal shows "needs setup by support" instead of the form (the vendor account still gets the form).
SUPPORT_ONLY = frozenset({"frigate", "go2rtc", "hassio"})
FORCE_MAPPED = frozenset({"frigate", "go2rtc", "zha", "homeassistant_sky_connect", "homeassistant_connect_zbt2", "homeassistant_yellow",
                          "otbr", "thread", "hassio", "mqtt"})


# (handler, step_id) -> neutral key for the portal's text override table (portal-ui 34-texts.js), so the common set-up flows
# get Sentinel wording without the browser ever seeing the handler.
OVERRIDE_KEYS = {
    ("zha", "confirm"): "zigbee.confirm",
    ("zha", "choose_serial_port"): "zigbee.port",
    ("zha", "choose_setup_strategy"): "zigbee.setup",
    ("homeassistant_sky_connect", "pick_firmware"): "zigbee_adapter.firmware",
    ("homeassistant_connect_zbt2", "pick_firmware"): "zigbee_adapter.firmware",
    ("matter", "manual"): "matter.server",
    ("matter", "hassio_confirm"): "matter.confirm",
    ("thread", "confirm"): "thread.confirm",
    ("onvif", "user"): "camera.setup",
    ("onvif", "configure"): "camera.login",
    ("cast", "confirm"): "cast.confirm",
    ("ipp", "zeroconf_confirm"): "printer.confirm",
    ("brother", "zeroconf_confirm"): "printer.confirm",
    ("homekit_controller", "pair"): "homekit.pair",
    ("frigate", "user"): "ainvr.setup",
}


def kind(source: str | None, handler: str) -> str:
    return _HANDLER_KIND.get(handler) or _SOURCE_KIND.get(source or "", "network")


def type_name(handler: str, k: str) -> str:
    """What sort of device this is, without the backend's handler name."""
    if handler in DISPLAY:
        return DISPLAY[handler]
    cat = CATALOG_BY_DOMAIN.get(handler)
    if cat is not None:
        return ft.sanitize(cat[1])
    return "Device (%s)" % KIND_LABEL.get(k, "network")


def display_name(handler: str, k: str, placeholders: dict[str, Any] | None) -> str:
    """The device's own announced name (sanitised) when it has one, else the type name."""
    if handler not in FORCE_MAPPED:
        nm = (placeholders or {}).get("name")
        if isinstance(nm, str) and nm.strip():
            clean = ft.sanitize(nm.strip())[:80]
            if clean and not ft.has_trace(clean):
                return clean
    return type_name(handler, k)


def flow_view(flow: dict[str, Any], first_seen: int | None, superadmin: bool = False) -> dict[str, Any]:
    ctx = flow.get("context") or {}
    h = str(flow.get("handler") or "")
    k = kind(ctx.get("source"), h)
    out = {
        "flow_id": flow["flow_id"],
        "source": ctx.get("source"),
        "kind": k,
        "found_by": KIND_LABEL.get(k, "network"),
        "icon": k,
        "name": display_name(h, k, ctx.get("title_placeholders")),
        "type_name": type_name(h, k),
        "first_seen": first_seen,
        "can_ignore": bool(ctx.get("unique_id")),
    }
    out["title"] = out["name"]          # older portal pages read `title`
    if superadmin:
        out["handler"] = h
    return out


def flow_key(flow: dict[str, Any]) -> str:
    """Stable across restarts (a rediscovered device gets a new flow id): handler + unique id, else handler + flow id."""
    ctx = flow.get("context") or {}
    return "%s|%s" % (flow.get("handler"), ctx.get("unique_id") or flow.get("flow_id"))


def track_first_seen(seen: dict[str, list[int]], keys: list[str], now: int, keep_s: int = 30 * 86400) -> tuple[dict[str, list[int]], bool]:
    """seen = {key: [first_seen, last_seen]}. Adds new keys, refreshes last_seen, forgets keys not seen for `keep_s`.
    Returns (new dict, changed). last_seen is only written back when it moved by an hour, so polling does not cause a save."""
    out = {k: list(v) for k, v in seen.items() if isinstance(v, (list, tuple)) and len(v) == 2}
    changed = len(out) != len(seen)
    for k in keys:
        if k not in out:
            out[k] = [now, now]
            changed = True
        elif now - out[k][1] >= 3600:
            out[k][1] = now
            changed = True
    for k in [k for k, v in out.items() if now - v[1] > keep_s and k not in keys]:
        out.pop(k)
        changed = True
    return out, changed


def ignored_view(entry_id: str, domain: str, title: str | None, created: float | None, superadmin: bool = False) -> dict[str, Any]:
    k = _HANDLER_KIND.get(domain, "network")
    nm = ft.sanitize(title or "")[:80] if domain not in FORCE_MAPPED else ""
    if not nm or ft.has_trace(nm):
        nm = type_name(domain, k)
    out = {"entry_id": entry_id, "name": nm, "type_name": type_name(domain, k), "kind": k, "icon": k,
           "ignored_at": int(created) if created else None}
    if superadmin:
        out["handler"] = domain
    return out
