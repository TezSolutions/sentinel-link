"""Pure helpers for the portal integrations commands (no hub-core imports, unit-tested)."""
from __future__ import annotations

import re
from typing import Any

# Curated catalog: only these can be added from the portal. (domain, title, group, blurb)
CATALOG: tuple[tuple[str, str, str, str], ...] = (
    ("matter", "Matter", "Smart home protocols", "Matter and Thread devices."),
    ("mqtt", "MQTT", "Smart home protocols", "Devices that talk MQTT (Zigbee2MQTT, sensors, bridges)."),
    ("zwave_js", "Z-Wave", "Smart home protocols", "Z-Wave controller."),
    ("homekit_controller", "HomeKit devices", "Smart home protocols", "Pair HomeKit accessories."),
    ("esphome", "ESPHome", "Smart home protocols", "ESP32/ESP8266 devices running ESPHome."),
    ("tuya", "Tuya", "Lights, plugs and sensors", "Tuya / Smart Life cloud account."),
    ("tplink", "TP-Link Kasa / Tapo", "Lights, plugs and sensors", "TP-Link smart plugs, bulbs and cameras."),
    ("shelly", "Shelly", "Lights, plugs and sensors", "Shelly relays and sensors."),
    ("hue", "Philips Hue", "Lights, plugs and sensors", "Hue Bridge."),
    ("wled", "WLED", "Lights, plugs and sensors", "WLED LED controllers."),
    ("nanoleaf", "Nanoleaf", "Lights, plugs and sensors", "Nanoleaf panels."),
    ("lifx", "LIFX", "Lights, plugs and sensors", "LIFX bulbs on the local network."),
    ("tradfri", "IKEA TRÅDFRI", "Lights, plugs and sensors", "IKEA gateway."),
    ("sonos", "Sonos", "Media and voice", "Sonos speakers."),
    ("cast", "Google Cast", "Media and voice", "Chromecast and Cast speakers."),
    ("roku", "Roku", "Media and voice", "Roku players and TVs."),
    ("webostv", "LG webOS TV", "Media and voice", "LG TVs."),
    ("samsungtv", "Samsung TV", "Media and voice", "Samsung Smart TVs."),
    ("yamaha_musiccast", "Yamaha MusicCast", "Media and voice", "Yamaha receivers."),
    ("denonavr", "Denon / Marantz AVR", "Media and voice", "Network receivers."),
    ("kodi", "Kodi", "Media and voice", "Kodi media centre."),
    ("wyoming", "Voice services (Wyoming)", "Media and voice", "Speech-to-text and text-to-speech services."),
    ("onvif", "ONVIF camera", "Cameras and security", "Network cameras that speak ONVIF."),
    ("reolink", "Reolink", "Cameras and security", "Reolink cameras and NVRs."),
    ("hikvision", "Hikvision", "Cameras and security", "Hikvision cameras and NVRs."),
    ("ezviz", "EZVIZ", "Cameras and security", "EZVIZ cameras."),
    ("generic", "Generic camera", "Cameras and security", "Any camera with an RTSP or snapshot URL."),
    ("unifi", "UniFi Network", "Network and power", "UniFi controller."),
    ("pi_hole", "Pi-hole", "Network and power", "Pi-hole DNS filter statistics."),
    ("adguard", "AdGuard Home", "Network and power", "AdGuard Home."),
    ("nut", "UPS (NUT)", "Network and power", "Network UPS Tools."),
    ("apcupsd", "APC UPS", "Network and power", "APC UPS daemon."),
    ("ping", "Ping (presence)", "Network and power", "Device presence by ping."),
    ("openweathermap", "OpenWeatherMap", "Services", "Weather from OpenWeatherMap."),
    ("template", "Virtual device (template)", "Helpers", "Build a virtual sensor or switch from a template."),
    ("group", "Group", "Helpers", "Combine several lights, switches or sensors into one."),
    ("utility_meter", "Utility meter", "Helpers", "Daily / monthly energy or water totals."),
    ("local_calendar", "Calendar", "Helpers", "A calendar stored on this hub."),
    ("local_todo", "To-do list", "Helpers", "A to-do or shopping list stored on this hub."),
)
CATALOG_BY_DOMAIN = {c[0]: c for c in CATALOG}
DISPLAY_NAMES = {"frigate": "AINVR"}

# Never removable, reloadable or reconfigurable from the portal (the product itself depends on them)
PROTECTED = frozenset({"hub_mgmt", "sentinel_link", "tez_sentinel", "backup", "go2rtc", "analytics", "sun", "ingress",
                       "hacs", "browser_mod", "home_intercom", "frigate", "mqtt", "matter", "zha"})
# Built-in plumbing that is not a "device integration" and is not worth showing in the list
HIDDEN_DOMAINS = frozenset({"sun", "go2rtc", "backup", "analytics", "ingress", "met", "radio_browser", "google_translate",
                            "shopping_list", "ibeacon", "bluetooth", "hub_mgmt", "sentinel_link", "browser_mod", "hacs", "home_intercom"})
# These may be reloaded (restart the integration) but not removed
RELOADABLE_PROTECTED = frozenset({"mqtt", "matter", "zha", "frigate"})

HEALTH_BAD = {"setup_error": "Setup failed", "migration_error": "Needs migration", "failed_unload": "Could not stop",
              "setup_retry": "Not reachable, retrying", "not_loaded": "Not running"}
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_SECRET_RE = re.compile(
    r"""(?i)(password|passwd|pwd|token|secret|api[_-]?key|authorization|credential)s?["']?(\s*[=:]\s*|\s+)["']?"""
    r"""(?:(?:bearer|basic)\s+)?[^\s,;&"'}]+""")
_URL_CRED_RE = re.compile(r"(?i)(\w+://)[^/\s:@]+:[^/\s@]+@")
_HOST_ID = re.compile(r"[A-Za-z0-9._~-]{16,}")


def clean_reason(text: Any, limit: int = 240) -> str | None:
    """Error text from an integration, with anything that looks like a credential removed."""
    if not text:
        return None
    t = str(text).replace("\n", " ").strip()
    t = _URL_CRED_RE.sub(r"\1***@", t)
    t = _BEARER_RE.sub(lambda m: m.group(1) + " ***", t)
    t = _SECRET_RE.sub(lambda m: m.group(1) + "=***", t)
    return t[:limit]


def health(state: str, reauth: bool) -> dict[str, Any]:
    if reauth:
        return {"level": "warn", "label": "Sign in again", "ok": False}
    if state == "loaded":
        return {"level": "ok", "label": "Running", "ok": True}
    if state in ("setup_in_progress", "unload_in_progress"):
        return {"level": "info", "label": "Starting", "ok": False}
    return {"level": "bad", "label": HEALTH_BAD.get(state, state.replace("_", " ").capitalize()), "ok": False}


def can_remove(domain: str) -> bool:
    return domain not in PROTECTED


def can_reload(domain: str) -> bool:
    return domain not in PROTECTED or domain in RELOADABLE_PROTECTED


def can_reconfigure(domain: str, supports: bool) -> bool:
    return bool(supports) and domain not in PROTECTED


def catalog_view(loaded_domains: dict[str, int]) -> list[dict[str, Any]]:
    groups: dict[str, list] = {}
    for dom, title, grp, blurb in CATALOG:
        groups.setdefault(grp, []).append({"domain": dom, "title": title, "blurb": blurb, "added": loaded_domains.get(dom, 0)})
    order = ["Smart home protocols", "Lights, plugs and sensors", "Media and voice", "Cameras and security", "Network and power", "Services", "Helpers"]
    return [{"group": g, "items": groups[g]} for g in order if g in groups]


def clean_user_input(v: Any, depth: int = 0) -> Any:
    """Bound what a client may send into a config flow: plain JSON values, limited size and depth."""
    if depth > 4:
        raise ValueError("Too deeply nested")
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, str):
        if len(v) > 4000:
            raise ValueError("Value too long")
        return v
    if isinstance(v, list):
        if len(v) > 200:
            raise ValueError("List too long")
        return [clean_user_input(x, depth + 1) for x in v]
    if isinstance(v, dict):
        if len(v) > 60:
            raise ValueError("Too many fields")
        out = {}
        for k, x in v.items():
            if not isinstance(k, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", k):
                raise ValueError("Bad field name")
            out[k] = clean_user_input(x, depth + 1)
        return out
    raise ValueError("Unsupported value")


def display_name(domain: str) -> str:
    """Name a person sees for an integration domain (the portal never shows raw ids; TEZ-617 G5 #8)."""
    return DISPLAY_NAMES.get(domain) or (CATALOG_BY_DOMAIN.get(domain) or (domain, domain.replace("_", " ").title()))[1]


_HUB_DOMAIN_RE = re.compile(r"^(homeassistant|hassio|hass|supervisor|onboarding|frontend|config|repairs|system_health)(_|$)")
COMPONENT_NAMES = {"recorder": "Database", "hub_mgmt": "Sentinel", "sentinel_link": "Sentinel", "tez_sentinel": "Sentinel",
                   "backup": "Backups", "http": "Hub", "auth": "Hub", "mobile_app": "Mobile app", "zha": "Zigbee",
                   "zwave_js": "Z-Wave", "cloud": "Cloud", "mqtt": "MQTT"}


def component_name(domain: Any) -> str | None:
    """What an integration is called in the portal: the catalog / display name, never the hub core's own product name."""
    if not domain or not isinstance(domain, str):
        return None
    d = domain.strip().lower()
    if d in DISPLAY_NAMES:
        return DISPLAY_NAMES[d]
    if d in COMPONENT_NAMES:
        return COMPONENT_NAMES[d]
    if _HUB_DOMAIN_RE.match(d):
        return "Hub"
    if d in CATALOG_BY_DOMAIN:
        return CATALOG_BY_DOMAIN[d][1]
    return d.replace("_", " ").title()[:60]


def entry_view(domain: str, title: str, state: str, reason: Any, reauth: bool, devices: int, entities: int,
               supports_reconfigure: bool, entry_id: str, source: str, disabled: bool) -> dict[str, Any]:
    h = health(state, reauth)
    return {
        "id": entry_id, "domain": domain, "name": display_name(domain),
        "title": (title or "")[:80], "state": state, "health": h, "reason": clean_reason(reason) if not h["ok"] else None,
        "devices": devices, "entities": entities, "source": source, "disabled": disabled,
        "can_remove": can_remove(domain), "can_reload": can_reload(domain) and not disabled,
        "can_reconfigure": can_reconfigure(domain, supports_reconfigure) and not disabled, "protected": domain in PROTECTED,
    }


# ---- integration diagnostics (portal "Download diagnostics" on an integration row) ----
DIAG_MAX_DEVICES = 300
DIAG_MAX_ENTITIES = 800
_DIAG_DEVICE_KEYS = ("id", "name", "manufacturer", "model", "sw_version", "hw_version", "area", "entities", "available", "disabled")
_DIAG_ENTITY_KEYS = ("entity_id", "name", "domain", "state", "disabled", "hidden", "device_id")


def integ_diag_view(entry: dict[str, Any], version: str | None, devices: list[dict[str, Any]], entities: list[dict[str, Any]],
                    generated: str) -> dict[str, Any]:
    """Support bundle for one integration: the overview row, its devices and entities with live states.

    Built only from registry facts; never the entry's saved data or options (credentials live there). Device rows are
    reduced to the listed keys, so serial numbers and connection addresses cannot slip in. Long lists are cut, and the
    bundle says so."""
    devs = [{k: d.get(k) for k in _DIAG_DEVICE_KEYS} for d in devices[:DIAG_MAX_DEVICES]]
    ents = [{k: e.get(k) for k in _DIAG_ENTITY_KEYS} for e in entities[:DIAG_MAX_ENTITIES]]
    states: dict[str, int] = {}
    for e in entities:
        if e.get("disabled"):
            s = "disabled"
        else:
            s = e.get("state") if e.get("state") in ("unavailable", "unknown") else "ok"
        states[s] = states.get(s, 0) + 1
    return {
        "kind": "integration", "generated": generated,
        "integration": {k: entry.get(k) for k in ("id", "domain", "name", "title", "state", "health", "reason", "source", "disabled")},
        "version": version,
        "summary": {"devices": len(devices), "entities": len(entities), "entity_states": states,
                    "devices_unavailable": sum(1 for d in devices if not d.get("available") and not d.get("disabled"))},
        "devices": devs, "entities": ents,
        "truncated": len(devices) > DIAG_MAX_DEVICES or len(entities) > DIAG_MAX_ENTITIES,
    }


# ---- USB adapter scan (portal Add devices "Scan for USB adapters") ----
# Radios we can name by USB id (lowercase vid:pid). Generic USB-serial chips (CP210x, CH340/CH9102 ...) are also used by
# radios, so for those the product text decides; otherwise they are shown as a plain serial device.
USB_RADIO_IDS: dict[str, str] = {
    "1cf1:0030": "zigbee",   # ConBee II
    "1cf1:0031": "zigbee",   # ConBee III
    "0451:16a8": "zigbee",   # TI CC2531
    "0451:bef3": "zigbee",   # TI CC1352/CC2652 LaunchPad
    "1a86:55d4": "zigbee",   # CH9102 (Sonoff ZBDongle-E)
    "0658:0200": "zwave",    # Aeotec / Sigma Z-Stick
    "10c4:8a2a": "zigbee_zwave",  # HUSBZB-1
}
_RADIO_WORDS = (("zigbee", "zigbee"), ("thread", "zigbee"), ("conbee", "zigbee"), ("skyconnect", "zigbee"), ("zbt-", "zigbee"),
                ("zbdongle", "zigbee"), ("slzb", "zigbee"), ("cc2652", "zigbee"), ("cc2531", "zigbee"), ("efr32", "zigbee"),
                ("z-wave", "zwave"), ("zwave", "zwave"), ("z-stick", "zwave"))
USB_KIND_LABEL = {"zigbee": "Zigbee or Thread radio", "zwave": "Z-Wave radio", "zigbee_zwave": "Zigbee and Z-Wave radio",
                  "serial": "USB serial device"}
_TTY_RE = re.compile(r"^/dev/tty[A-Za-z]+[0-9]+$")


def usb_kind(vid: Any, pid: Any, text: str) -> str:
    key = f"{vid or ''}:{pid or ''}".lower()
    if key in USB_RADIO_IDS:
        return USB_RADIO_IDS[key]
    t = (text or "").lower()
    for word, kind in _RADIO_WORDS:
        if word in t:
            return kind
    return "serial"


def dev_paths(value: Any, depth: int = 0) -> set[str]:
    """Every /dev/... string inside an integration's saved settings (to tell which adapters are already in use).
    Only the paths leave this function, never the other values."""
    out: set[str] = set()
    if depth > 4:
        return out
    if isinstance(value, str):
        if value.startswith("/dev/") and len(value) < 300:
            out.add(value.split("?", 1)[0])
    elif isinstance(value, dict):
        for v in value.values():
            out |= dev_paths(v, depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value[:50]:
            out |= dev_paths(v, depth + 1)
    return out


def usb_port_view(device: str, resolved: str | None, vid: Any, pid: Any, manufacturer: Any, description: Any,
                  used_by: str | None) -> dict[str, Any] | None:
    """One adapter for the portal. The path is only the plain tty name: /dev/serial/by-id names carry the serial number,
    so they are never sent. Ports with no tty name (virtual consoles, onboard UARTs without USB ids) are skipped."""
    path = next((p for p in (resolved, device) if p and _TTY_RE.match(p)), None)
    if path is None or (not vid and not pid):
        return None
    maker = brand_text(manufacturer)
    desc = brand_text(description)
    kind = usb_kind(vid, pid, f"{maker or ''} {desc or ''}")
    return {"path": path, "usb_id": f"{vid or ''}:{pid or ''}".lower(), "name": desc or maker or USB_KIND_LABEL[kind],
            "manufacturer": maker, "kind": kind, "kind_label": USB_KIND_LABEL[kind], "in_use": used_by is not None,
            "used_by": used_by}


def brand_text(v: Any, limit: int = 80) -> str | None:
    if v is None:
        return None
    t = re.sub(r"\s+", " ", str(v)).strip()
    if not t or t.lower() in ("n/a", "none", "unknown"):
        return None
    return t[:limit]
