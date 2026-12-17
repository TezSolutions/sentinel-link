"""Run inside the HA image: config-flow strings (en) of every integration a node can discover
(manifest has a zeroconf/ssdp/dhcp/usb/bluetooth/homekit/mqtt matcher), plus the ones the product ships."""
import json, pathlib, sys
P = pathlib.Path("/usr/src/homeassistant/homeassistant/components")
KEYS = ("zeroconf", "ssdp", "dhcp", "usb", "bluetooth", "homekit", "mqtt")
EXTRA = {"zha", "matter", "homekit_controller", "homeassistant_sky_connect", "homeassistant_connect_zbt2", "thread", "otbr"}
out = {}
for m in sorted(P.glob("*/manifest.json")):
    man = json.loads(m.read_text())
    d = m.parent.name
    if not (man.get("config_flow") and (any(man.get(k) for k in KEYS) or d in EXTRA)):
        continue
    f = m.parent / "translations" / "en.json"
    if f.exists():
        j = json.loads(f.read_text())
        if "config" in j:
            out[d] = j["config"]
from homeassistant.const import __version__
json.dump({"ha_version": __version__, "domains": out}, sys.stdout, sort_keys=True, separators=(",", ":"))
