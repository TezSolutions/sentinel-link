"""Contract-only: start four discovery flows once the hub core is up (what zeroconf/usb would do on a real node)."""
from homeassistant.const import EVENT_HOMEASSISTANT_STARTED

SEEDS = [
    ("contract_dev", "usb", {"uid": "dev-zbt", "name": "Home Assistant Connect ZBT-1"}),
    ("contract_dev", "zeroconf", {"uid": "dev-lamp", "name": "Living room lamp"}),
    ("contract_dev", "bluetooth", {"uid": None, "name": "Tag 42"}),
    ("frigate", "zeroconf", {"uid": "nvr-1"}),
]


async def async_setup(hass, config):
    async def seed(_=None):
        for dom, src, data in SEEDS:
            await hass.config_entries.flow.async_init(dom, context={"source": src}, data=data)
    hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, seed)
    return True
