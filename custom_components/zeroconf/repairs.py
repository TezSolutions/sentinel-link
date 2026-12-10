"""Re-export the built-in zeroconf repairs platform, so its repair flows keep working."""
from homeassistant.components.zeroconf.repairs import async_create_fix_flow  # noqa: F401
