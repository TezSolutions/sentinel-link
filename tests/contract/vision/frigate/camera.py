"""Stub cameras with the vision integration's unique_id shape (contract test only)."""
from homeassistant.components.camera import Camera


class StubCamera(Camera):
    def __init__(self, name: str) -> None:
        super().__init__()
        self._name = name
        self._attr_unique_id = f"stubentry:camera:{name}"
        self._attr_name = name.replace("_", " ").title()

    async def async_camera_image(self, width=None, height=None):
        return None


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    async_add_entities([StubCamera(n) for n in config.get("cameras", [])])
