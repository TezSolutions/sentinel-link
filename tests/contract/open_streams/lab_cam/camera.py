"""See __init__.py."""
from homeassistant.components.camera import Camera, CameraEntityFeature


class LabCamera(Camera):
    _attr_name = "Front door"
    _attr_unique_id = "lab"
    _attr_supported_features = CameraEntityFeature.STREAM
    _attr_frame_interval = .3
    n = 0

    async def async_camera_image(self, width=None, height=None):
        self.n += 1
        return b"\xff\xd8 picture %d \xff\xd9" % self.n

    async def stream_source(self):
        return "http://127.0.0.1:9000/clip.ts"


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    async_add_entities([LabCamera()])
