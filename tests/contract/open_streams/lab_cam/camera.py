"""See __init__.py."""
import time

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


def slow_disk():
    """A write of configuration.yaml that takes 0.2 s, so that a viewer can come back while the old link still works."""
    from custom_components.hub_mgmt import open_streams
    real = open_streams._swap_links
    open_streams._swap_links = lambda path: (time.sleep(.2), real(path))[1]


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    slow_disk()
    async_add_entities([LabCamera()])
