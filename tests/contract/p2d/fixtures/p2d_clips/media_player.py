"""Test speaker: resolves media-source ids like a real player and keeps the last played item in its attributes."""
from homeassistant.components import media_source
from homeassistant.components.media_player import MediaPlayerEntity, MediaPlayerEntityFeature, MediaPlayerState


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    async_add_entities([Speaker()])


class Speaker(MediaPlayerEntity):
    _attr_name = "Kitchen speaker"
    _attr_unique_id = "p2d_kitchen_speaker"
    _attr_supported_features = MediaPlayerEntityFeature.PLAY_MEDIA | MediaPlayerEntityFeature.STOP
    _attr_state = MediaPlayerState.IDLE

    def __init__(self):
        self._played = None

    @property
    def extra_state_attributes(self):
        return {"p2d_last_played": self._played}

    async def async_play_media(self, media_type, media_id, **kwargs):
        if media_source.is_media_source_id(media_id):
            play = await media_source.async_resolve_media(self.hass, media_id, self.entity_id)
            media_id = play.url
        self._played = media_id
        self._attr_state = MediaPlayerState.PLAYING
        self.async_write_ha_state()
