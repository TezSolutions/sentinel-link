"""Fake non-local media source (title "Frigate"). hub_mgmt must never list or play it."""
from homeassistant.components.media_player import MediaClass
from homeassistant.components.media_source import BrowseMediaSource, MediaSource, MediaSourceItem, PlayMedia

DOMAIN = "p2d_clips"


async def async_get_media_source(hass):
    return _Src(DOMAIN)


class _Src(MediaSource):
    name = "Frigate"

    async def async_resolve_media(self, item: MediaSourceItem) -> PlayMedia:
        return PlayMedia("/api/p2d_clips/x.mp4", "video/mp4")

    async def async_browse_media(self, item: MediaSourceItem) -> BrowseMediaSource:
        root = BrowseMediaSource(domain=DOMAIN, identifier="", media_class=MediaClass.DIRECTORY, media_content_type="",
                                 title="Frigate", can_play=False, can_expand=True)
        root.children = [BrowseMediaSource(domain=DOMAIN, identifier="x", media_class=MediaClass.VIDEO,
                                           media_content_type="video/mp4", title="Front door clip", can_play=True, can_expand=False)]
        return root
