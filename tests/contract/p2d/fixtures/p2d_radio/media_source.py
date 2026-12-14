"""Fake non-local media source (title "Radio Browser"). hub_mgmt must never list or play it."""
from homeassistant.components.media_player import MediaClass
from homeassistant.components.media_source import BrowseMediaSource, MediaSource, MediaSourceItem, PlayMedia

DOMAIN = "p2d_radio"


async def async_get_media_source(hass):
    return _Src(DOMAIN)


class _Src(MediaSource):
    name = "Radio Browser"

    async def async_resolve_media(self, item: MediaSourceItem) -> PlayMedia:
        return PlayMedia("/api/p2d_radio/x.mp4", "video/mp4")

    async def async_browse_media(self, item: MediaSourceItem) -> BrowseMediaSource:
        root = BrowseMediaSource(domain=DOMAIN, identifier="", media_class=MediaClass.DIRECTORY, media_content_type="",
                                 title="Radio Browser", can_play=False, can_expand=True)
        root.children = [BrowseMediaSource(domain=DOMAIN, identifier="x", media_class=MediaClass.VIDEO,
                                           media_content_type="video/mp4", title="Some station", can_play=True, can_expand=False)]
        return root
