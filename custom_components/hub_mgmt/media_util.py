"""Pure helpers for the portal Media page (TEZ-640 P2-D; no hub-core imports, unit-tested).

Only the hub's local media folders are reachable (`media-source://media_source/<dir>/<path>`). Every other media source
(camera clips, internet radio, text-to-speech, music services) is refused here, before the hub core is asked.
Paths the portal sends are `<dir>/<relative path>` (no scheme), checked the same way HA's local source checks them.
"""
from __future__ import annotations

import posixpath
import re
from typing import Any

LOCAL = "media-source://media_source/"
PATH_MAX = 1024
_BAD = re.compile(r"[\x00-\x1f\\]")
KINDS = {"directory": "folder", "music": "audio", "podcast": "audio", "album": "folder", "artist": "folder",
         "video": "video", "movie": "video", "episode": "video", "tv_show": "folder", "image": "image"}


class Refused(ValueError):
    """Not a local media path (message is shown to the user)."""


def clean_path(path: Any, dirs: set[str]) -> tuple[str | None, str]:
    """'' / None -> (None, '') (the root). '<dir>/<rel>' -> (dir, rel). Anything else raises Refused."""
    if path in (None, ""):
        return None, ""
    if not isinstance(path, str) or len(path) > PATH_MAX or _BAD.search(path) or "://" in path:
        raise Refused("Not a media folder on this hub")
    if path.startswith("/"):
        raise Refused("Not a media folder on this hub")
    d, _, rel = path.strip("/").partition("/")
    if d not in dirs:
        raise Refused("Not a media folder on this hub")
    parts = [p for p in rel.split("/") if p != ""]
    if any(p in (".", "..") for p in parts) or posixpath.normpath("/" + rel).lstrip("/") != "/".join(parts):
        raise Refused("Not a media folder on this hub")
    return d, "/".join(parts)


def source_id(d: str | None, rel: str) -> str:
    if d is None:
        return LOCAL.rstrip("/")
    return LOCAL + d + ("/" + rel if rel else "")


def path_of(media_content_id: Any) -> str | None:
    """Child id from the hub -> portal path, or None when it is not a local media item (then it is dropped)."""
    if not isinstance(media_content_id, str) or not media_content_id.startswith(LOCAL):
        return None
    p = media_content_id[len(LOCAL):]
    return p or None


def kind(media_class: Any, mime: Any, can_expand: bool) -> str:
    if can_expand:
        return "folder"
    mime = str(mime or "")
    for k in ("audio", "video", "image"):
        if mime.startswith(k + "/"):
            return k
    return KINDS.get(str(getattr(media_class, "value", media_class) or ""), "other")


def child_view(c: dict[str, Any]) -> dict[str, Any] | None:
    p = path_of(c.get("media_content_id"))
    if p is None:
        return None
    return {"path": p, "name": str(c.get("title") or p.rsplit("/", 1)[-1])[:200],
            "kind": kind(c.get("media_class"), c.get("media_content_type"), bool(c.get("can_expand"))),
            "can_play": bool(c.get("can_play")) and not c.get("can_expand")}


def crumbs(d: str | None, rel: str, single_dir: bool) -> list[dict[str, str]]:
    """Breadcrumb after the root ('Media on this hub' is drawn by the portal). With one media folder it is hidden."""
    if d is None:
        return []
    out = [] if single_dir else [{"name": d, "path": d}]
    acc = d
    for part in [p for p in rel.split("/") if p]:
        acc += "/" + part
        out.append({"name": part, "path": acc})
    return out
