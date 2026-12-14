"""Pure helpers for `hub_mgmt/notifications` (no hub-core imports, unit-tested).

The hub's persistent notifications are written by the hub core and by integrations, in English, often with links to the
hub vendor's website.  The portal gets a type, a key and plain args instead; the raw title/message only reach the vendor
account (role `superadmin`).
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Callable

try:
    from .integ_util import DISPLAY_NAMES, component_name
except ImportError:  # loaded stand-alone by the unit tests
    from integ_util import DISPLAY_NAMES, component_name  # type: ignore[no-redef]

# the hub core's own failed-login / ban notifications, and the ones login_service.py raises (sentinel_login_<alert>_<seq>)
HUB_LOGIN_IDS = {"http-login": "failed_sign_in", "ip-ban": "address_blocked"}
SENTINEL_LOGIN_RE = re.compile(r"^sentinel_login_(failed|new_ip|support)_(\d+)$")
SENTINEL_LOGIN_KEYS = {"failed": "failed_sign_in", "new_ip": "new_sign_in", "support": "support_access"}
DISCOVERY_PREFIX = "config_entry_discovery"
_IP_RE = re.compile(r"\(([0-9a-fA-F:.]{3,45})\)|\b(\d{1,3}(?:\.\d{1,3}){3})\b")

_MD_LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_HTML_A = re.compile(r"<a\b[^>]*>(.*?)</a>", re.I | re.S)
_TAG = re.compile(r"<[^>]+>")
_URL = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s<>()\[\]]+|\bwww\.[^\s<>()\[\]]+|(?<![\w/])/(?:config|api|hassio|local|media|auth)/[^\s<>()\[\]]*")
_BARE_DOMAIN = re.compile(r"(?i)\b[\w-]+(?:\.[\w-]+)*\.(?:io|com|org|net|dev)(?:/[^\s<>()\[\]]*)?")
# backend / vendor names that must not reach people (replacement first, then a final scrub)
_NAMES = (
    (re.compile(r"(?i)\bhome[\s_-]?assistant(?:\s+(?:core|os|supervisor|operating system|cloud))?\b"), "the hub"),
    (re.compile(r"(?i)\bhass(?:io|\.io|os)?\b"), "the hub"),
    (re.compile(r"(?i)\bfrigate\b"), "AINVR"),
    (re.compile(r"(?i)\bnabu\s*casa\b"), "the cloud service"),
)
MAX_TEXT = 400


def clean_text(text: Any, limit: int = MAX_TEXT) -> str:
    """Message text without links/URLs and without backend product names, whitespace collapsed."""
    if not text:
        return ""
    t = str(text)
    t = _HTML_A.sub(r"\1", t)
    t = _MD_LINK.sub(r"\1", t)
    t = _TAG.sub(" ", t)
    t = _URL.sub("", t)
    t = _BARE_DOMAIN.sub("", t)
    for rx, rep in _NAMES:
        t = rx.sub(rep, t)
    t = re.sub(r"[*_`#>]+", "", t)            # markdown emphasis / headings
    t = re.sub(r"\(\s*\)|\[\s*\]", "", t)
    t = re.sub(r"\s+", " ", t).strip()
    t = re.sub(r"\bthe hub(?:'s)?\s*\(the hub\)", "the hub", t)
    t = re.sub(r"\bthe hub(?:'s)? the hub\b", "the hub", t)
    if t[:7].lower() == "the hub":
        t = "T" + t[1:]
    return t[:limit]


def public_id(notification_id: str) -> str:
    """Opaque id for the portal (hub notification ids often carry an integration's internal name)."""
    return "n" + hashlib.sha256(str(notification_id).encode()).hexdigest()[:16]


def address_from(text: Any) -> str | None:
    m = _IP_RE.search(str(text or ""))
    if not m:
        return None
    return m.group(1) or m.group(2)


def component_of(notification_id: str, domains: set[str] | frozenset[str]) -> str | None:
    """The integration a notification probably belongs to: the longest known domain its id starts with."""
    nid = (notification_id or "").lower()
    best = None
    for d in domains:
        if nid == d or nid.startswith(d + "_") or nid.startswith(d + ".") or nid.startswith(d + "-"):
            if best is None or len(d) > len(best):
                best = d
    return best


def map_notification(n: dict[str, Any], *, role: str, domains: set[str] | frozenset[str],
                     login_entry: Callable[[int], dict[str, Any] | None] | None = None) -> dict[str, Any]:
    """One persistent notification -> {id, type, key, args, target, ts}.  (`read` is added by the caller.)"""
    nid = str(n.get("notification_id") or "")
    title, message = n.get("title"), n.get("message")
    created = n.get("created_at")
    ts = created.isoformat() if hasattr(created, "isoformat") else (str(created) if created else None)
    out: dict[str, Any] = {"id": public_id(nid), "ts": ts}
    m = SENTINEL_LOGIN_RE.match(nid)
    if nid in HUB_LOGIN_IDS:
        args: dict[str, Any] = {}
        a = address_from(message)
        if a:
            args["address"] = a
        out.update(type="sign_in", key=HUB_LOGIN_IDS[nid], args=args, target="sign_in_history")
    elif m:
        args = {}
        e = login_entry(int(m.group(2))) if login_entry else None
        if e and e.get("ip"):
            args["address"] = e["ip"]
        elif address_from(message):
            args["address"] = address_from(message)
        if e and m.group(1) == "support" and e.get("kind") == "support_bundle":
            key = "support_file_downloaded"
        else:
            key = SENTINEL_LOGIN_KEYS[m.group(1)]
        out.update(type="sign_in", key=key, args=args, target="sign_in_history")
    elif nid.startswith(DISCOVERY_PREFIX):
        out.update(type="discovery", key="new_devices_found", args={}, target="integrations")
    else:
        dom = component_of(nid, set(domains) | set(DISPLAY_NAMES))
        out.update(type="other", key="component_message",
                   args={"component": component_name(dom), "text": clean_text(message)}, target=None)
    if role == "superadmin":
        out["raw"] = {"title": title, "message": message}
    return out
