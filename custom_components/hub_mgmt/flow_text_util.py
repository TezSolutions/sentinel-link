"""Sanitiser and set-up dialog texts for config flows (no hub-core imports, unit-tested).

Flow step texts come from the hub core's config-flow translations. They often name the backend ("Do you want to add X to
Home Assistant?"), link to its documentation, or carry a vendor device name in a placeholder. Every text that the portal shows
for a flow is built here and passed through `sanitize`, so raw text never reaches the browser (TEZ-636 P2-C plan section 5.2).

The word list matches the TEZ-602 no-trace gate's `strings` class (tez-sentinel-image provision/tez-no-trace-rules.json);
`has_trace` uses the same pattern, and the unit tests run every config-flow string of the pinned hub core through it.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

# = tez-no-trace-rules.json "strings" (ha | frigate), keep in step
TRACE_RE = re.compile(
    r"home[ _-]?assistant|hass_frontend|home-assistant\.io|nabu ?casa|nabucasa|open home foundation|openhomefoundation"
    r"|frigate|go2rtc|blakeblackshear",
    re.I,
)

# hosts whose links are dropped (link text kept)
BLOCKED_HOSTS = ("home-assistant.io", "nabucasa.com", "frigate.video", "github.com", "githubusercontent.com", "openhomefoundation.org",
                 "home-assistant.com")
# an external sign-in step that goes through one of these cannot be done from the portal
SUPPORT_HOSTS = ("my.home-assistant.io", "home-assistant.io", "nabucasa.com", "home-assistant.com")

# (pattern, replacement), applied in order; longest names first. "{the}" = article handling below.
_SUBS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bHome[ _-]?Assistant\s+Connect\s+(?:ZBT-?\d+|ZWA-?\d+|SkyConnect)\b", re.I), "Zigbee adapter"),
    (re.compile(r"\bHome[ _-]?Assistant\s+SkyConnect\b", re.I), "Zigbee adapter"),
    (re.compile(r"\bSkyConnect\b", re.I), "Zigbee adapter"),
    (re.compile(r"\bHome[ _-]?Assistant\s+Voice(?:\s+Preview\s+Edition|\s+PE)?\b", re.I), "Voice assistant"),
    (re.compile(r"\bHome[ _-]?Assistant\s+(?:Yellow|Green|Blue)\b", re.I), "hub"),
    (re.compile(r"\bHome[ _-]?Assistant\s+(?:Cloud|Companion(?:\s+app)?)\b", re.I), "{the}Sentinel app"),
    (re.compile(r"\bHome[ _-]?Assistant\s+(?:OS|Supervisor|Core)\b", re.I), "{the}hub"),
    (re.compile(r"\bHome[ _-]?Assistant's\b", re.I), "{the}hub's"),
    (re.compile(r"\bHome[ _-]?Assistant\b", re.I), "{the}hub"),
    (re.compile(r"\bOpen\s+Home\s+Foundation\b", re.I), "Tez Solutions"),
    (re.compile(r"\bNabu\s?Casa\b", re.I), "Tez Solutions"),
    (re.compile(r"\bhass_frontend\b", re.I), "the hub"),
    (re.compile(r"\bHA\b"), "{the}hub"),
    (re.compile(r"\bblakeblackshear\b", re.I), "AINVR"),
    (re.compile(r"\bFrigate\b", re.I), "AINVR"),
    (re.compile(r"\bgo2rtc\b", re.I), "AINVR"),
]
_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]*)\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_HTML_LINK = re.compile(r"<a\b[^>]*href\s*=\s*[\"']?([^\"'\s>]+)[^>]*>(.*?)</a\s*>", re.I | re.S)
_HTML_TAG = re.compile(r"</?(?:img|a|script|iframe|style)\b[^>]*>", re.I)
_BARE_URL = re.compile(r"(?:https?://|www\.)[^\s)<>\]\"'`]+", re.I)
_SPACES = re.compile(r"[ \t]{2,}")
_THE_THE = re.compile(r"\b(the|your|a|an|this|our)\s+the\s+", re.I)


def _host(url: str) -> str:
    try:
        u = url if "//" in url else "http://" + url
        return (urlparse(u).hostname or "").lower()
    except ValueError:
        return ""


def _blocked(url: str, hosts=BLOCKED_HOSTS) -> bool:
    h = _host(url)
    return bool(h) and any(h == b or h.endswith("." + b) for b in hosts) or bool(TRACE_RE.search(url))


_DET = {"the", "your", "a", "an", "this", "our", "my", "that", "each", "every", "any"}
# words that may sit between an article and the backend name ("the automatic Home Assistant backup")
_ADJ = {"automatic", "local", "own", "new", "current", "existing", "running", "same", "official", "latest", "entire", "default",
        "main", "whole", "full", "older", "newer", "connected", "configured"}


def _has_determiner(prev: str) -> bool:
    """True when `prev` already ends in a noun phrase that started with an article ("the automatic ", "your ")."""
    words = re.findall(r"[\w'-]+|[^\w\s]", prev[-80:])[-4:]
    for w in reversed(words):
        lw = w.lower()
        if lw in _DET:
            return True
        if lw not in _ADJ:
            return False
    return False


def _words(t: str) -> str:
    for pat, rep in _SUBS:
        t = pat.sub(rep, t)
    # "{the}" -> "the", unless an article/possessive is already there, capitalised at a sentence start
    out, i = [], 0
    for m in re.finditer(r"\{the\}", t):
        before = t[i:m.start()]
        out.append(before)
        prev = "".join(out).rstrip()
        if _has_determiner(prev):
            pass
        elif not prev or prev[-1] in ".!?:\n*" or prev.endswith("**"):
            out.append("The ")
        else:
            out.append("the ")
        i = m.end()
    out.append(t[i:])
    t = "".join(out)
    t = _THE_THE.sub(lambda m: m.group(1) + " ", t)
    return t


def sanitize(text: Any) -> str:
    """Hub-core text made safe to show: backend names replaced, backend links and images removed, link text kept."""
    if text is None:
        return ""
    t = str(text)
    t = _MD_IMAGE.sub("", t)
    t = _HTML_LINK.sub(lambda m: m.group(2) if _blocked(m.group(1)) else m.group(0), t)
    t = _MD_LINK.sub(lambda m: m.group(1) if _blocked(m.group(2)) else m.group(0), t)
    t = _BARE_URL.sub(lambda m: "" if _blocked(m.group(0)) else m.group(0), t)
    t = _HTML_TAG.sub("", t) if re.search(r"<(?:img|script|iframe|style)\b", t, re.I) else t
    t = _words(t)
    t = _SPACES.sub(" ", t)
    t = re.sub(r"\(\s*\)", "", t)
    t = re.sub(r" +([.,;:!?])", r"\1", t)
    return t.strip()


def has_trace(text: str) -> bool:
    return bool(TRACE_RE.search(text or ""))


def needs_support(url: str | None) -> bool:
    """An external sign-in step whose URL goes through a hub-core service cannot be completed from the portal."""
    return bool(url) and _blocked(url, SUPPORT_HOSTS)


def _fill(text: str, ph: dict[str, str]) -> str:
    """Put sanitised placeholder values in; unknown placeholders are left out."""
    def rep(m: re.Match[str]) -> str:
        return ph.get(m.group(1), "")
    return re.sub(r"\{([A-Za-z0-9_]+)\}", rep, text)


def clean_placeholders(ph: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (ph or {}).items():
        if not isinstance(k, str):
            continue
        s = sanitize(v if isinstance(v, str) else ("" if v is None else str(v)))
        out[k] = s[:400]
    return out


def flow_texts(tr: dict[str, str], domain: str, res: dict[str, Any], overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Texts for one flow result.
    tr   = the hub core's flat config translations for `domain` ("component.<domain>.config.step.<id>.title", ...)
    res  = the raw flow result (type, step_id, data_schema field names, errors, reason, description_placeholders, menu_options)
    Returns {title, description, fields: {key: {label, help}}, sections, errors: {key: text}, abort, menu, progress}, all sanitised."""
    base = "component.%s.config." % domain
    # placeholders go in raw and the whole text is sanitised once, so "[guide]({docs_url})" is judged as a whole link
    ph = {k: ("" if v is None else str(v))[:400] for k, v in (res.get("description_placeholders") or {}).items() if isinstance(k, str)}
    ph.setdefault("name", "")
    g = lambda key: tr.get(base + key)
    s = lambda v: sanitize(_fill(v, ph)) if v else ""
    typ = str(res.get("type") or "")
    sid = res.get("step_id") or ""
    st = "step.%s." % sid
    out: dict[str, Any] = {"title": "", "description": "", "fields": {}, "sections": {}, "errors": {}, "abort": "", "menu": {}, "progress": ""}
    out["title"] = s(g(st + "title")) or s(g("flow_title"))
    out["description"] = s(g(st + "description"))
    for key in res.get("fields") or ():
        out["fields"][key] = {"label": s(g(st + "data." + key)) or _humanize(key), "help": s(g(st + "data_description." + key))}
    for sec, keys in (res.get("sections") or {}).items():
        sp = st + "sections.%s." % sec
        out["sections"][sec] = {"label": s(g(sp + "name")) or _humanize(sec), "help": s(g(sp + "description")),
                                "fields": {k: {"label": s(g(sp + "data." + k)) or _humanize(k), "help": s(g(sp + "data_description." + k))}
                                           for k in keys}}
    for fld, key in (res.get("errors") or {}).items():
        if isinstance(key, str):
            out["errors"][fld] = s(g("error." + key)) or "Something went wrong. Check the details and try again."
    if typ == "abort":
        r = res.get("reason") or ""
        out["abort"] = s(g("abort." + r)) or _humanize(r) or "Setup stopped."
    if typ == "menu":
        opts = res.get("menu_options") or []
        keys = list(opts.keys()) if isinstance(opts, dict) else list(opts)
        for o in keys:
            out["menu"][o] = s(g(st + "menu_options." + o)) or (sanitize(opts[o]) if isinstance(opts, dict) else "") or _humanize(o)
    if typ == "progress":
        out["progress"] = s(g("progress." + str(res.get("progress_action") or ""))) or "Working…"
    if typ == "create_entry":
        out["description"] = s(g("create_entry." + str(res.get("reason") or "default"))) or ""
    ov = (overrides or {}).get(domain, {}).get(sid) if overrides else None
    if ov:
        for k in ("title", "description"):
            if ov.get(k):
                out[k] = s(ov[k])
    return out


def _humanize(key: str) -> str:
    k = re.sub(r"[_\-.]+", " ", str(key or "")).strip()
    return sanitize(k[:1].upper() + k[1:]) if k else ""


def schema_keys(fields: list[dict[str, Any]] | None) -> tuple[list[str], dict[str, list[str]]]:
    """Field names and section field names from a serialised data_schema."""
    top: list[str] = []
    secs: dict[str, list[str]] = {}
    for f in fields or ():
        if not isinstance(f, dict) or not isinstance(f.get("name"), str):
            continue
        if f.get("type") == "expandable" and isinstance(f.get("schema"), list):
            secs[f["name"]] = [x["name"] for x in f["schema"] if isinstance(x, dict) and isinstance(x.get("name"), str)]
        else:
            top.append(f["name"])
    return top, secs
