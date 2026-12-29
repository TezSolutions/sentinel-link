"""What a phone may send to its own webhook on the gateway (TEZ-1071).

HA's mobile_app webhook carries far more than the Home Sentinel app uses: service calls, templates, the assistant, cameras.
HA runs them with no look at the household role, so a child's phone could read and switch the whole house. The gateway
hands on only what the app sends, for every role, and refuses the rest, also types HA adds later.

A button on an alert is an HA event that can start an automation, and the phone writes that event itself. So the gateway
remembers the buttons of the alerts it really sent to each phone and accepts only those. It keeps digests, not the text.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Any

# Pure helpers import nothing from the package, so tests load this file on its own (like phones.py).
OWNER, ADULT, CHILD = "owner", "adult", "child"      # gateway/policy.py role names

#: Every message type the app sends (sentinel-z-mobile, MobileAppClient).
TYPES = frozenset({"get_config", "update_registration", "register_sensor", "update_sensor_states", "update_location", "fire_event"})
#: Home/away: the app never offers it to a guest (its Presence.mayEnable); support and agent have no phone.
LOCATION_ROLES = frozenset({OWNER, ADULT, CHILD})
ACTION_EVENT = "mobile_app_notification_action"      # a button on an alert
ACK_EVENT = "sentinel_push_ack"                      # answer to a push test
ACK_KEYS = ("probe", "rx_ms", "via")
MAX_ALERTS = 100        # alerts with buttons kept per phone; the app's inbox keeps its last 100 alerts of any kind
MAX_BUTTONS = 10        # per alert; the app shows three
MAX_CUT = 64            # the app cuts a button key and a tag to this
MAX_REPLY = 500


def _text(v: Any) -> str | None:
    """A JSON value as the app reads it: text, numbers and booleans as text, anything else is missing."""
    if isinstance(v, str):
        return v
    return json.dumps(v) if isinstance(v, (bool, int, float)) else None


def _label(v: Any) -> str | None:
    t = _text(v)
    return t if t is not None and t.strip() else None


def _cut(v: Any) -> str | None:
    """_label() cut as Kotlin's take(64) does it: in UTF-16 units."""
    t = _label(v)
    return t.encode("utf-16-le", "replace")[:MAX_CUT * 2].decode("utf-16-le", "ignore") if t is not None else None


def _digest(action: str, tag: str | None, message: str, title: str | None, action_data: Any, reply: bool) -> str:
    raw = json.dumps([action, tag, message, title, action_data if isinstance(action_data, dict) else None, reply], sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def alert_buttons(alert: Any) -> list[str]:
    """Digests of the buttons in one alert ({message, title, data} as it goes to the phone) that tell the hub something.
    A link button (``URI``) opens a page on the phone and sends no event."""
    data = alert.get("data") if isinstance(alert, dict) else None
    actions = data.get("actions") if isinstance(data, dict) else None
    out: list[str] = []
    for a in actions if isinstance(actions, list) else []:
        key = _cut(a.get("action")) if isinstance(a, dict) else None
        if key is None or key == "URI":
            continue
        reply = key == "REPLY" or (_text(a.get("behavior")) or "").lower() == "textinput"
        out.append(_digest(key, _cut(data.get("tag")), _text(alert.get("message")) or "", _label(alert.get("title")),
                           data.get("action_data"), reply))
    return out[:MAX_BUTTONS]


def remember(sent: list[list[str]], buttons: list[str]) -> None:
    """Add one alert to a phone's list, newest last. The same alert on both channels counts once."""
    if buttons in sent:
        sent.remove(buttons)
    sent.append(buttons)
    del sent[:-MAX_ALERTS]


def button_event(ev: Any, sent: list[list[str]]) -> dict[str, Any] | None:
    """The event for a button press, or None when no alert sent to this phone had that button. Only the fields that were
    compared go on, plus a typed answer for a button that asks for one."""
    if not isinstance(ev, dict) or not isinstance(ev.get("action"), str) or not isinstance(ev.get("message", ""), str):
        return None
    tag, title, extra, reply = (ev.get(k) for k in ("tag", "title", "action_data", "reply_text"))
    if not all(v is None or isinstance(v, t) for v, t in ((tag, str), (title, str), (extra, dict), (reply, str))):
        return None
    known = {d for a in sent for d in a}
    takes_reply = _digest(ev["action"], tag, ev.get("message", ""), title, extra, True) in known
    if not takes_reply and (reply is not None or _digest(ev["action"], tag, ev.get("message", ""), title, extra, False) not in known):
        return None
    out = {"action": ev["action"], "tag": tag, "message": ev.get("message", ""), "title": title, "action_data": extra,
           "reply_text": reply[:MAX_REPLY] if reply else None}
    return {k: v for k, v in out.items() if v is not None}


def check(typ: Any, data: Any, role: str, sent: list[list[str]]) -> tuple[Any, str | None]:
    """(data to hand on, None) or (None, why it is refused)."""
    if not isinstance(typ, str) or typ not in TYPES:
        return None, "type"
    if typ == "update_location" and role not in LOCATION_ROLES:
        return None, "location_role"
    if typ != "fire_event":
        return data, None
    event, body = (data.get("event_type"), data.get("event_data")) if isinstance(data, dict) else (None, None)
    if event == ACK_EVENT:
        body = body if isinstance(body, dict) else {}
        return {"event_type": event, "event_data": {k: body[k][:MAX_CUT] for k in ACK_KEYS if isinstance(body.get(k), str)}}, None
    if event != ACTION_EVENT:
        return None, "event"
    ok = button_event(body, sent)
    return ({"event_type": event, "event_data": ok}, None) if ok is not None else (None, "button")


def free_name(name: str, taken: set[str], slugify: Callable[[str], str]) -> str:
    """`name`, or `name (2)` and so on when another phone has it. The hub names a phone's alert service after the phone, and
    of two phones with one name only the last gets the alerts of both: also the buttons on them."""
    out, n = name, 2
    while slugify(out) in taken:
        out, n = f"{name} ({n})", n + 1
    return out
