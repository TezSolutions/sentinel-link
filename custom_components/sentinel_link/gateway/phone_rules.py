"""What a phone may send to its own webhook on the gateway (TEZ-1071).

HA's mobile_app webhook carries far more than the Home Sentinel app uses: service calls, templates, the assistant, cameras.
HA runs them with no look at the household role, so a child's phone could read and switch the whole house. The gateway
hands on only what the app sends, for every role, and refuses the rest, also types HA adds later.

A button on an alert is an HA event that can start an automation, and the phone writes that event itself. So the gateway
remembers the buttons of the alerts it really sent to each phone and accepts only those, for a day and until the hub withdraws
or replaces the alert. It keeps digests, not the text.
"""
from __future__ import annotations

import hashlib
import json
import time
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
BUTTON_SECS = 24 * 3600     # a button works this long after its alert was sent
MAX_DEPTH = 50              # nested objects and lists in one message
CLEAR = "clear_notification"     # the hub's message that withdraws the alerts with a tag
MAX_NAME = 100              # a phone's name; every other phone's name is compared with it
MAX_HELD = 50               # names, and ids, remembered per person

#: The app's sensors (its SensorCatalog): (type, unique id) -> what the hub registers, and which values are right.
_NETWORKS = ("wifi", "cellular", "ethernet", "none")
_BATTERY = ("charging", "discharging", "full", "not_charging", "unknown")
SENSORS: dict[tuple[str, str], tuple[dict[str, str], Callable[[Any], bool]]] = {
    ("sensor", "battery_level"): ({"name": "Battery level", "device_class": "battery", "unit_of_measurement": "%", "state_class": "measurement"},
                                  lambda v: type(v) is int and 0 <= v <= 100),
    ("sensor", "battery_state"): ({"name": "Battery state"}, lambda v: v in _BATTERY),
    ("binary_sensor", "charging"): ({"name": "Charging", "device_class": "battery_charging"}, lambda v: isinstance(v, bool)),
    ("sensor", "network_type"): ({"name": "Network type", "entity_category": "diagnostic"}, lambda v: v in _NETWORKS),
    ("sensor", "app_version"): ({"name": "App version", "entity_category": "diagnostic"}, lambda v: isinstance(v, str) and len(v) <= MAX_CUT),
}


def shallow(v: Any, left: int = MAX_DEPTH) -> bool:
    """False when a message is nested deeper than any real one: writing it again could run out of stack."""
    if not isinstance(v, (dict, list)):
        return True
    return left > 0 and all(shallow(x, left - 1) for x in (v.values() if isinstance(v, dict) else v))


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


def remember(sent: list[dict[str, Any]], alert: Any, now: float | None = None) -> bool:
    """Take in one alert that goes to a phone: {"t": sent at, "tag": digest or None, "b": its buttons}, newest last. An alert
    with the same tag replaces the earlier one, also when it has no buttons, and ``clear_notification`` withdraws it: the
    earlier buttons go. The same alert on both channels counts once. Returns whether the list changed."""
    now = time.time() if now is None else now
    buttons = alert_buttons(alert)
    data = alert.get("data") if isinstance(alert, dict) else None
    tag = _cut(data.get("tag")) if isinstance(data, dict) else None
    mark = hashlib.sha256(tag.encode("utf-8", "replace")).hexdigest()[:32] if tag is not None else None
    if isinstance(alert, dict) and alert.get("message") == CLEAR:
        buttons = []
    kept = [a for a in sent if now - a["t"] < BUTTON_SECS and not (a["tag"] == mark if mark else buttons and a["b"] == buttons)]
    if buttons:
        kept.append({"t": int(now), "tag": mark, "b": buttons})
    kept = kept[-MAX_ALERTS:]
    changed = kept != sent
    sent[:] = kept
    return changed


def button_event(ev: Any, sent: list[dict[str, Any]], now: float | None = None) -> dict[str, Any] | None:
    """The event for a button press, or None when no alert sent to this phone had that button. Only the fields that were
    compared go on, plus a typed answer for a button that asks for one."""
    if not isinstance(ev, dict) or not isinstance(ev.get("action"), str) or not isinstance(ev.get("message", ""), str):
        return None
    tag, title, extra, reply = (ev.get(k) for k in ("tag", "title", "action_data", "reply_text"))
    if not all(v is None or isinstance(v, t) for v, t in ((tag, str), (title, str), (extra, dict), (reply, str))):
        return None
    now = time.time() if now is None else now
    known = {d for a in sent if now - a["t"] < BUTTON_SECS for d in a["b"]}
    takes_reply = _digest(ev["action"], tag, ev.get("message", ""), title, extra, True) in known
    if not takes_reply and (reply is not None or _digest(ev["action"], tag, ev.get("message", ""), title, extra, False) not in known):
        return None
    out = {"action": ev["action"], "tag": tag, "message": ev.get("message", ""), "title": title, "action_data": extra,
           "reply_text": reply[:MAX_REPLY] if reply else None}
    return {k: v for k, v in out.items() if v is not None}


def _sensor(s: Any, register: bool) -> dict[str, Any] | None:
    """One sensor message with only its known fields, or None when the app has no such sensor. A value that can't be right
    becomes "no value": refusing it would stop the phone's other sensors too."""
    key = (s.get("type"), s.get("unique_id")) if isinstance(s, dict) else (None, None)
    if not all(isinstance(k, str) for k in key) or key not in SENSORS:
        return None
    fixed, right = SENSORS[key]
    state = s.get("state")
    return {"type": key[0], "unique_id": key[1], "state": state if isinstance(state, (str, int, bool)) and right(state) else None,
            **(fixed if register else {})}


def sensors(typ: str, data: Any) -> Any:
    """The data of register_sensor (one) or update_sensor_states (a list), written again; None when a sensor is not the app's."""
    if typ == "register_sensor":
        return _sensor(data, True)
    if not isinstance(data, list) or len(data) > MAX_CUT:
        return None
    out = [_sensor(s, False) for s in data]
    return None if None in out else out


def check(typ: Any, data: Any, role: str, sent: list[dict[str, Any]]) -> tuple[Any, str | None]:
    """(data to hand on, None) or (None, why it is refused)."""
    if not isinstance(typ, str) or typ not in TYPES:
        return None, "type"
    if typ == "update_location" and role not in LOCATION_ROLES:
        return None, "location_role"
    if typ in ("register_sensor", "update_sensor_states"):
        out = sensors(typ, data)
        return out, None if out is not None else "sensor"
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


def as_text(v: Any) -> Any:
    """A name or id as the hub reads it (its cv.string): numbers and booleans become text. It refuses None, lists and objects."""
    return str(v) if isinstance(v, (bool, int, float)) else v


def free_name(name: str, taken: set[str], service: Callable[[str], str]) -> str:
    """`name`, or `name (2)` and so on when another phone has it. The hub names a phone's alert service after the phone
    (`service`), and of two phones with one service only the last gets the alerts of both: also the buttons on them. A name
    that leaves nothing for the service (empty, or only emoji) gets a word. A longer one than MAX_NAME is cut."""
    name = name[:MAX_NAME]
    if service(name) == service(""):
        name = f"{name.strip()} Phone".strip()
    out, n = name, 2
    while service(out) in taken:
        out, n = f"{name} ({n})", n + 1
    return out


def id_key(device_id: Any) -> str:
    """A phone's device id as it is remembered: a digest, because the phone chooses the id and its length."""
    return hashlib.sha256(str(device_id).encode("utf-8", "replace")).hexdigest()[:32]


def hold(held: dict[str, str], key: str, user_id: str) -> bool:
    """Remember that a phone of this person has `key`, an alert service or an id (TEZ-1102). It stays theirs when the phone
    gives it up, because an automation may still alert it: held_by_other() then keeps it from everybody else's phones. The
    first person keeps it. Only a person's own names push out their oldest. Returns whether there is something new."""
    if held.get(key, user_id) != user_id:
        return False
    new = held.pop(key, None) is None
    held[key] = user_id                 # newest last
    for k in [k for k, u in held.items() if u == user_id][:-MAX_HELD]:
        del held[k]
    return new


def held_by_other(held: dict[str, str], user_id: str) -> set[str]:
    return {k for k, u in held.items() if u != user_id}
