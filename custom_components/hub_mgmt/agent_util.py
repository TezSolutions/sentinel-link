"""Sentinel Agent fast path helpers (pure Python, no HA imports). TEZ-675 step 2, TEZ-672 plan rev 1 section 3.1.

HA's recogniser is used to recognise only (`DefaultAgent.async_debug_recognize`, the code behind the WS command
`conversation/agent/homeassistant/debug`). It never acts: HA's `conversation/process` would act with the HA user's rights
and HA's global exposure, which ignore household roles. The gateway turns the recognised intent into one of the agent
actions below, checks role ∩ agent ∩ Access per target, and only then calls the service through the Sentinel Link command
allowlist (`sentinel_link/api/commands.py`), the same one the portal and the third-party API use.

The LLM step (ECHO form, AI tier) produces the same {action, entity_ids, value} shape, so both paths share one checked
action route.
"""
from __future__ import annotations

from typing import Any

#: agent actions. "query" reads state; everything else writes.
ACTIONS = ("turn_on", "turn_off", "toggle", "set_brightness", "set_temperature", "set_percentage", "set_position",
           "open", "close", "lock", "unlock", "pause", "resume", "set_volume", "query")
WRITE_ACTIONS = frozenset(ACTIONS) - {"query"}
MAX_TARGETS = 12           # "turn off all the lights" in a big home, never "everything"

#: HA built-in intent -> agent action. Anything else is "no match" for the fast path.
INTENT_ACTION = {
    "HassTurnOn": "turn_on", "HassTurnOff": "turn_off", "HassToggle": "toggle",
    "HassLightSet": "set_brightness", "HassClimateSetTemperature": "set_temperature",
    "HassFanSetSpeed": "set_percentage", "HassSetPosition": "set_position",
    "HassMediaPause": "pause", "HassMediaUnpause": "resume", "HassSetVolume": "set_volume",
    "HassGetState": "query", "HassClimateGetTemperature": "query",
}
#: slot carrying the value for an action (HA slot names)
VALUE_SLOT = {"set_brightness": "brightness", "set_temperature": "temperature", "set_percentage": "percentage",
              "set_position": "position", "set_volume": "volume_level"}
VALUE_RANGE = {"set_brightness": (0, 100), "set_temperature": (5, 35), "set_percentage": (0, 100),
               "set_position": (0, 100), "set_volume": (0, 100)}

# (action, domain) -> (command in sentinel_link/api/commands.py, data builder). HA's own turn_on/turn_off intent
# handlers map lock and cover the same way (turn on = lock / open).
def _V(key: str):
    return lambda v: {key: v}


COMMAND_MAP: dict[tuple[str, str], tuple[str, Any]] = {
    **{("turn_on", d): ("turn_on", None) for d in ("light", "switch", "fan", "media_player", "climate", "scene")},
    **{("turn_off", d): ("turn_off", None) for d in ("light", "switch", "fan", "media_player", "climate")},
    **{("toggle", d): ("toggle", None) for d in ("light", "switch")},
    ("turn_on", "cover"): ("open_cover", None), ("turn_off", "cover"): ("close_cover", None),
    ("open", "cover"): ("open_cover", None), ("close", "cover"): ("close_cover", None),
    ("turn_on", "lock"): ("lock", None), ("turn_off", "lock"): ("unlock", None),
    ("lock", "lock"): ("lock", None), ("unlock", "lock"): ("unlock", None),
    ("set_brightness", "light"): ("turn_on", _V("brightness_pct")),
    ("set_temperature", "climate"): ("set_temperature", _V("temperature")),
    ("set_percentage", "fan"): ("set_percentage", _V("percentage")),
    ("set_position", "cover"): ("set_cover_position", _V("position")),
    ("pause", "media_player"): ("media_pause", None), ("resume", "media_player"): ("media_play", None),
    ("set_volume", "media_player"): ("volume_set", lambda v: {"volume_level": round(v / 100, 2)}),
}


#: Domains the local model's entity list may hold: what an action maps to, plus sensors for questions.
#: Short-lived entities (geo_location feeds, device trackers, update, weather, zones) stay out: each one that comes or
#: goes changes the model's system prompt, and every change costs a cold read of minutes on an N150 (TEZ-675 live run).
FORM_DOMAINS = frozenset(d for _, d in COMMAND_MAP) | {"sensor", "binary_sensor"}


def form_entity(entity_id: Any) -> bool:
    """True if this entity belongs in the local model's entity list."""
    if not isinstance(entity_id, str) or "." not in entity_id:
        return False
    domain, obj = entity_id.split(".", 1)
    return bool(obj) and domain in FORM_DOMAINS

class ActionError(ValueError):
    """Bad action request. `code` is a short machine word; the message is safe to show."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def parse_debug(result: Any) -> dict[str, Any]:
    """One entry of HA's debug-recognise result -> {match, action, value, entity_ids} or {match: False, why}.

    Sentence triggers (user automations) are never run by the agent: "trigger" is a no-match for the fast path.
    Only targets HA marks `matched` count; HA lists the near-misses too."""
    if not isinstance(result, dict) or not result.get("match"):
        return {"match": False, "why": "no_match"}
    if result.get("source") == "trigger":
        return {"match": False, "why": "trigger"}
    name = (result.get("intent") or {}).get("name")
    action = INTENT_ACTION.get(name)
    if action is None:
        return {"match": False, "why": "intent_not_supported"}
    targets = result.get("targets") or {}
    # For a question ("is the back door locked?") HA lists every entity the name/area/domain matched and marks
    # `matched` only for those already in the asked state. A "no" answer is still an answer: read them all.
    ids = sorted(e for e, t in targets.items()
                 if isinstance(e, str) and isinstance(t, dict) and (t.get("matched") or action == "query"))
    if not ids:
        return {"match": False, "why": "no_target"}
    value = None
    if action in VALUE_SLOT:
        raw = (result.get("slots") or {}).get(VALUE_SLOT[action])
        try:
            value = float(raw)
        except (TypeError, ValueError):
            return {"match": False, "why": "no_value"}
        if action == "set_volume" and value <= 1:
            value *= 100                         # HA reports volume_level 0..1 in some sentence sets
    return {"match": True, "intent": name, "action": action, "value": value, "entity_ids": ids}


def check_action(action: Any, entity_ids: Any, value: Any) -> tuple[str, list[str], float | None]:
    """Validate one agent action request (fast path, ECHO form or a card tap). Raises ActionError."""
    if action not in ACTIONS:
        raise ActionError("bad_action", "unknown action")
    if not isinstance(entity_ids, list) or not 1 <= len(entity_ids) <= MAX_TARGETS:
        raise ActionError("bad_target", f"give 1 to {MAX_TARGETS} devices")
    if not all(isinstance(e, str) and "." in e and len(e) <= 255 for e in entity_ids) or len(set(entity_ids)) != len(entity_ids):
        raise ActionError("bad_target", "device list is not valid")
    if action in VALUE_SLOT:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ActionError("bad_value", "a number is needed")
        lo, hi = VALUE_RANGE[action]
        if not lo <= value <= hi:
            raise ActionError("bad_value", f"the value must be from {lo} to {hi}")
        value = float(value)
    elif value is not None:
        raise ActionError("bad_value", "this action takes no value")
    return action, list(entity_ids), value


def command_for(action: str, entity_id: str, value: float | None) -> tuple[str, str, dict[str, Any] | None]:
    """(domain, allowlist command, data) for one target, or ActionError if the action does not apply to its domain."""
    domain = entity_id.split(".", 1)[0]
    hit = COMMAND_MAP.get((action, domain))
    if hit is None:
        raise ActionError("not_supported", "that action does not apply to this device")
    cmd, build = hit
    data = None
    if build is not None:
        v = int(value) if action != "set_temperature" else value
        data = build(v)
    return domain, cmd, data
