"""Pure helpers for P3 rule and routine storage (TEZ-670 plan rev 1, 3.2, 3.3 and 5). No hub-core imports, unit-tested.

- `clean_model`: a client model is validated by building it and parsing it back. The parser (`automation_model`) is the
  single place that knows what a block may hold, so a client cannot get anything into HA config that the parser would
  not accept from HA itself (templates, other services, extra keys).
- `rev`: hash of one item's stored HA config; a save with an old `rev` fails (plan 5, "changed somewhere else").
- `pre_p3_copy`: one-time copy of the three YAML files before the first P3 write (plan 5, safety on first write).
- `may_change`: who may change an item of a given class (plan 3.3).
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import sys
from typing import Any

if __package__:
    from . import automation_model as am
else:  # unit tests load the file on its own
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import automation_model as am  # type: ignore[no-redef]

KIND = {"A": "portal", "B": "model", "C": "template", "D": "advanced", "E": "builtin"}
PRE_P3_FILES = ("automations.yaml", "scripts.yaml", "scenes.yaml")
PRE_P3_MARK = ".hub_mgmt.pre-p3"
MAX_RULES = 200
MAX_ROUTINES = 200
_BAD_NAME = re.compile(r"[<>{}\\`]")
_SCRIPT_ID = re.compile(r"^[a-z0-9_]{1,60}$")


class Refused(Exception):
    """A request refused before anything is written. `key` is a stable error key (portal text at G5)."""

    def __init__(self, key: str, **args: Any) -> None:
        super().__init__(key)
        self.key, self.info = key, args


# ---------------------------------------------------------------- rev and safety copy

def rev(cfg: Any) -> str:
    """Stable hash of one item's stored config (key order does not matter)."""
    raw = json.dumps(cfg, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def pre_p3_copy(conf: str) -> list[str]:
    """Copy automations/scripts/scenes YAML to `*.pre-p3` once per node, before the first P3 write.
    A marker file makes it once-only, so a file that P3 itself creates later is never taken as the original."""
    mark = os.path.join(conf, PRE_P3_MARK)
    if os.path.exists(mark):
        return []
    done = []
    for f in PRE_P3_FILES:
        src, dst = os.path.join(conf, f), os.path.join(conf, f + ".pre-p3")
        if os.path.exists(src) and not os.path.exists(dst):
            shutil.copy2(src, dst)
            done.append(f)
    with open(mark, "w", encoding="utf-8") as fh:
        fh.write(",".join(done) + "\n")
    return done


# ---------------------------------------------------------------- client model

def clean_name(v: Any) -> str:
    if not isinstance(v, str):
        raise am.Invalid("name_required")
    n = " ".join(v.split())
    if not n:
        raise am.Invalid("name_required")
    if len(n) > am.NAME_MAX:
        raise am.Invalid("name_too_long", max=am.NAME_MAX)
    if _BAD_NAME.search(n):
        raise am.Invalid("name_chars")
    return n


def clean_model(raw: Any, device_cmds: dict[str, dict[str, tuple]], kind: str = "automation") -> dict[str, Any]:
    """Client model -> canonical model (block ids re-numbered). Raises am.Invalid(key)."""
    if not isinstance(raw, dict):
        raise am.Invalid("bad_model")
    if raw.get("v", am.MODEL_V) != am.MODEL_V:
        raise am.Invalid("model_version")
    m = copy.deepcopy(raw)
    m["name"] = clean_name(m.get("name"))
    m.setdefault("description", "")
    m.setdefault("mode", "single")
    for sec in ("when", "only_if", "then"):
        m.setdefault(sec, [])
        if not isinstance(m[sec], list):
            raise am.Invalid("bad_model")
    if kind == "automation":
        if not m["when"]:
            raise am.Invalid("no_trigger")
        m.pop("fields", None)
    elif m["when"] or m["only_if"]:
        raise am.Invalid("bad_model")
    if not m["then"]:
        raise am.Invalid("no_action")
    if am.count_blocks(m) > am.MAX_BLOCKS:
        raise am.Invalid("too_many_blocks", max=am.MAX_BLOCKS)
    try:
        cfg = am.build(m, "x", device_cmds, kind)
    except am.Invalid:
        raise
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        raise am.Invalid("bad_block") from None
    try:
        out = am.model_from(cfg, device_cmds, kind)
    except am.NoFit as e:
        raise am.Invalid("bad_block", reason=e.reason.split(":")[0]) from None
    out["name"] = m["name"]
    return out


def entity_refs(m: dict[str, Any]) -> list[str]:
    """Every entity id a model names (for the "is it on this node" check and the member scope)."""
    out: list[str] = []

    def walk(bl: list[dict[str, Any]]) -> None:
        for b in bl:
            a = b.get("args") or {}
            for k in ("entity_id", "place"):
                v = a.get(k)
                if isinstance(v, str) and "." in v and v not in out:
                    out.append(v)
            for br in ("children", "if", "then", "else", "do"):
                if isinstance(b.get(br), list):
                    walk(b[br])
    for sec in ("when", "only_if", "then"):
        walk(m.get(sec, []))
    return out


def device_refs(m: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    return [(b["args"]["device_id"], b["args"]["trigger"]) for b in m.get("when", []) if b["key"] == "device_event"]


def summary(m: dict[str, Any]) -> dict[str, Any]:
    """{key, args} only: the portal renders the words (G5). Top-level blocks, no children."""
    def top(bl: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{"key": b["key"], "args": b.get("args", {})} for b in bl[:4]]
    return {"key": "rule" if m.get("when") else "routine",
            "args": {"when": top(m.get("when", [])), "only_if": len(m.get("only_if", [])),
                     "then": top(m.get("then", [])), "more": max(0, len(m.get("then", [])) - 4)}}


# ---------------------------------------------------------------- who may change what (plan 3.3)

def may_see(cls: str, caps: set[str] | frozenset[str]) -> bool:
    return cls != "E" or "automate" in caps or "infra" in caps


def may_change(cls: str, model: dict[str, Any] | None, caps: set[str] | frozenset[str]) -> bool:
    """Edit or delete. E: Tez support only; C/D: `automate`; A/B: `scenes` for simple rules, else `automate`."""
    if cls == "E":
        return "infra" in caps
    if cls in ("C", "D") or model is None:
        return "automate" in caps
    if am.needs_automate(model):
        return "automate" in caps
    return "scenes" in caps or "automate" in caps


def may_operate(cls: str, caps: set[str] | frozenset[str]) -> bool:
    """Run now, on/off. Everyone with `scenes`, except Built-in (support only)."""
    return "infra" in caps if cls == "E" else ("scenes" in caps or "automate" in caps)


def new_script_id(name: str, taken: set[str]) -> str:
    base = re.sub(r"[^a-z0-9]+", "_", name.casefold()).strip("_")[:40] or "routine"
    base = "routine_" + base if not base.startswith("routine_") else base
    sid, n = base, 2
    while sid in taken:
        sid, n = f"{base}_{n}", n + 1
    return sid


def valid_script_id(v: Any) -> bool:
    return isinstance(v, str) and bool(_SCRIPT_ID.match(v))


# ---------------------------------------------------------------- block catalog for the editor (plan 3.2, automation_catalog)

# key -> (entity domains it applies to or None, member may use it (cap `scenes`))
CATALOG: dict[str, dict[str, tuple[tuple[str, ...] | None, bool]]] = {
    "when": {
        "time": (None, True), "sun": (None, True), "state": ("device", True), "numeric": ("sensor", False),
        "presence": (am.PRESENCE_DOMAINS, True), "device_event": ("button_device", False),
        "helper_changes": (am.HELPER_DOMAINS, True), "timer_finished": (("timer",), False),
        "schedule": (("schedule",), False), "every": (None, False), "hub_start": (None, False),
        "calendar": (("calendar",), False),
    },
    "only_if": {
        "time_window": (None, True), "days": (None, False), "sun_window": (None, False), "state_is": ("device", False),
        "numeric_is": ("sensor", False), "presence_is": (am.PRESENCE_DOMAINS, False),
        "helper_is": (am.HELPER_DOMAINS + ("schedule", "timer"), False), "all_of": (None, False), "any_of": (None, False), "not": (None, False),
    },
    "then": {
        "device": ("device", True), "scene": (("scene",), True), "routine": (("script",), False), "wait": (None, False),
        "wait_until": ("device", False), "if": (None, False), "repeat": (None, False), "notify": (None, False),
        "helper_set": (am.HELPER_DOMAINS, True), "timer": (("timer",), False), "rule_onoff": (("automation",), False),
        "stop": (None, False),
    },
}
_NO_DEVICE_CMD = ("scene", "script")


def catalog(device_cmds: dict[str, dict[str, tuple]], automate: bool) -> dict[str, Any]:
    """The blocks the caller may use, with what they apply to, plus device commands and their value fields.
    Members (no `automate`) get only today's simple blocks and on/off/open/close commands."""
    def blocks(sec: str) -> list[dict[str, Any]]:
        out = []
        for k, (applies, member) in CATALOG[sec].items():
            if automate or member:
                out.append({"key": k, "applies_to": list(applies) if isinstance(applies, tuple) else applies,
                            "member": member})
        return out
    cmds: dict[str, dict[str, Any]] = {}
    for dom, cm in device_cmds.items():
        if dom in _NO_DEVICE_CMD:
            continue
        for c, (_svc, fields) in cm.items():
            if not automate and (dom not in am.SIMPLE_ACTION_DOMAINS or c not in am.SIMPLE_COMMANDS):
                continue
            cmds.setdefault(dom, {})[c] = {f: {"type": t, "range": list(r) if r else None}
                                           for f, (t, r) in fields.items()} if automate else {}
    helper_cmds = {d: sorted(c) for d, c in am.HELPER_SET.items()
                   if automate or d == "input_boolean"}
    if not automate:
        helper_cmds["input_boolean"] = ["turn_off", "turn_on"]
    return {"v": am.MODEL_V, "when": blocks("when"), "only_if": blocks("only_if"), "then": blocks("then"),
            "device_commands": cmds, "helper_commands": helper_cmds, "modes": list(am.MODES) if automate else ["single"],
            "limits": {"blocks": am.MAX_BLOCKS, "repeat": am.MAX_REPEAT, "name": am.NAME_MAX, "text": am.TEXT_MAX}}


def enabled_of(state: str) -> bool | None:
    """Rule state -> on/off for the list. None: the hub has not loaded the rule (its state is then "unavailable"), so it cannot run."""
    return {"on": True, "off": False}.get(state)
