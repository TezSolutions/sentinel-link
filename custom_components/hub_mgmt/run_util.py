"""Runs, not traces (TEZ-670 plan rev 1, 3.2 and 4.2). Pure Python, no HA imports, unit-tested.

HA's trace (`trace/list`, `trace/get`) is turned into a short list of runs and, for one run, steps keyed by the
model's block ids, so the portal's timeline lines up with the editor. Nothing raw leaves hub_mgmt: no variables,
no context ids, no config, no HA error text. Known errors become keys; any other error is `step_failed`.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any

# HA script_execution -> run result key (portal text at G5)
RESULT = {
    "finished": "ok", "failed_conditions": "skipped", "failed_single": "busy", "failed_max_runs": "busy",
    "error": "failed", "aborted": "stopped", "cancelled": "stopped", "stopped": "stopped",
}
_ERRORS = (   # (pattern on HA's error text, key); first match wins, the text itself is never returned
    (re.compile(r"(action|service) \S+ not found|unable to find (action|service)", re.I), "command_unknown"),
    (re.compile(r"unavailable|not available|entity .* not found|no entity", re.I), "device_unavailable"),
    (re.compile(r"time ?out|timed out", re.I), "timeout"),
    (re.compile(r"not supported|does not support|unsupported", re.I), "not_supported"),
    (re.compile(r"invalid|expected|out of range|must be", re.I), "bad_value"),
)
_SEG = re.compile(r"^\d+$")


def error_key(text: Any) -> str:
    t = str(text or "")
    for rx, key in _ERRORS:
        if rx.search(t):
            return key
    return "step_failed"


def block_id(path: str) -> str | None:
    """HA trace path -> model block id. None for a path the model has no block for.

    trigger/0 -> when.0; condition/1/conditions/0 -> only_if.1.children.0; action/2 (or sequence/2) -> then.2;
    action/2/if -> then.2; action/2/if/condition/0 -> then.2.if.0; action/2/then/1 -> then.2.then.1;
    action/2/else/0 -> then.2.else.0; action/3/repeat/sequence/0 -> then.3.do.0; action/3/repeat -> then.3.
    """
    p = [x for x in str(path or "").split("/") if x]
    if len(p) < 2 or not _SEG.match(p[1]):
        return None
    head = {"trigger": "when", "condition": "only_if", "action": "then", "sequence": "then"}.get(p[0])
    if head is None:
        return None
    out, rest = f"{head}.{p[1]}", p[2:]
    if head == "only_if":
        if rest[:1] == ["conditions"] and len(rest) >= 2 and _SEG.match(rest[1]):
            return f"{out}.children.{rest[1]}"
        return out if not rest else None
    if head == "when":
        return out if not rest else None
    if not rest:
        return out
    if rest == ["if"] or rest == ["repeat"]:
        return out
    if rest[0] == "if" and rest[1:2] == ["condition"] and len(rest) >= 3 and _SEG.match(rest[2]):
        if len(rest) == 3:
            return f"{out}.if.{rest[2]}"
        if rest[3:4] == ["conditions"] and len(rest) == 5:
            return f"{out}.if.{rest[2]}.children.{rest[4]}"
        return None
    if rest[0] in ("then", "else") and len(rest) == 2 and _SEG.match(rest[1]):
        return f"{out}.{rest[0]}.{rest[1]}"
    if rest[:2] == ["repeat", "sequence"] and len(rest) == 3 and _SEG.match(rest[2]):
        return f"{out}.do.{rest[2]}"
    return None


def _ts(v: Any) -> str | None:
    if isinstance(v, datetime):
        return v.isoformat()
    return v if isinstance(v, str) else None


def run_row(short: dict[str, Any], trig: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """One `trace/list` entry -> {run_id, started, finished, trigger, result}. None for a not-triggered trace.
    HA's own `trigger` text in the short dict is never used (`trig` comes from `trigger_of` on the full trace)."""
    if short.get("not_triggered"):
        return None
    state = short.get("state")
    res = RESULT.get(short.get("script_execution") or "", "running" if state == "running" else "other")
    if short.get("error") and res == "ok":
        res = "failed"
    return {"run_id": str(short.get("run_id", "")), "started": _ts((short.get("timestamp") or {}).get("start")),
            "finished": _ts((short.get("timestamp") or {}).get("finish")), "trigger": trig, "result": res}


def _find_block(model: dict[str, Any] | None, bid: str) -> dict[str, Any] | None:
    if not model:
        return None
    parts = bid.split(".")
    bl: Any = model.get(parts[0], [])
    blk = None
    i = 1
    while i < len(parts):
        try:
            blk = bl[int(parts[i])]
        except (ValueError, IndexError, TypeError):
            return None
        if i + 1 < len(parts):
            bl = blk.get(parts[i + 1])
            i += 2
        else:
            i += 1
    return blk


def steps(trace: dict[str, list[dict[str, Any]]], model: dict[str, Any] | None,
          changed: list[tuple[str, str]] | None = None) -> list[dict[str, Any]]:
    """`trace/get`'s trace (path -> [element]) -> [{path (block id), kind, key, args, state, at, changed, error_key?}].
    `changed` is [(iso time, display name)] from the logbook rows of this run's context; each name is put on the last
    action step that started at or before it."""
    out: list[dict[str, Any]] = []
    for path, elems in (trace or {}).items():
        bid = block_id(path)
        if bid is None or not isinstance(elems, list):
            continue
        head, _, tail = path.rpartition("/")
        if tail in ("if", "repeat") and head in trace:   # the same step again (its own check or loop): one row, not two (TEZ-674)
            continue
        for el in elems:
            if not isinstance(el, dict):
                continue
            blk = _find_block(model, bid)
            sec = bid.split(".")[0]
            kind = "only_if" if sec == "only_if" or ".if." in bid else sec
            res = el.get("result") if isinstance(el.get("result"), dict) else {}
            if el.get("error") is not None:
                state, ek = "fail", error_key(el["error"])
            elif kind == "only_if" and res.get("result") is False:
                state, ek = "skip", None
            elif res.get("enabled") is False:
                state, ek = "skip", None
            else:
                state, ek = "ok", None
            row = {"path": bid, "kind": kind, "key": blk.get("key") if blk else None,
                   "args": blk.get("args", {}) if blk else {}, "state": state, "at": _ts(el.get("timestamp")),
                   "changed": []}
            if ek:
                row["error_key"] = ek
            out.append(row)
    out.sort(key=lambda r: r["at"] or "")
    for at, name in changed or []:
        host = None
        for r in out:
            if r["kind"] == "then" and r["at"] and r["at"] <= at:
                host = r
        if host is not None and name not in host["changed"]:
            host["changed"].append(name)
    return out


def trigger_of(trace: dict[str, list[dict[str, Any]]], model: dict[str, Any] | None) -> dict[str, Any] | None:
    """Which When block fired: the first `trigger/<i>` path in the trace -> {key, args}."""
    for path in (trace or {}):
        bid = block_id(path)
        if bid and bid.startswith("when."):
            blk = _find_block(model, bid)
            return {"id": bid, "key": blk.get("key"), "args": blk.get("args", {})} if blk else {"id": bid, "key": None,
                                                                                                "args": {}}
    return None
