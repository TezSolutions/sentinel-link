"""Tez rule templates (HA blueprints in namespace `sentinel`) for the portal (TEZ-670 plan rev 1, 3.2 and 4.4).
Pure Python, unit-tested.

- Only `sentinel/` templates are ever listed; HA's default blueprints (`homeassistant/`) are filtered (D-P3-4 a).
- A template's inputs become form fields (`form`); client inputs are checked against the template's own selectors
  (`clean_inputs`), so a rule made from a template holds plain values only, never templates.
- `substitute` is HA's blueprint substitution for our own files, so "detach" (template rule -> normal rule) is
  computed and tested here; the result must fit the model, else detach is refused.
"""
from __future__ import annotations

import copy
import os
import re
import sys
from typing import Any

if __package__:
    from . import automation_model as am
else:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import automation_model as am  # type: ignore[no-redef]

NAMESPACE = "sentinel"
_ID = re.compile(r"^[a-z0-9_]{1,40}$")
_EID = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")
_HMS = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)(:([0-5]\d))?$")


class Invalid(ValueError):
    def __init__(self, key: str, **args: Any) -> None:
        super().__init__(key)
        self.key, self.info = key, args


class Input:
    """A `!input name` placeholder in a template body."""

    def __init__(self, name: str) -> None:
        self.name = name

    def __eq__(self, other: Any) -> bool:
        return isinstance(other, Input) and other.name == self.name

    def __repr__(self) -> str:
        return f"Input({self.name!r})"


def _loader():
    import yaml

    class L(yaml.SafeLoader):
        pass
    L.add_constructor("!input", lambda ld, node: Input(ld.construct_scalar(node)))
    return L


def load_text(text: str) -> dict[str, Any]:
    import yaml
    d = yaml.load(text, Loader=_loader())  # noqa: S506 - SafeLoader subclass, one extra tag
    if not isinstance(d, dict) or not isinstance(d.get("blueprint"), dict):
        raise Invalid("not_a_template")
    return d


def valid_id(v: Any) -> bool:
    return isinstance(v, str) and bool(_ID.match(v))


def path_of(tid: str) -> str:
    return f"{NAMESPACE}/{tid}.yaml"


def id_of_path(path: Any) -> str | None:
    if isinstance(path, str) and path.startswith(NAMESPACE + "/") and path.endswith(".yaml"):
        tid = path[len(NAMESPACE) + 1:-5]
        return tid if valid_id(tid) else None
    return None


def load_dir(d: str) -> dict[str, dict[str, Any]]:
    """`<dir>/*.yaml` -> {template id: parsed template}. Broken files are skipped."""
    out: dict[str, dict[str, Any]] = {}
    if not os.path.isdir(d):
        return out
    for f in sorted(os.listdir(d)):
        tid = f[:-5] if f.endswith(".yaml") else None
        if not tid or not valid_id(tid):
            continue
        try:
            with open(os.path.join(d, f), encoding="utf-8") as fh:
                bp = load_text(fh.read())
        except Exception:  # noqa: BLE001
            continue
        if bp["blueprint"].get("domain") == "automation":
            out[tid] = bp
    return out


# ---------------------------------------------------------------- form fields

def _field(key: str, spec: dict[str, Any]) -> dict[str, Any]:
    sel = spec.get("selector") or {}
    kind = next(iter(sel), None) if isinstance(sel, dict) and len(sel) == 1 else None
    opts = sel.get(kind) or {} if kind else {}
    f: dict[str, Any] = {"key": key, "name": str(spec.get("name", key)), "description": str(spec.get("description", "")),
                         "required": "default" not in spec}
    if "default" in spec:
        f["default"] = spec["default"]
    if kind == "entity":
        flt = opts.get("filter") or []
        flt = flt if isinstance(flt, list) else [flt]
        f.update(type="entity", domains=sorted({x.get("domain") for x in flt if x.get("domain")}),
                 device_classes=sorted({c for x in flt for c in (x.get("device_class") or [])}))
    elif kind == "number":
        f.update(type="number", min=opts.get("min"), max=opts.get("max"), step=opts.get("step", 1))
    elif kind in ("boolean", "time", "text"):
        f["type"] = kind
    else:
        f["type"] = "unsupported"
    return f


def form(bp: dict[str, Any]) -> list[dict[str, Any]]:
    inputs = bp["blueprint"].get("input") or {}
    return [_field(k, v if isinstance(v, dict) else {}) for k, v in inputs.items()]


def info(tid: str, bp: dict[str, Any]) -> dict[str, Any]:
    b = bp["blueprint"]
    return {"id": tid, "name": str(b.get("name", tid)), "description": str(b.get("description", "")),
            "fields": form(bp), "usable": all(f["type"] != "unsupported" for f in form(bp))}


def clean_inputs(bp: dict[str, Any], raw: Any, *, entity_ok=None) -> dict[str, Any]:
    """Client inputs -> plain values for `use_blueprint.input`. `entity_ok(eid, field)` checks domain/class on the
    node (the WS layer passes one that looks at the entity registry)."""
    if not isinstance(raw, dict):
        raise Invalid("bad_inputs")
    fields = {f["key"]: f for f in form(bp)}
    if set(raw) - set(fields):
        raise Invalid("bad_inputs", extra=sorted(set(raw) - set(fields)))
    out: dict[str, Any] = {}
    for k, f in fields.items():
        if k not in raw:
            if f["required"]:
                raise Invalid("input_required", field=k)
            continue
        v = raw[k]
        t = f["type"]
        if t == "entity":
            if not isinstance(v, str) or not _EID.match(v) or (f["domains"] and v.split(".")[0] not in f["domains"]):
                raise Invalid("input_entity", field=k)
            if entity_ok is not None and not entity_ok(v, f):
                raise Invalid("input_entity", field=k)
        elif t == "number":
            if isinstance(v, bool) or not isinstance(v, (int, float)) \
                    or (f["min"] is not None and v < f["min"]) or (f["max"] is not None and v > f["max"]):
                raise Invalid("input_number", field=k)
        elif t == "boolean":
            if not isinstance(v, bool):
                raise Invalid("input_boolean", field=k)
        elif t == "time":
            if not isinstance(v, str) or not _HMS.match(v):
                raise Invalid("input_time", field=k)
            v = v if v.count(":") == 2 else v + ":00"
        elif t == "text":
            if not isinstance(v, str) or not v.strip() or len(v) > am.TEXT_MAX or am._JINJA.search(v):
                raise Invalid("input_text", field=k)
        else:
            raise Invalid("input_unsupported", field=k)
        out[k] = v
    return out


def rule_config(rule_id: str, name: str, tid: str, inputs: dict[str, Any]) -> dict[str, Any]:
    return {"id": rule_id, "alias": name, "description": "",
            "use_blueprint": {"path": path_of(tid), "input": dict(inputs)}}


def template_of(cfg: Any) -> dict[str, Any] | None:
    """A rule made from a Tez template -> {id, inputs}; None otherwise."""
    if not isinstance(cfg, dict) or not isinstance(cfg.get("use_blueprint"), dict):
        return None
    tid = id_of_path(cfg["use_blueprint"].get("path"))
    if tid is None:
        return None
    inp = cfg["use_blueprint"].get("input") or {}
    return {"id": tid, "inputs": dict(inp) if isinstance(inp, dict) else {}}


def substitute(bp: dict[str, Any], inputs: dict[str, Any]) -> dict[str, Any]:
    """Template body with every `!input` replaced (defaults filled), as HA does."""
    vals = {f["key"]: f["default"] for f in form(bp) if "default" in f}
    vals.update(inputs)

    def sub(x: Any) -> Any:
        if isinstance(x, Input):
            if x.name not in vals:
                raise Invalid("input_required", field=x.name)
            return copy.deepcopy(vals[x.name])
        if isinstance(x, dict):
            return {k: sub(v) for k, v in x.items()}
        if isinstance(x, list):
            return [sub(v) for v in x]
        return x
    return sub({k: v for k, v in bp.items() if k != "blueprint"})


def detach(cfg: dict[str, Any], bp: dict[str, Any], device_cmds: dict[str, dict[str, tuple]]) -> dict[str, Any]:
    """Template rule -> model (same id, same name). Raises am.NoFit when the result is not a model rule."""
    t = template_of(cfg)
    if t is None:
        raise am.NoFit("not_template")
    body = substitute(bp, t["inputs"])
    body.update(id=cfg["id"], alias=cfg.get("alias", cfg["id"]))
    if cfg.get("description"):
        body["description"] = cfg["description"]
    return am.model_from(body, device_cmds, "automation")
