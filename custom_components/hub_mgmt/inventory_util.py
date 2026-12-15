"""Read-only migration inventory (TEZ-670 plan rev 1, section 5, step 1). Pure Python, no HA imports.

Classifies every item in automations.yaml, scripts.yaml, scenes.yaml, the YAML-defined helpers and the helper storage.
Nothing is written. `inventory()` works on already-loaded data (used by the `automation_inventory` command);
`python3 inventory_util.py <config dir> [--ids]` reads a config directory (used for the P3-0 lab VM run).

The report holds counts and reason keys only. Item ids are included only with `ids=True` (lab VM / support), never
names, so a fleet run's report needs no further redaction.
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter
from typing import Any, Callable

if __package__:
    from . import automation_model as am
    from . import scene_util as su
else:  # CLI: run as a plain file next to its siblings
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import automation_model as am  # type: ignore[no-redef]
    import scene_util as su  # type: ignore[no-redef]

HELPER_TYPES = ("input_boolean", "input_number", "input_select", "input_text", "input_datetime", "input_button",
                "counter", "timer", "schedule")
# config-entry helpers: out of P3 (D-P3-5); counted so the report shows what is not covered
ENTRY_HELPERS = ("template", "group", "threshold", "utility_meter", "derivative", "min_max", "integration",
                 "statistics", "history_stats", "tod", "trend", "filter", "random", "mold_indicator", "switch_as_x",
                 "generic_thermostat", "generic_hygrostat")


def _scene_class(cfg: Any, builtin: frozenset[str]) -> tuple[str, str]:
    if not isinstance(cfg, dict):
        return "D", "shape"
    sid = str(cfg.get("id", ""))
    if sid in builtin:
        return "E", "builtin"
    if sid.startswith(su.PREFIX):
        return "A", "portal"
    try:
        su.clean_scene_entities(cfg.get("entities"))
    except su.Invalid:
        return "D", "not_adoptable"
    return "B", "adoptable"


def _summ(rows: list[tuple[str, str, str]], ids: bool) -> dict[str, Any]:
    out: dict[str, Any] = {"total": len(rows), "classes": dict(sorted(Counter(c for _, c, _ in rows).items())),
                           "reasons": dict(sorted(Counter(f"{c}:{r}" for _, c, r in rows).items()))}
    if ids:
        out["items"] = [{"id": i, "class": c, "reason": r} for i, c, r in rows]
    return out


def inventory(*, automations: Any, scripts: Any, scenes: Any, yaml_helpers: dict[str, Any],
              helper_storage: dict[str, int], entry_domains: list[str], builtin_ids: frozenset[str],
              device_cmds: dict[str, dict[str, tuple]],
              portal_spec_from: Callable[[dict[str, Any]], dict[str, Any] | None] | None = su.rule_spec_from,
              ids: bool = False) -> dict[str, Any]:
    rows_a = []
    for i, cfg in enumerate(automations if isinstance(automations, list) else []):
        iid = str(cfg.get("id", f"#{i}")) if isinstance(cfg, dict) else f"#{i}"
        c, r = am.classify(cfg, kind="automation", builtin_ids=builtin_ids, device_cmds=device_cmds,
                           portal_spec_from=portal_spec_from)
        rows_a.append((iid, c, r))
    rows_s = []
    for sid, cfg in (scripts.items() if isinstance(scripts, dict) else []):
        c, r = am.classify(dict(cfg, id=sid) if isinstance(cfg, dict) else cfg, kind="script",
                           builtin_ids=builtin_ids, device_cmds=device_cmds)
        rows_s.append((str(sid), c, r))
    rows_sc = []
    for i, cfg in enumerate(scenes if isinstance(scenes, list) else []):
        iid = str(cfg.get("id", f"#{i}")) if isinstance(cfg, dict) else f"#{i}"
        rows_sc.append((iid, *_scene_class(cfg, builtin_ids)))
    autos = _summ(rows_a, ids)
    cls = autos["classes"]
    editable = cls.get("A", 0) + cls.get("B", 0) + autos["reasons"].get("C:tez_template", 0)
    support = autos["total"] - cls.get("E", 0) - editable
    return {
        "schema": 1,
        "automations": autos,
        "scripts": _summ(rows_s, ids),
        "scenes": _summ(rows_sc, ids),
        "helpers": {
            "storage": {t: helper_storage.get(t, 0) for t in HELPER_TYPES},
            "yaml": {t: (len(v) if isinstance(v, dict) else 1) for t, v in sorted(yaml_helpers.items())
                     if t in HELPER_TYPES and v},
            "config_entry": dict(sorted(Counter(d for d in entry_domains if d in ENTRY_HELPERS).items())),
        },
        # plan 5 "Report to the owner": built-in rules are not counted
        "owner_line": {"rules": autos["total"] - cls.get("E", 0), "editable": editable, "support_only": support},
    }


# ------------------------------------------------------------------ CLI (read-only)

def _yaml_loader():
    import yaml

    class L(yaml.SafeLoader):
        pass

    def tag(loader, suffix, node):  # !include, !secret, !env_var, ...: never followed, never resolved
        return {"__tag__": suffix}
    L.add_multi_constructor("!", tag)
    return yaml, L


def _read_yaml(path: str) -> Any:
    yaml, L = _yaml_loader()
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        return yaml.load(f, Loader=L)  # noqa: S506 (SafeLoader subclass)


def _read_json(path: str) -> Any:
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_device_cmds() -> dict[str, dict[str, tuple]]:
    import importlib.util
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.path.join(here, "..", "sentinel_link", "api", "commands.py"), os.path.join(here, "commands.py")):
        if os.path.isfile(p):
            spec = importlib.util.spec_from_file_location("inv_link_commands", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod.COMMANDS
    raise SystemExit("sentinel_link/api/commands.py not found")


def load_builtin(here: str | None = None) -> frozenset[str]:
    d = _read_json(os.path.join(here or os.path.dirname(os.path.abspath(__file__)), "builtin.json")) or {}
    return frozenset(d.get("automations", []) + d.get("scripts", []) + d.get("scenes", []))


def inventory_dir(conf: str, ids: bool = False, device_cmds: dict[str, dict[str, tuple]] | None = None
                  ) -> dict[str, Any]:
    cfg = _read_yaml(os.path.join(conf, "configuration.yaml")) or {}
    yaml_helpers = {t: cfg.get(t) for t in HELPER_TYPES if isinstance(cfg, dict) and cfg.get(t)}
    storage = {}
    for t in HELPER_TYPES:
        d = _read_json(os.path.join(conf, ".storage", t)) or {}
        storage[t] = len(((d.get("data") or {}).get("items")) or [])
    entries = _read_json(os.path.join(conf, ".storage", "core.config_entries")) or {}
    domains = [e.get("domain", "") for e in (entries.get("data") or {}).get("entries", [])]
    return inventory(automations=_read_yaml(os.path.join(conf, "automations.yaml")) or [],
                     scripts=_read_yaml(os.path.join(conf, "scripts.yaml")) or {},
                     scenes=_read_yaml(os.path.join(conf, "scenes.yaml")) or [],
                     yaml_helpers=yaml_helpers, helper_storage=storage, entry_domains=domains,
                     builtin_ids=load_builtin(), device_cmds=device_cmds if device_cmds is not None else load_device_cmds(),
                     ids=ids)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: inventory_util.py <HA config dir> [--ids]")
    print(json.dumps(inventory_dir(sys.argv[1], ids="--ids" in sys.argv), indent=1))
