"""The S3 gateway rules (TEZ-640 S3 findings F2, F3, F4, F6, F9) and R6 (TEZ-670 P3), as pure functions.

Each has a contract test (tests/test_gateway_rules.py, and against real HA in tests/e2e_gateway.py).

R1 (F2) check call targets only against the service's own domain
R2 (F3) never forward an empty entity filter (HA reads an empty filter as "everything")
R3 (F4) filter the logbook and history streams per event
R4 (F6) resubscribe a scoped subscription when a registry changes  (diff here; the action is in session.py)
R5 (F9) allow subscribe_events only for named event types          (policy.Allowlist.event_type_allowed)
R6 (P3 Finding 3, allowlist 1.1 G-5) a scoped role may run a script or rule, or switch a rule on/off, only if
   everything it acts on is in the member's scope and none of it needs the owner's confirmation
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable, Iterable

#: Substituted for an empty scoped filter. It must pass HA's entity-id validation (subscribe_entities, history and
#: logbook answer a malformed id with an error, not an empty result: TEZ-671 e2e), yet never name a real entity,
#: so its domain is one no integration provides.
NONE_ENTITY = "sentinel_gateway_none.none"
TARGET_KEYS = ("entity_id", "device_id", "area_id", "floor_id", "label_id")
_CONTEXT_KEYS = ("context_entity_id", "context_entity_id_name", "context_name", "context_message", "context_state",
                 "context_domain", "context_service", "context_event_type", "context_user_id", "context_source")


# ---------------------------------------------------------------- R1
def service_targets(domain: str, resolved: Iterable[str]) -> set[str]:
    """R1: the entities HA will actually act on. light.turn_on on an area touches its lights, not its thermostat;
    generic homeassistant.* services keep every domain."""
    ents = set(resolved)
    if domain == "homeassistant":
        return ents
    return {e for e in ents if e.split(".", 1)[0] == domain}


def collect_target(msg: dict[str, Any]) -> dict[str, Any]:
    """Target keys from `target` and from `service_data` (HA honours both)."""
    target: dict[str, Any] = dict(msg.get("target") or {}) if isinstance(msg.get("target"), dict) else {}
    sd = msg.get("service_data")
    if isinstance(sd, dict):
        for k in TARGET_KEYS:
            if k in sd:
                prev = target.get(k)
                if prev is None:
                    target[k] = sd[k]
                else:   # both given: HA merges them, so check the union
                    a = [prev] if isinstance(prev, str) else list(prev or [])
                    b = [sd[k]] if isinstance(sd[k], str) else list(sd[k] or [])
                    target[k] = a + b
    return target


def target_is_all(target: dict[str, Any]) -> bool:
    """No target at all, or an explicit "all" (entity_id: all / none, area_id: all)."""
    if not any(target.get(k) for k in TARGET_KEYS):
        return True
    for k in TARGET_KEYS:
        v = target.get(k)
        vals = [v] if isinstance(v, str) else (v if isinstance(v, list) else [])
        if any(isinstance(x, str) and x.lower() in ("all", "none") for x in vals):
            return True
    return False


# ---------------------------------------------------------------- R2
def scoped_entity_filter(requested: Iterable[str] | None, allowed: Iterable[str]) -> list[str]:
    """R2: the entity filter to forward for a scoped subscription. Never empty: an out-of-scope-only or empty
    request becomes the placeholder, so HA answers with nothing instead of everything."""
    allowed_set = set(allowed)
    if requested:
        ids = sorted({e for e in requested if e in allowed_set})
    else:
        ids = sorted(allowed_set)
    return ids or [NONE_ENTITY]


def is_empty_filter(v: Any) -> bool:
    """An entity filter key that is present but empty ([] or "")."""
    return v is not None and not v


# ---------------------------------------------------------------- R3
def filter_logbook_event(event: dict[str, Any], ok: Callable[[str], bool]) -> dict[str, Any]:
    """R3: drop logbook rows about out-of-scope entities; strip the context of rows caused by one.
    Rows with no entity (e.g. "Home Assistant started") stay."""
    rows = event.get("events")
    if not isinstance(rows, list):
        return event
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        eid = r.get("entity_id")
        if isinstance(eid, str) and not ok(eid):
            continue
        ceid = r.get("context_entity_id")
        if isinstance(ceid, str) and not ok(ceid):
            r = {k: v for k, v in r.items() if k not in _CONTEXT_KEYS}
        out.append(r)
    return {**event, "events": out}


def filter_history_event(event: dict[str, Any], ok: Callable[[str], bool]) -> dict[str, Any]:
    """R3: drop history series of out-of-scope entities (compressed stream: {"states": {entity_id: [...]}})."""
    states = event.get("states")
    if not isinstance(states, dict):
        return event
    return {**event, "states": {k: v for k, v in states.items() if ok(k)}}


def filter_statistics_result(result: Any, ok: Callable[[str], bool]) -> Any:
    """recorder/statistics_during_period result {statistic_id: [...]}: drop out-of-scope series."""
    if not isinstance(result, dict):
        return result
    return {k: v for k, v in result.items() if ok(k)}


# ---------------------------------------------------------------- R4
def resubscribe_diff(current: Iterable[str], new: Iterable[str]) -> tuple[bool, list[str]]:
    """R4: (changed, removed ids). The caller resubscribes with the new filter and tells the client which ids left."""
    cur, nxt = set(current) - {NONE_ENTITY}, set(new) - {NONE_ENTITY}
    return cur != nxt, sorted(cur - nxt)


# ---------------------------------------------------------------- R5 (filtering half)
def registry_event_visible(event_type: str, data: dict[str, Any], entity_ok: Callable[[str], bool],
                           device_ok: Callable[[str], bool]) -> bool:
    """R5: a registry event passes to a scoped member only if it names something in their scope."""
    if event_type == "entity_registry_updated":
        ids = [data.get("entity_id"), data.get("old_entity_id")]
        ids = [i for i in ids if isinstance(i, str)]
        return bool(ids) and all(entity_ok(i) for i in ids)
    if event_type == "device_registry_updated":
        did = data.get("device_id")
        return isinstance(did, str) and device_ok(did)
    return True


# ---------------------------------------------------------------- R6
#: Services that make a script or rule act (or able to act) on devices. Every script.* service counts
#: (turn_on, toggle and the script's own service name).
R6_AUTOMATION_SERVICES = frozenset({"trigger", "turn_on", "turn_off", "toggle"})
_JINJA = re.compile(r"\{\{|\{%")
R6_NOT_ALLOWED = "not_allowed"
R6_CONFIRM = "confirmation_required"


def r6_applies(domain: str, service: str) -> bool:
    return domain == "script" or (domain == "automation" and service in R6_AUTOMATION_SERVICES)


def r6_items(domain: str, service: str, targets: Iterable[str]) -> set[str]:
    """The scripts/rules a call starts: its script/automation targets, plus `script.<name>` for a script's own
    service (script.good_night runs script.good_night with no target)."""
    items = {e for e in targets if e.split(".", 1)[0] == domain}
    if domain == "script" and service not in ("turn_on", "turn_off", "toggle", "reload"):
        items.add(f"script.{service}")
    return items


def r6_opaque(raw_config: Any) -> bool:
    """True when the item's targets cannot be known in advance: templates anywhere, or a template rule from outside
    the Tez catalog (its body is not checked here). Such items are refused for scoped roles."""
    try:
        blob = json.dumps(raw_config, default=str)
    except (TypeError, ValueError):
        return True
    if _JINJA.search(blob):
        return True
    ub = raw_config.get("use_blueprint") if isinstance(raw_config, dict) else None
    if isinstance(ub, dict) and not str(ub.get("path", "")).startswith("sentinel/"):
        return True
    return False


def r6_all_domains(raw_config: Any) -> set[str] | None:
    """Domains a config acts on with an "all" target (`entity_id: all`, `area_id: all`, ...): those calls touch every
    entity of the action's domain, which HA's reference lists do not show. None when such a call is generic
    (homeassistant.*) or has no clear domain: fail closed."""
    out: set[str] = set()

    def is_all(v: Any) -> bool:
        vals = [v] if isinstance(v, str) else (v if isinstance(v, list) else [])
        return any(isinstance(x, str) and x.lower() == "all" for x in vals)

    def walk(x: Any) -> bool:
        if isinstance(x, list):
            return all(walk(y) for y in x)
        if not isinstance(x, dict):
            return True
        svc = x.get("action", x.get("service"))
        tgt = {**(x.get("data") if isinstance(x.get("data"), dict) else {}),
               **(x.get("target") if isinstance(x.get("target"), dict) else {})}
        if isinstance(svc, str) and any(is_all(tgt.get(k)) for k in TARGET_KEYS):
            dom = svc.split(".", 1)[0] if "." in svc else ""
            if not dom or dom == "homeassistant":
                return False
            out.add(dom)
        return all(walk(v) for v in x.values())
    return out if walk(raw_config) else None


def r6_verdict(refs: Iterable[str], opaque: bool, ok: Callable[[str], bool],
               needs_confirm: Callable[[str], bool]) -> str | None:
    """R6: None = allowed. `refs` = every entity the script/rule references (HA's related-items search, scripts it
    calls included, devices and areas expanded to their entities). Out of scope or unknowable -> not_allowed;
    anything that needs the owner's confirmation (agent: locks, alarms, garage doors) -> confirmation_required."""
    if opaque:
        return R6_NOT_ALLOWED
    refs = sorted(set(refs))
    if any(not ok(e) for e in refs):
        return R6_NOT_ALLOWED
    if any(needs_confirm(e) for e in refs):
        return R6_CONFIRM
    return None


def r6_collect(item: str, refs_of: Callable[[str], dict[str, Any] | None],
               device_entities: Callable[[str], Iterable[str]], area_entities: Callable[[str], Iterable[str]],
               domain_entities: Callable[[str], Iterable[str]] = lambda d: ()) -> tuple[set[str], bool]:
    """Everything `item` (script.* / automation.* / scene.*) acts on, following the scripts, rules and scenes it
    starts. refs_of(item) -> {"entities", "devices", "areas", "floors", "labels", "raw"} or None (unknown item).
    -> (entity ids, opaque). Floor and label targets, unknown items and templates make it opaque (fail closed)."""
    seen: set[str] = set()
    ents: set[str] = set()
    todo = [item]
    while todo:
        it = todo.pop()
        if it in seen:
            continue
        seen.add(it)
        r = refs_of(it)
        if r is None:
            return ents, True
        if r.get("floors") or r.get("labels") or r6_opaque(r.get("raw")):
            return ents, True
        found = set(r.get("entities") or ())
        all_doms = r6_all_domains(r.get("raw"))
        if all_doms is None:
            return ents, True
        for dom in all_doms:
            found |= set(domain_entities(dom))
        for d in r.get("devices") or ():
            found |= set(device_entities(d))
        for a in r.get("areas") or ():
            found |= set(area_entities(a))
        for e in found:
            ents.add(e)
            if e.split(".", 1)[0] in ("script", "automation", "scene") and e not in seen:
                todo.append(e)
    ents -= {item}
    return ents, False
