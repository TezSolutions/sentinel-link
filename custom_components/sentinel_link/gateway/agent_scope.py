"""Sentinel Agent scope (P5, TEZ-672 plan rev 1 sections 3.3 and 4.2; TEZ-675 step 2). Pure Python, no HA imports.

Effective rights for one agent action = the speaker's household role (gateway v2 ROLE_DEFS, their own member
assignment) ∩ role `agent` (the cap: never a speaker) ∩ the owner's Access list (this module's store).

The Access list is ours, not HA's `homeassistant.exposed_entities`. HA's exposure is written as the union of what any
enabled role may reach, only so that HA's intent recogniser knows the names (`exposure_union`). The decision at action
time (`decide`) is what counts. Every step denies by default; a corrupt store denies everything.

Decisions:
  act      the fast path may run it at once (safe control inside the speaker's role)
  confirm  allowed, but only from a card the user taps (locks, alarm panels, garage/gate/door covers)
  read     the speaker may hear its state, not change it
  deny:<why>  role_off | no_member | out_of_scope | agent_cap | hidden | see_only | unauthorized
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

try:                                     # package import inside HA
    from . import policy as P
except ImportError:                      # tests put the gateway directory on sys.path
    import policy as P  # type: ignore[no-redef]

STORE_VERSION = 1

CONTROL, SEE, HIDDEN = "control", "see", "hidden"
LEVELS = (CONTROL, SEE, HIDDEN)

ACT, CONFIRM, READ = "act", "confirm", "read"

#: speakers: every household role except `agent`, which is only ever the cap
SPEAKER_ROLES = (P.OWNER, P.SUPPORT, P.ADULT, P.CHILD, P.GUEST)
#: D-P5-6 (a): owner + adult on by default; child and guest off until the owner turns them on. Support follows the
#: portal role (installer), as in plan 3.3 "support/installer follow their portal role", and is audited (AUDIT_ALL_ROLES).
DEFAULT_ROLES_ON = frozenset({P.OWNER, P.SUPPORT, P.ADULT})

#: plan 3.3 default: every device the role can see is "can see"; safe-control domains are "can control"
DEFAULT_CONTROL_DOMAINS = frozenset({"light", "switch", "fan", "media_player", "scene", "input_boolean", "climate"})

#: portal role -> household role when the owner set no explicit gateway assignment (plan 4.2)
PORTAL_ROLE_MAP = {"superadmin": P.OWNER, "admin": P.OWNER, "installer": P.SUPPORT, "homeowner": P.ADULT}

_AGENT_CAP = P.Member(P.AGENT)
_MAX_KEYS = 5000


@dataclass(frozen=True)
class AgentScope:
    """The owner's Access list. Most specific wins: entity > device > area > domain default."""

    roles_on: frozenset[str] = DEFAULT_ROLES_ON
    areas: dict[str, str] = field(default_factory=dict)
    devices: dict[str, str] = field(default_factory=dict)
    entities: dict[str, str] = field(default_factory=dict)
    deny_all: bool = False               # set only for a store that failed validation

    def to_dict(self) -> dict[str, Any]:
        return {"version": STORE_VERSION, "roles_on": sorted(self.roles_on), "areas": dict(sorted(self.areas.items())),
                "devices": dict(sorted(self.devices.items())), "entities": dict(sorted(self.entities.items()))}

    @classmethod
    def from_dict(cls, d: Any) -> "AgentScope":
        errs = validate(d)
        if errs:
            raise ValueError("; ".join(errs))
        if d is None:
            return cls()
        return cls(roles_on=frozenset(d.get("roles_on", DEFAULT_ROLES_ON)), areas=dict(d.get("areas") or {}),
                   devices=dict(d.get("devices") or {}), entities=dict(d.get("entities") or {}))

    def level(self, entity_id: str, device_id: str | None, area_id: str | None) -> str:
        if self.deny_all:
            return HIDDEN
        for table, key in ((self.entities, entity_id), (self.devices, device_id), (self.areas, area_id)):
            if key is not None and key in table:
                return table[key]
        return CONTROL if entity_id.split(".", 1)[0] in DEFAULT_CONTROL_DOMAINS else SEE


DENY_ALL = AgentScope(roles_on=frozenset(), deny_all=True)


def validate(d: Any) -> list[str]:
    """Errors for a stored or submitted Access list; [] when it is valid. None (nothing stored yet) is valid."""
    if d is None:
        return []
    if not isinstance(d, dict):
        return ["scope must be an object"]
    errs: list[str] = []
    extra = set(d) - {"version", "roles_on", "areas", "devices", "entities"}
    if extra:
        errs.append(f"unknown keys: {sorted(extra)}")
    if d.get("version", STORE_VERSION) != STORE_VERSION:
        errs.append(f"version must be {STORE_VERSION}")
    ro = d.get("roles_on", list(DEFAULT_ROLES_ON))
    if not (isinstance(ro, list) and all(r in SPEAKER_ROLES for r in ro)):
        errs.append(f"roles_on must list roles from {list(SPEAKER_ROLES)}")
    for k in ("areas", "devices", "entities"):
        v = d.get(k)
        if v is None:
            continue
        if not isinstance(v, dict) or len(v) > _MAX_KEYS:
            errs.append(f"{k} must be an object of id -> level")
            continue
        for key, lvl in v.items():
            if not (isinstance(key, str) and 0 < len(key) <= 255) or lvl not in LEVELS:
                errs.append(f"{k}: each value must be one of {list(LEVELS)}")
                break
        if k == "entities" and any("." not in key for key in v):
            errs.append("entities: keys must be entity IDs")
    return errs


def load(d: Any) -> AgentScope:
    """A stored Access list. A corrupt one denies everything; it never falls back to the defaults."""
    try:
        return AgentScope.from_dict(d)
    except ValueError:
        return DENY_ALL


def speaker_member(explicit: P.Member | None, portal_role: str | None) -> P.Member | None:
    """The member the agent acts for: the owner's explicit gateway assignment wins; else the portal role maps as in
    plan 4.2. `agent` is never a speaker. Anything unknown -> None (no rights)."""
    if explicit is not None:
        return None if explicit.role == P.AGENT else explicit
    role = PORTAL_ROLE_MAP.get(str(portal_role or ""))
    return P.Member(role) if role else None


@dataclass(frozen=True)
class Target:
    """What the gateway knows about one entity (from the registries)."""

    entity_id: str
    area_id: str | None = None           # the entity's own area, else its device's
    device_id: str | None = None
    device_class: str | None = None
    cameras: tuple[str, ...] = ()        # policy.cameras_of: the cameras whose values it carries


def decide(member: P.Member | None, scope: AgentScope, t: Target, *, write: bool) -> str:
    """One entity, one speaker. Returns ACT, CONFIRM, READ or "deny:<why>"."""
    if member is None:
        return "deny:no_member"
    if member.role not in scope.roles_on or member.role == P.AGENT:
        return "deny:role_off"
    if not P.entity_in_scope(member, t.entity_id, t.area_id, t.cameras):
        return "deny:out_of_scope"
    if not P.entity_in_scope(_AGENT_CAP, t.entity_id, t.area_id):
        return "deny:agent_cap"
    lvl = scope.level(t.entity_id, t.device_id, t.area_id)
    if lvl == HIDDEN:
        return "deny:hidden"
    if not write:
        return READ
    if lvl != CONTROL:
        return "deny:see_only"
    domain = t.entity_id.split(".", 1)[0]
    codes = (P.may_control(member, domain, t.device_class), P.may_control(_AGENT_CAP, domain, t.device_class))
    if P.UNAUTHORIZED in codes:
        return "deny:unauthorized"
    if P.CONFIRM in codes:
        return CONFIRM
    return ACT


def decide_all(member: P.Member | None, scope: AgentScope, targets: Iterable[Target], *, write: bool) -> dict[str, str]:
    return {t.entity_id: decide(member, scope, t, write=write) for t in targets}


def overall(decisions: dict[str, str]) -> str:
    """One answer for a multi-target command: any deny refuses the whole command (never a partial run the user did
    not expect); else any confirm needs a card; else act / read."""
    if not decisions:
        return "deny:no_target"
    vals = list(decisions.values())
    for v in vals:
        if v.startswith("deny:"):
            return v
    if CONFIRM in vals:
        return CONFIRM
    return ACT if ACT in vals else READ


def exposure_union(scope: AgentScope, targets: Iterable[Target]) -> list[str]:
    """Entity IDs HA's recogniser should know: everything some enabled role could at least read through the agent.
    Area narrowing is per member and is applied at action time; here only role domains, the agent cap and the Access
    list count. A deny-all scope exposes nothing."""
    if scope.deny_all or not scope.roles_on:
        return []
    out = []
    for t in targets:
        if not P.entity_in_scope(_AGENT_CAP, t.entity_id, t.area_id):
            continue
        if scope.level(t.entity_id, t.device_id, t.area_id) == HIDDEN:
            continue
        domain = t.entity_id.split(".", 1)[0]
        if any(_role_may_see_domain(r, domain) for r in scope.roles_on):
            out.append(t.entity_id)
    return sorted(out)


def _role_may_see_domain(role: str, domain: str) -> bool:
    rd = P.ROLE_DEFS[role]
    if domain in rd.get("deny_domains", ()):
        return False
    doms = rd.get("domains")
    return doms is None or domain in doms


def preview(scope: AgentScope, member: P.Member, targets: Iterable[Target]) -> dict[str, str]:
    """'Preview as…' (plan 3.3): per entity, what this member could do through the agent: control (act), tap (confirm),
    see (read only) or nothing. Uses the same decide() as action time, so the preview cannot drift from enforcement."""
    out = {}
    for t in targets:
        w = decide(member, scope, t, write=True)
        if w in (ACT, CONFIRM):
            out[t.entity_id] = {ACT: "can_control", CONFIRM: "needs_tap"}[w]
        elif decide(member, scope, t, write=False) == READ:
            out[t.entity_id] = "can_see"
        else:
            out[t.entity_id] = "hidden"
    return out
