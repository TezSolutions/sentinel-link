"""Sentinel Gateway v2: household roles, scopes and allowlist v1 (pure Python, no HA imports).

TEZ-640 P1-3 (TEZ-671). Shape from the S3 prototype; the six roles and allowlist v1 frozen at G1 (1 Dec 2026).

Decision order for one WebSocket command (default deny at every step):
  1. refused (cloud/*, http/config*, ...)                 -> not_allowed, whatever the role
  2. not on the allowlist, or the allowlist is not
     validated for the running HA version (plumbing only) -> not_allowed
  3. role not listed on the command, or the member's
     per-command deny list names it                      -> unauthorized
  4. a gate is closed (maps off, icons proxy off)        -> not_allowed
  5. per-entity scope checks (in session.py, with the rules in rules.py)

A *member* is one hub user's gateway assignment: a role plus optional narrowing by area, entity and command.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Iterable

# ------------------------------------------------------------------ roles
OWNER, SUPPORT, ADULT, CHILD, GUEST, AGENT = "owner", "support", "adult", "child", "guest", "agent"
ROLES = (OWNER, SUPPORT, ADULT, CHILD, GUEST, AGENT)
ADMIN_GROUP = "system-admin"     # the hub core's GROUP_ID_ADMIN

# ------------------------------------------------------------------ command classes
PLUMB = "plumb"                  # protocol housekeeping; every role
READ = "read"                    # no entity state, or data every household member may see
READ_STATES = "read_states"      # entity state (get_states, subscribe_entities): scoped per entity
READ_ENTITIES = "read_entities"  # entity-keyed history (history, logbook, statistics): every id checked, stream filtered
READ_EVENTS = "read_events"      # subscribe_events: named event types only, per-role list
CONTROL = "control"              # call_service: every resolved target checked
ADMIN_READ = "admin_read"        # configuration views
ADMIN_WRITE = "admin_write"
DEV = "dev"                      # templates, config validation
APP_PUSH = "app_push"            # mobile_app local push channel: caller's own registered device only

#: classes that are audited for every role (S3: every non-read command)
AUDITED_CLASSES = frozenset({CONTROL, ADMIN_READ, ADMIN_WRITE, DEV, APP_PUSH})
#: roles whose every command is audited, plus session start and end
AUDIT_ALL_ROLES = frozenset({SUPPORT, AGENT})

ALL = "*"
_SAFE_CONTROL = frozenset({"light", "switch", "fan", "media_player", "scene", "input_boolean", "input_number",
                           "input_select", "button"})

#: Role scopes "as tested" in S3 (G1: "the six roles as tested").
#:   deny_domains: never visible.   domains: only these are visible (None = any).
#:   needs_areas: the member's own area list is the scope (none set = nothing visible: default deny).
#:   control: domains the role may act on.   confirm_*: refused with confirmation_required (plan 5.4).
ROLE_DEFS: dict[str, dict[str, Any]] = {
    OWNER: {"scoped": False, "control": ALL},
    SUPPORT: {"scoped": False, "control": ALL},
    ADULT: {
        "scoped": True, "deny_domains": frozenset({"person", "device_tracker"}), "domains": None, "needs_areas": False,
        "control": _SAFE_CONTROL | {"climate", "cover", "lock", "alarm_control_panel", "script", "automation", "vacuum",
                                    "siren", "camera"},
    },
    CHILD: {
        "scoped": True, "deny_domains": frozenset(), "needs_areas": True,
        "domains": frozenset({"light", "switch", "fan", "media_player", "scene", "input_boolean", "sensor",
                              "binary_sensor", "climate"}),
        "control": frozenset({"light", "switch", "fan", "media_player", "scene", "input_boolean"}),
    },
    GUEST: {
        "scoped": True, "deny_domains": frozenset(), "needs_areas": True,
        "domains": frozenset({"light", "media_player", "sensor", "climate"}),
        "control": frozenset({"light", "media_player"}),
    },
    AGENT: {
        "scoped": True, "deny_domains": frozenset({"camera", "person", "device_tracker", "image"}), "domains": None,
        "needs_areas": False,
        "control": _SAFE_CONTROL | {"climate", "cover", "lock", "alarm_control_panel"},
        "confirm_domains": frozenset({"lock", "alarm_control_panel"}),
        "confirm_device_classes": frozenset({("cover", "garage"), ("cover", "gate"), ("cover", "door")}),
    },
}

#: Generic services a scoped role may call by domain; the resolved target entities decide the rest.
GENERIC_SERVICES = frozenset({("homeassistant", "turn_on"), ("homeassistant", "turn_off"), ("homeassistant", "toggle")})

# Error codes (HA's own where they exist)
NOT_ALLOWED = "not_allowed"
UNAUTHORIZED = "unauthorized"
CONFIRM = "confirmation_required"


# ------------------------------------------------------------------ members
@dataclass(frozen=True)
class Member:
    """One hub user's gateway assignment."""

    role: str
    areas: frozenset[str] | None = None        # scope by area (required for child and guest; narrows adult and agent)
    entities: frozenset[str] = frozenset()     # extra entities in scope, despite area (domain rules still apply)
    deny_entities: frozenset[str] = frozenset()
    deny_commands: frozenset[str] = frozenset()

    @property
    def scoped(self) -> bool:
        return bool(ROLE_DEFS[self.role]["scoped"]) or bool(self.areas is not None or self.deny_entities)

    @property
    def manages_people(self) -> bool:
        """May this member make, change or remove accounts and other people's ways to sign in (TEZ-1039)? A new account has no limits, so
        whoever has limits must not make one: the owner, and support and adults without any limit. Never a child, a guest or the agent."""
        limited = self.areas is not None or bool(self.deny_entities) or bool(self.deny_commands)
        return self.role == OWNER or (self.role in (SUPPORT, ADULT) and not limited)

    def may_move_device(self, area_id: str | None) -> bool:
        """May this member put a device that is now in area_id into another room (TEZ-1040)? Whoever is limited to rooms only when the device's
        own room is one of theirs: they see a device when they may see one of its values, and moving it would show them all the others."""
        if self.areas is None and not ROLE_DEFS[self.role].get("needs_areas"):
            return True
        return area_id is not None and area_id in (self.areas or ())

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"role": self.role}
        if self.areas is not None:
            d["areas"] = sorted(self.areas)
        for k in ("entities", "deny_entities", "deny_commands"):
            if getattr(self, k):
                d[k] = sorted(getattr(self, k))
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Member":
        errs = validate_member(d)
        if errs:
            raise ValueError("; ".join(errs))
        areas = d.get("areas")
        return cls(role=d["role"], areas=frozenset(areas) if areas is not None else None,
                   entities=frozenset(d.get("entities") or ()), deny_entities=frozenset(d.get("deny_entities") or ()),
                   deny_commands=frozenset(d.get("deny_commands") or ()))


def validate_member(d: Any) -> list[str]:
    if not isinstance(d, dict):
        return ["member must be an object"]
    errs: list[str] = []
    if d.get("role") not in ROLES:
        errs.append(f"role must be one of {list(ROLES)}")
    for k in ("areas", "entities", "deny_entities", "deny_commands"):
        v = d.get(k)
        if v is not None and not (isinstance(v, list) and all(isinstance(x, str) and 0 < len(x) <= 255 for x in v)
                                  and len(v) <= 1000):
            errs.append(f"{k} must be a list of strings")
    extra = set(d) - {"role", "areas", "entities", "deny_entities", "deny_commands"}
    if extra:
        errs.append(f"unknown keys: {sorted(extra)}")
    return errs


def resolve_member(members: dict[str, dict[str, Any]], user_id: str, is_owner: bool, is_admin: bool) -> Member | None:
    """The member for a hub user: their explicit assignment; else the hub owner or an administrator is Owner;
    anyone else has no gateway role (default deny)."""
    d = members.get(user_id)
    if d is not None:
        try:
            return Member.from_dict(d)
        except ValueError:
            return None        # a corrupt assignment denies; it never falls back to a wider role
    if is_owner or is_admin:
        return Member(OWNER)
    return None


def is_administrator(user: Any) -> bool:
    """The hub's own owner, or anybody in its administrator group, also while the account is disabled (the hub's `is_admin` is False then)."""
    return bool(getattr(user, "is_owner", False)) or any(getattr(g, "id", None) == ADMIN_GROUP for g in getattr(user, "groups", None) or ())


def member_change_error(target: Any, by: Any, *, support: bool) -> str | None:
    """Why `by` may not set or remove the home role of `target` (TEZ-1075), or None. Household limits hold for administrators too, so a home
    owner could take away an administrator's rights with it. support: the target is the Tez Solutions support account."""
    if getattr(by, "is_admin", False) or not (support or is_administrator(target)):
        return None
    return "only an administrator can change the home role of an administrator or of the support account"


# ------------------------------------------------------------------ scope
def cameras_of(entity_id: str, device_cameras: Iterable[str], all_cameras: Iterable[str]) -> tuple[str, ...]:
    """The cameras whose values this entity carries (person counts, motion, "loading"): those on its own device. An entity without a
    device camera (a template or helper made for one) belongs to the camera with the longest name it starts with:
    camera.bay -> sensor.bay_status. A camera itself carries only its own."""
    domain, _, name = entity_id.partition(".")
    if domain == "camera":
        return ()
    own = tuple(device_cameras)
    if own:
        return own
    hit = [c for c in all_cameras if name == (n := c.partition(".")[2]) or name.startswith(n + "_")]
    return (max(hit, key=len),) if hit else ()


def entity_in_scope(m: Member, entity_id: str, area_id: str | None, cameras: Iterable[str] = ()) -> bool:
    """Is one entity visible to the member? Pure; area_id is the entity's own area, else its device's. cameras: cameras_of() of the
    entity: a camera taken away from a member takes its values with it (TEZ-1037), unless the entity is given to them by name."""
    if entity_id in m.deny_entities:
        return False
    rd = ROLE_DEFS[m.role]
    domain = entity_id.split(".", 1)[0]
    if domain in rd.get("deny_domains", ()):
        return False
    doms = rd.get("domains")
    if doms is not None and domain not in doms:
        return False
    if entity_id in m.entities:
        return True
    if any(c in m.deny_entities for c in cameras):
        return False
    if m.areas is not None:
        return area_id is not None and area_id in m.areas
    if rd.get("needs_areas"):
        return False           # child or guest with no areas assigned sees nothing
    return True


def may_control(m: Member, domain: str, device_class: str | None) -> str | None:
    """None if the member may act on an entity of this domain; else an error code."""
    rd = ROLE_DEFS[m.role]
    ctl = rd["control"]
    if ctl != ALL and domain not in ctl:
        return UNAUTHORIZED
    if domain in rd.get("confirm_domains", ()) or (domain, device_class) in rd.get("confirm_device_classes", ()):
        return CONFIRM
    return None


def may_call_domain(m: Member, domain: str, service: str) -> bool:
    ctl = ROLE_DEFS[m.role]["control"]
    return ctl == ALL or domain in ctl or (domain, service) in GENERIC_SERVICES


# ------------------------------------------------------------------ allowlist
@dataclass
class Allowlist:
    commands: dict[str, dict[str, Any]]
    refused: frozenset[str]
    refused_prefixes: tuple[str, ...]
    ha_versions: tuple[str, ...]
    event_types: dict[str, frozenset[str]]
    scoped_event_types: frozenset[str]
    version: str = ""
    prefix_allow: frozenset[str] = frozenset()   # exact types served although a refused prefix matches (1.1: blueprint/list)
    active: bool = True          # False when the running HA version is not one this allowlist was checked against
    gates: dict[str, bool] = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | None = None) -> "Allowlist":
        path = path or os.path.join(os.path.dirname(__file__), "allowlist_v1.json")
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return cls(commands=d["commands"], refused=frozenset(d["refused"]),
                   refused_prefixes=tuple(d["refused_prefixes"]), ha_versions=tuple(d["ha_versions"]),
                   event_types={r: frozenset(v) for r, v in d["event_types"].items()},
                   scoped_event_types=frozenset(d.get("scoped_event_types") or ()), version=d.get("version", ""),
                   prefix_allow=frozenset(d.get("refused_prefix_allow") or ()))

    def for_ha(self, ha_version: str) -> "Allowlist":
        """Versioned per HA release: on an HA version the allowlist was not checked against, only plumbing passes."""
        self.active = ha_version in self.ha_versions
        return self

    def is_refused(self, msg_type: str) -> bool:
        if msg_type in self.refused:
            return True
        return msg_type not in self.prefix_allow and any(msg_type.startswith(p) for p in self.refused_prefixes)

    def command_class(self, msg_type: str) -> str | None:
        if self.is_refused(msg_type):
            return None
        e = self.commands.get(msg_type)
        if e is None:
            return None
        if not self.active and e["class"] != PLUMB:
            return None
        return e["class"]

    def decide(self, m: Member, msg_type: str) -> tuple[str | None, str | None]:
        """(class, None) if the command may proceed to the scope checks, else (class or None, error code)."""
        cls = self.command_class(msg_type)
        if cls is None:
            return None, NOT_ALLOWED
        e = self.commands[msg_type]
        if m.role not in e["roles"] or msg_type in m.deny_commands:
            return cls, UNAUTHORIZED
        gate = e.get("gate")
        if gate and not self.gates.get(gate, False):
            return cls, NOT_ALLOWED
        return cls, None

    def event_type_allowed(self, m: Member, event_type: Any) -> str | None:
        """Rule 5: subscribe_events needs a named event type from the role's list. Returns None (deny),
        "pass" or "filter" (registry events for a scoped member: filtered per event by scope)."""
        if not isinstance(event_type, str) or not event_type or event_type == "*":
            return None
        if event_type not in self.event_types.get(m.role, ()):
            return None
        if m.scoped and event_type in self.scoped_event_types:
            return "filter"
        return "pass"

    def counts(self) -> dict[str, int]:
        c: dict[str, int] = {}
        for e in self.commands.values():
            c[e["class"]] = c.get(e["class"], 0) + 1
        return c

    def roles_for(self, msg_type: str) -> list[str]:
        return list((self.commands.get(msg_type) or {}).get("roles") or [])


def needs_audit(role: str, cls: str | None) -> bool:
    return role in AUDIT_ALL_ROLES or (cls in AUDITED_CLASSES)


def norm_ids(v: Any) -> list[str] | None:
    """A str or list of str -> list; anything else -> None (malformed)."""
    if isinstance(v, str):
        return [v]
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return list(v)
    return None


def as_set(v: Iterable[str] | None) -> frozenset[str]:
    return frozenset(v or ())
