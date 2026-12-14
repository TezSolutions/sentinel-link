"""Camera rights for the portal's Cameras pages (TEZ-643 F2 plan §2.3, TEZ-660 step 1). Pure Python, no HA imports.

The portal's vision adapter asks `hub_mgmt/vision_scope` which cameras the signed-in user may see and what they may do
with each. The answer comes from the same household-role rule the gateway uses (`entity_in_scope`), so the portal and
the Home Sentinel app apply one rule. There is no second role table.

Portal role -> household role:
  superadmin (vendor)  -> support: every camera; live, review, report, health (audited)
  admin (owner)        -> owner:   every camera; live, review, report, health
  homeowner (member)   -> their gateway assignment; no assignment = adult. A corrupt assignment denies (never widens).
                          live, review, report on each camera in scope; no health card
  installer            -> every camera, live only (D-F2 a: commissioning, no recordings)
  anyone else          -> not allowed
Child, guest and agent assignments see no cameras (G1 role rules; D-F3 a).
"""
from __future__ import annotations

from typing import Any, Callable, Iterable

#: the vision integration's platform name in the entity registry, and its camera unique_id shape
#: "<config_entry_id>:camera:<backend camera name>"
VISION_PLATFORM = "frigate"
#: composite camera of every stream: never offered per camera (it would show cameras outside a member's scope)
COMPOSITE = frozenset({"birdseye"})

CORRUPT = object()   # marker: the user has an assignment that does not validate

NONE = {"live": False, "review": False, "report": False}
FULL = {"live": True, "review": True, "report": True}
LIVE_ONLY = {"live": True, "review": False, "report": False}

# portal role -> (household role, per-camera rights, health card, audit every request)
FIXED = {
    "superadmin": ("support", FULL, True, True),
    "admin": ("owner", FULL, True, False),
    "installer": (None, LIVE_ONLY, False, False),
}


def backend_name(platform: str | None, unique_id: str | None) -> str | None:
    """Backend camera name for a vision camera entity, else None (not a vision camera, or the composite view)."""
    if platform != VISION_PLATFORM or not isinstance(unique_id, str):
        return None
    parts = unique_id.split(":", 2)
    if len(parts) != 3 or parts[1] != "camera" or not parts[2] or parts[2] in COMPOSITE:
        return None
    return parts[2]


def scope(portal_role: str, member: Any, cameras: Iterable[dict[str, Any]],
          in_scope: Callable[[Any, str, str | None], bool], adult: Any = None) -> dict[str, Any] | None:
    """Rights of one user over the vision cameras. None = the portal role has no camera access at all.

    member: the user's gateway assignment (a policy.Member), None if they have none, or CORRUPT.
    cameras: rows with at least entity_id, backend, area_id.  in_scope: policy.entity_in_scope.
    adult: policy.Member("adult"), used when a homeowner has no assignment.
    """
    rows = [c for c in cameras if c.get("backend")]
    if portal_role in FIXED:
        household, rights, health, audit = FIXED[portal_role]
        out = [{**c, "rights": dict(rights)} for c in rows]
        return {"role": household, "health": health, "audit": audit, "cameras": out}
    if portal_role != "homeowner":
        return None
    if member is CORRUPT:
        return {"role": None, "health": False, "audit": False, "cameras": [], "reason": "assignment_invalid"}
    if member is None:
        member = adult
    if member is None:
        return {"role": None, "health": False, "audit": False, "cameras": [], "reason": "no_role"}
    out = []
    for c in rows:
        try:
            ok = bool(in_scope(member, c["entity_id"], c.get("area_id")))
        except Exception:  # noqa: BLE001 - a rule error denies that camera
            ok = False
        if ok:
            out.append({**c, "rights": dict(FULL)})
    return {"role": member.role, "health": False, "audit": False, "cameras": out}
