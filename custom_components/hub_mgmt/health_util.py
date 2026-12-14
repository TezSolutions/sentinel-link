"""Pure helpers for `hub_mgmt/health` (no hub-core imports, unit-tested).

Repairs come from the hub's issue registry.  What reaches the portal is an id, a severity, a Sentinel key and the component's
display name: never the hub's translation text, its placeholders or its learn-more links.  Issues raised by the hub vendor's
web alert feed (`homeassistant_alerts`) are dropped entirely.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Iterable

try:
    from .integ_util import component_name
except ImportError:  # loaded stand-alone by the unit tests
    from integ_util import component_name  # type: ignore[no-redef]

HIDDEN_ISSUERS = frozenset({"homeassistant_alerts"})
FAILED_ENTRY_STATES = frozenset({"setup_error", "setup_retry", "migration_error", "failed_unload"})

# exact translation keys / issue-id stems first, then patterns
EXACT_KEYS = {
    "integration_not_found": "component_failed",
    "config_entry_reauth": "component_needs_sign_in",
    "storage_corruption": "storage_repaired",
    "backup_failed_out_of_resources": "database_almost_full",
    "database_engine_too_old": "database_needs_update",
    "database_engine_not_supported_lts": "database_needs_update",
    "maria_db_range_index_regression": "database_needs_update",
    "platform_setup_not_supported": "component_failed",
    "deprecated_yaml": "configuration_outdated",
    "legacy_templates_true": "configuration_outdated",
    "legacy_templates_false": "configuration_outdated",
    "country_not_configured": "settings_incomplete",
}
PATTERNS = (
    (re.compile(r"(no|out_of|low|insufficient)_(disk_)?(space|storage)|disk_(full|space)|database_(size|too_large|full)|db_(size|full)"), "database_almost_full"),
    (re.compile(r"unavailable|not_respond|unreachable|offline|no_response|cannot_connect|connection_(lost|failed)|timeout"), "device_not_answering"),
    (re.compile(r"setup_(failed|error)|config_entry_(failed|error|not_ready)|failed_(setup|to_set_up|unload)|migration_(failed|error)|integration_failed"), "component_failed"),
    (re.compile(r"reauth|auth(entication)?_(failed|expired|error)|invalid_(auth|credentials|token)|token_expired"), "component_needs_sign_in"),
)
SEVERITIES = ("critical", "error", "warning")


def hidden_issue(domain: str | None, issue_domain: str | None) -> bool:
    return (domain or "") in HIDDEN_ISSUERS or (issue_domain or "") in HIDDEN_ISSUERS


def repair_key(translation_key: str | None, issue_id: str | None) -> str:
    for k in (translation_key, issue_id):
        if k and k in EXACT_KEYS:
            return EXACT_KEYS[k]
    stem = (issue_id or "").split(".", 1)[0]
    if stem in EXACT_KEYS:
        return EXACT_KEYS[stem]
    if (issue_id or "").startswith("config_entry_reauth_"):
        return "component_needs_sign_in"
    blob = f"{translation_key or ''} {issue_id or ''}".lower()
    for rx, key in PATTERNS:
        if rx.search(blob):
            return key
    return "needs_attention"


def repair_id(domain: str, issue_id: str) -> str:
    """Opaque, stable id (the registry key carries internal integration names)."""
    return "r" + hashlib.sha256(f"{domain}:{issue_id}".encode()).hexdigest()[:16]


def repair_view(*, domain: str, issue_id: str, issue_domain: str | None, translation_key: str | None,
                severity: Any, data: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """One issue registry entry -> {id, severity, key, args, component}, or None when it must not be shown."""
    if hidden_issue(domain, issue_domain):
        return None
    comp_domain = issue_domain or domain
    if comp_domain in ("homeassistant",) and isinstance(data, dict) and isinstance(data.get("domain"), str):
        comp_domain = data["domain"]           # integration_not_found carries the missing integration in its data
    comp = component_name(comp_domain)
    sev = str(getattr(severity, "value", severity) or "warning").lower()
    return {"id": repair_id(domain, issue_id), "severity": sev if sev in SEVERITIES else "warning",
            "key": repair_key(translation_key, issue_id), "args": {"component": comp}, "component": comp}


def sort_repairs(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(rows, key=lambda r: (SEVERITIES.index(r["severity"]), r["component"] or "", r["id"]))


def failed_integrations(entries: Iterable[tuple[str, str, bool]]) -> list[str]:
    """entries = (domain, state value, disabled) -> sorted unique display names of the failed ones."""
    out = {component_name(d) for d, st, disabled in entries if not disabled and st in FAILED_ENTRY_STATES}
    return sorted(x for x in out if x)
