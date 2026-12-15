"""Build sentinel_link/gateway/allowlist_v1.json.

Sources: S3's allowlist-v1.json (TEZ-640 S3, G1 decisions 3 and 4) -> 1.0. With the P3-0 capture as a second source
(tools/p3_0_capture.json, TEZ-673) -> 1.1, TEZ-670 plan rev 1 section 3.4 (G-1 ... G-7).

    python3 tools/gen_allowlist_v1.py <s3 allowlist-v1.json> <out.json> [tools/p3_0_capture.json]
"""
import json, sys
src = json.load(open(sys.argv[1]))["allowlist_v1"]
p3 = json.load(open(sys.argv[3])) if len(sys.argv) > 3 else None
ALL = ["owner", "support", "adult", "child", "guest", "agent"]
CLASS_ROLES = {
    "plumb": ALL, "read": ALL, "read_states": ALL, "read_events": ALL, "control": ALL,
    "read_entities": ["owner", "support", "adult", "child", "agent"],
    "admin_read": ["owner", "support", "adult", "agent"],
    "admin_write": ["owner", "support"], "dev": ["owner", "support"],
}
UNROLED = {  # G1 decision 4: the 11 commands with no Appendix D row: Owner and Tez Support only until reviewed
    "brands/access_token", "map_tiles/access_token", "condition_platforms/subscribe", "trigger_platforms/subscribe",
    "persistent_notification/subscribe", "usage_prediction/common_control", "diagnostics/list", "diagnostics/get",
    "network", "usb/scan", "homeassistant/expose_new_entities/get",
}
cmds, refused = {}, {}
for x in src:
    t = x["type"]
    if x["class"] == "never":
        refused[t] = x["row"]
        continue
    e = {"class": x["class"], "roles": CLASS_ROLES[x["class"]], "phase": x["phase"], "row": x["row"], "source": "s3-capture"}
    if t in UNROLED:
        e.update(roles=["owner", "support"], phase="unreviewed", row="Unmapped (G1 decision 4)")
    if t == "brands/access_token":
        e["gate"] = "icons_proxy"      # G1 decision 3: icons ship in the UI bundle; HA's brands proxy stays off
    if t == "map_tiles/access_token":
        e["gate"] = "maps_enabled"     # G1 decision 3: map tiles off until the owner turns maps on
    cmds[t] = e
# v0 commands the read-only capture never sent (S3 section 6): they stay in v1
for t, cls, row in (("get_states", "read_states", "Core state / profile"), ("call_service", "control", "Devices and entities"),
                    ("validate_config", "dev", "Automations"), ("config_entries/flow/progress", "admin_read", "Integrations and discovery")):
    cmds[t] = {"class": cls, "roles": CLASS_ROLES[cls], "phase": "P2", "row": row, "source": "s3-v0"}
cmds["ping"] = {"class": "plumb", "roles": ALL, "phase": "P2", "row": "Core state / profile", "source": "s3-v0"}
plumb = sorted(t for t, e in cmds.items() if e["class"] == "plumb")
n = len(cmds) - len(plumb)
assert n == 82, n
# Home Sentinel app (S4): the local push channel, bound to the caller's own registered device
for t in ("mobile_app/push_notification_channel", "mobile_app/push_notification_confirm"):
    cmds[t] = {"class": "app_push", "roles": ["owner", "adult", "child", "guest"], "phase": "P4", "row": "Notifications (app)", "source": "s4"}
events = ["area_registry_updated", "category_registry_updated", "component_loaded", "core_config_updated",
          "device_registry_updated", "entity_registry_updated", "floor_registry_updated", "label_registry_updated",
          "logging_changed", "lovelace_updated", "panels_updated", "repairs_issue_registry_updated",
          "service_registered", "service_removed", "themes_updated"]
household = [e for e in events if e not in ("logging_changed", "repairs_issue_registry_updated")]
# P5 (TEZ-675, TEZ-672 plan rev 1 section 2): HA Assist commands are `never` for every client session; the Sentinel Agent
# uses hub_mgmt/agent_* in-process instead. Their S3 rows stay in `commands` as the capture record.
refused_prefixes = ["cloud/", "http/config", "supervisor/", "hassio/", "auth/delete_all_refresh_tokens",
                    "assist_pipeline/", "conversation/", "homeassistant/expose_", "wyoming/"]
prefix_allow = []
version, source = "1.0", "TEZ-640 S3 capture (17 scenarios, 83 commands) + v0; G1 decisions 3 and 4 (1 Dec 2026)"
if p3:
    # G-1: traces hold states and variables of every entity a rule touched -> owner and support only
    for t in ("trace/list", "trace/contexts"):
        cmds[t].update(roles=["owner", "support"])
    # G-2: blueprint/list is configuration, not household data
    cmds["blueprint/list"].update(roles=["owner", "support"])
    # G-3: the two catalog subscriptions are used by neither the portal (own catalog) nor the app -> refused
    for t in ("trigger_platforms/subscribe", "condition_platforms/subscribe"):
        refused[t] = cmds.pop(t)["row"].replace("Unmapped (G1 decision 4)", "Automations") + " (P3 G-3: not used)"
    # G-4: blueprint/import makes HA fetch from an outside URL; every blueprint/ write is refused, blueprint/list stays
    refused["blueprint/import"] = "Blueprints (P3 G-4: outside fetch)"
    refused_prefixes.append("blueprint/")
    prefix_allow.append("blueprint/list")
    # G-5 is rule R6 in rules.py (code, not data). G-6: validate_config belongs to the automation row
    cmds["validate_config"].update(phase="P3")
    for t in ("trace/list", "trace/contexts", "blueprint/list", "validate_config"):
        cmds[t]["source"] += "+p3-0"
    # G-7: no editor command on the app path. Editing is portal-only (hub_mgmt runs these in-process).
    editor = {t for t in p3["in_process"] if t.split("/")[0] in (
        "automation", "script", "input_boolean", "input_number", "input_select", "input_text", "input_datetime",
        "input_button", "counter", "timer", "schedule", "device_automation")} | {
        "blueprint/save", "blueprint/delete", "blueprint/substitute", "execute_script"}
    bad = sorted(t for t in editor if t in cmds)
    assert not bad, f"G-7: editor commands on the app path: {bad}"
    # Every command the HA editors used (dynamic) or can use (bundle) is accounted for: served, refused,
    # in-process only (portal path) or not used. A new type here means: stop and ask (plan 3.2).
    def refused_now(t):
        return t in refused or (t not in prefix_allow and any(t.startswith(x) for x in refused_prefixes))
    seen = set(p3["observed_ws"]) | set(p3["bundle_ws"])
    loose = sorted(t for t in seen if not (t in cmds or refused_now(t) or t in p3["in_process"] or t in p3["not_used"]))
    assert not loose, f"P3-0 types with no decision: {loose}"
    n = sum(e["class"] not in ("plumb", "app_push") for e in cmds.values())
    assert n == 80 and len(refused) == 6, (n, len(refused))
    version = "1.1"
    source += f"; {p3['source']}; TEZ-670 plan rev 1 section 3.4 G-1 ... G-7 (15 Dec 2026)"
out = {
    "version": version,
    "ha_versions": ["2026.11.3", "2026.12.1"],  # 2026.12.1: tools/diff_ha_ws_commands.py (TEZ-587)
    "source": source,
    "counts": {"commands": n, "plumbing": len(plumb), "app": 2, "refused": len(refused)},
    "refused": dict(sorted(refused.items())),
    "refused_prefixes": refused_prefixes,
    "event_types": {"owner": events, "support": events, "adult": events, "agent": events, "child": household, "guest": household},
    "scoped_event_types": ["entity_registry_updated", "device_registry_updated"],
    "commands": dict(sorted(cmds.items())),
}
if prefix_allow:
    out["refused_prefix_allow"] = prefix_allow
json.dump(out, open(sys.argv[2], "w"), indent=1)
print(out["counts"])
