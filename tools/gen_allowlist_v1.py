"""Build sentinel_link/gateway/allowlist_v1.json from S3's allowlist-v1.json (TEZ-640 S3, G1 decisions 3 and 4)."""
import json, sys
src = json.load(open(sys.argv[1]))["allowlist_v1"]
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
out = {
    "version": "1.0",
    "ha_versions": ["2026.11.3", "2026.12.1"],  # 2026.12.1: tools/diff_ha_ws_commands.py (TEZ-587)
    "source": "TEZ-640 S3 capture (17 scenarios, 83 commands) + v0; G1 decisions 3 and 4 (1 Dec 2026)",
    "counts": {"commands": n, "plumbing": len(plumb), "app": 2, "refused": len(refused)},
    "refused": refused,
    # P5 (TEZ-675, TEZ-672 plan rev 1 section 2): HA Assist commands are `never` for every client session; the Sentinel Agent
    # uses hub_mgmt/agent_* in-process instead. Their S3 rows stay in `commands` as the capture record.
    "refused_prefixes": ["cloud/", "http/config", "supervisor/", "hassio/", "auth/delete_all_refresh_tokens",
                         "assist_pipeline/", "conversation/", "homeassistant/expose_", "wyoming/"],
    "event_types": {"owner": events, "support": events, "adult": events, "agent": events, "child": household, "guest": household},
    "scoped_event_types": ["entity_registry_updated", "device_registry_updated"],
    "commands": dict(sorted(cmds.items())),
}
json.dump(out, open(sys.argv[2], "w"), indent=1)
print(out["counts"])
