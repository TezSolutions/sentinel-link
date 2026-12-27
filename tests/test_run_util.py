"""Runs from HA traces (TEZ-670 plan rev 1, 3.2 and 4.2; TEZ-673). Pure Python, no HA."""
import importlib.util
import json
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("run_util_t", ROOT / "custom_components/hub_mgmt/run_util.py")
ru = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ru)

MODEL = {
    "when": [{"id": "when.0", "key": "state", "args": {"entity_id": "binary_sensor.door", "to": "on"}}],
    "only_if": [{"id": "only_if.0", "key": "any_of", "args": {}, "children": [
        {"id": "only_if.0.children.0", "key": "presence_is", "args": {"entity_id": "person.a", "state": "home"}}]}],
    "then": [
        {"id": "then.0", "key": "device", "args": {"entity_id": "light.hall", "command": "turn_on"}},
        {"id": "then.1", "key": "if", "args": {},
         "if": [{"id": "then.1.if.0", "key": "state_is", "args": {"entity_id": "lock.front", "state": "unlocked"}}],
         "then": [{"id": "then.1.then.0", "key": "device", "args": {"entity_id": "lock.front", "command": "lock"}}],
         "else": [{"id": "then.1.else.0", "key": "stop", "args": {}}]},
        {"id": "then.2", "key": "repeat", "args": {"count": 2},
         "do": [{"id": "then.2.do.0", "key": "wait", "args": {"seconds": 5}}]},
    ],
}


@pytest.mark.parametrize("path, bid", [
    ("trigger/0", "when.0"), ("condition/0", "only_if.0"), ("condition/0/conditions/0", "only_if.0.children.0"),
    ("action/0", "then.0"), ("sequence/0", "then.0"), ("action/1/if", "then.1"),
    ("action/1/if/condition/0", "then.1.if.0"), ("action/1/then/0", "then.1.then.0"),
    ("action/1/else/0", "then.1.else.0"), ("action/2/repeat", "then.2"), ("action/2/repeat/sequence/0", "then.2.do.0"),
    ("action/0/choose/0", None), ("variables", None), ("trigger", None), ("action/x", None), ("stop", None),
])
def test_block_id(path, bid):
    assert ru.block_id(path) == bid


def test_steps_mapping_and_sanitiser():
    secret = "Error rendering template: homeassistant persistent_notification 'secret_var' 192.168.1.9"
    trace = {
        "trigger/0": [{"path": "trigger/0", "timestamp": "2026-12-15T07:00:00+00:00",
                       "changed_variables": {"trigger": {"entity_id": "binary_sensor.door"}, "this": {"x": 1}}}],
        "condition/0": [{"path": "condition/0", "timestamp": "2026-12-15T07:00:00.100000+00:00", "result": {"result": True}}],
        "action/0": [{"path": "action/0", "timestamp": "2026-12-15T07:00:00.200000+00:00",
                      "result": {"params": {"domain": "light", "service": "turn_on"}}}],
        "action/1/if/condition/0": [{"path": "action/1/if/condition/0", "timestamp": "2026-12-15T07:00:00.300000+00:00",
                                     "result": {"result": False, "state": "locked"}}],
        "action/1/else/0": [{"path": "action/1/else/0", "timestamp": "2026-12-15T07:00:00.400000+00:00",
                             "error": secret}],
        "action/9/choose/0": [{"path": "x", "timestamp": "2026-12-15T07:00:01+00:00"}],
    }
    changed = [("2026-12-15T07:00:00.250000+00:00", "Hall light")]
    st = ru.steps(trace, MODEL, changed)
    assert [s["path"] for s in st] == ["when.0", "only_if.0", "then.0", "then.1.if.0", "then.1.else.0"]
    assert [s["state"] for s in st] == ["ok", "ok", "ok", "skip", "fail"]
    assert st[3]["kind"] == "only_if" and st[2]["kind"] == "then" and st[0]["kind"] == "when"
    assert st[2]["changed"] == ["Hall light"] and st[2]["key"] == "device"
    assert st[4]["error_key"] == "step_failed"
    blob = json.dumps(st)
    for word in ("homeassistant", "persistent_notification", "secret_var", "192.168", "changed_variables", "params",
                 "this"):
        assert word not in blob


@pytest.mark.parametrize("text, key", [
    ("Action light.turn_onx not found", "command_unknown"), ("Unable to find service foo.bar", "command_unknown"),
    ("Entity light.x is unavailable", "device_unavailable"), ("Timeout while waiting", "timeout"),
    ("Entity does not support this service.", "not_supported"), ("expected float for dictionary value", "bad_value"),
    ("something odd happened", "step_failed"), (None, "step_failed"),
])
def test_error_keys(text, key):
    assert ru.error_key(text) == key


def test_run_row():
    short = {"run_id": "abc", "state": "stopped", "script_execution": "failed_conditions", "trigger": "state of x",
             "timestamp": {"start": "2026-12-15T07:00:00+00:00", "finish": "2026-12-15T07:00:01+00:00"},
             "error": "secret text", "domain": "automation", "item_id": "1"}
    row = ru.run_row(short, {"id": "when.0", "key": "state", "args": {}})
    assert row == {"run_id": "abc", "started": "2026-12-15T07:00:00+00:00", "finished": "2026-12-15T07:00:01+00:00",
                   "trigger": {"id": "when.0", "key": "state", "args": {}}, "result": "skipped"}
    assert ru.run_row({**short, "not_triggered": True}) is None
    assert ru.run_row({**short, "script_execution": "finished"})["result"] == "failed"   # finished but with an error
    assert ru.run_row({**short, "script_execution": None, "state": "running"})["result"] == "running"
    assert ru.run_row({**short, "script_execution": "weird_new_value"})["result"] == "other"


def test_trigger_of():
    assert ru.trigger_of({"trigger/0": [{}], "action/0": [{}]}, MODEL)["key"] == "state"
    assert ru.trigger_of({"action/0": [{}]}, MODEL) is None
    assert ru.trigger_of({"trigger/3": [{}]}, MODEL) == {"id": "when.3", "key": None, "args": {}}


def test_if_step_is_one_row():
    at = "2026-12-27T03:18:2%d+00:00"
    model = {"then": [{"key": "if", "if": [{"key": "state_is", "args": {}}], "then": [{"key": "device", "args": {}}]}]}
    trace = {"action/0": [{"timestamp": at % 1}], "action/0/if": [{"timestamp": at % 2, "result": {"choice": "then"}}],
             "action/0/if/condition/0": [{"timestamp": at % 3, "result": {"result": True}}],
             "action/0/then/0": [{"timestamp": at % 4}]}
    assert [r["path"] for r in ru.steps(trace, model)] == ["then.0", "then.0.if.0", "then.0.then.0"]
    del trace["action/0"]
    assert [r["path"] for r in ru.steps(trace, model)][0] == "then.0"
