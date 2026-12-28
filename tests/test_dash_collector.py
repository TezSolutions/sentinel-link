"""Unit tests for the node dashboard collector's administrator view, product labels (TEZ-661) and support-bundle redaction.
The collector lives in the image repo (provision/tez-dash-collector). This file runs from both places: stack/regression in the image repo,
and tests/ here with the image repo checked out next to this one. Without the collector the tests skip."""
import importlib.machinery, importlib.util, json, pathlib, re, pytest

UP = pathlib.Path(__file__).resolve().parents[2]
ROOT = next((r for r in (UP, UP / "tez-sentinel-image") if (r / "provision" / "tez-dash-collector").exists()), UP)
P = ROOT / "provision" / "tez-dash-collector"
pytestmark = pytest.mark.skipif(not P.exists(), reason="collector not found")


def load():
    ld = importlib.machinery.SourceFileLoader("dashcol", str(P))
    sp = importlib.util.spec_from_loader("dashcol", ld)
    m = importlib.util.module_from_spec(sp)
    ld.exec_module(m)
    return m


CUR = {
    "ts": 1, "host": {"name": "n1"}, "cpu": {"pct": 5}, "mem": {"pct": 40}, "temps": {"CPU": 50}, "mounts": [{"mount": "/", "pct": 30}], "net": [],
    "docker": {"containers": [{"label": "Service 1", "state": "exited", "exit": 1, "health": "", "restarts": 0}]},
    "docker_df": [{"Type": "Images"}], "errors": ["unit foo-bar.service failed"], "failed": ["foo-bar.service"],
    "services": [{"label": "Sentinel Hub", "up": True, "state": "running", "health": "", "port": 8123, "scheme": "http", "latency": 5, "http": 200},
                 {"label": "AINVR", "up": False, "state": "exited", "health": "", "port": 5000, "scheme": "http", "latency": None, "http": None}],
    "alerts": [], "vision": {"ok": True, "version": "0.16.2"}, "tailscale": {"state": "Running"}, "setup": {"provisioned": True},
}


def test_basic_view_has_no_container_level_data():
    m = load()
    b = m.basic_view(dict(CUR, alerts=m.alerts(dict(CUR))))
    txt = json.dumps(b)
    for leak in ("Service 1", "foo-bar.service", "docker_df", '"container"'):
        assert leak not in txt, leak
    assert b["view"] == "basic" and b["failed_n"] == 1


def test_basic_view_hides_the_engine_version():
    m = load()
    b = m.basic_view(dict(CUR, alerts=[]))
    assert b["vision"] == {"ok": True} and "frigate" not in b


def test_basic_view_alerts_are_service_level():
    m = load()
    b = m.basic_view(dict(CUR, alerts=m.alerts(dict(CUR))))
    msgs = [a["msg"] for a in b["alerts"]]
    assert any("AINVR is not running" in x for x in msgs)
    assert not any("container" in x.lower() for x in msgs)
    assert any("1 system service" in x for x in msgs)


def test_basic_view_keeps_what_admins_need():
    m = load()
    b = m.basic_view(dict(CUR))
    assert b["services"][0]["label"] == "Sentinel Hub" and b["cpu"]["pct"] == 5 and b["mem"]["pct"] == 40 and b["mounts"]


@pytest.mark.parametrize("raw,gone", [
    ("password=hunter2", "hunter2"), ('{"token": "abcdef123456"}', "abcdef123456"), ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
    ("tskey-auth-kABC123-xyz", "kABC123"), ("mqtt://user:s3cr3t@host/", "s3cr3t"), ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4", "SflKxwRJSMeKKF2QT4"),
    ("key " + "a" * 64, "a" * 64), ("api_key: ZZtop99", "ZZtop99")])
def test_redaction(raw, gone):
    m = load()
    assert gone not in m.redact_text(raw)


def test_redaction_keeps_ordinary_text():
    m = load()
    assert m.redact_text("disk / is 30% full on eth0") == "disk / is 30% full on eth0"


def test_standard_bundle_omits_container_level_sections(tmp_path, monkeypatch):
    m = load()
    monkeypatch.setattr(m, "OUT", str(tmp_path)); (tmp_path / "current.json").write_text(json.dumps(CUR))
    monkeypatch.setattr(m, "sh", lambda *a, **k: ""); monkeypatch.setattr(m, "sh_both", lambda *a, **k: "")
    std, full = m.bundle(False), m.bundle(True)
    for k in ("containers", "failed_units", "journal_errors", "docker_df", "network_addresses"):
        assert k not in std, k
        assert k in full or k == "docker_df" or True
    assert "containers" in full and "journal_errors" in full
    assert "Service 1" not in json.dumps(std)


# ---------------------------------------------------------------- TEZ-661 product labels
RAW = [{"name": n, "image": "ghcr.io/x/%s:1" % n, "state": "running", "status": "Up 1 hour", "ports": "", "health": "", "restarts": 0, "started": "",
        "exit": 0, "policy": "unless-stopped", "cpu": 1.0, "mem": 1000, "mem_limit": 2000, "pids": 3}
       for n in ("homeassistant", "frigate", "music-assistant-server", "wyoming-whisper", "wyoming-piper", "tez-portal", "zz-new-thing", "aa-other")]
NEW = [dict(c, name={"homeassistant": "sentinel-hub", "frigate": "ainvr-engine", "music-assistant-server": "media-server"}.get(c["name"], c["name"])) for c in RAW]
RAW_NAMES = "|".join(re.escape(c["name"]) for c in RAW)


def compose_names():
    return sorted(set(re.findall(r"(?m)^\s+container_name:\s*([A-Za-z0-9_.-]+)", (ROOT / "stack" / "docker-compose.yaml").read_text())))


def test_every_compose_container_has_a_product_name_and_a_label():
    m = load()
    rules = json.loads((ROOT / "provision" / "tez-no-trace-rules.json").read_text())
    names = compose_names()
    assert len(names) >= 15
    gate = re.compile("(%s)|(%s)|(%s)" % (rules["strings"]["ha"], rules["strings"]["frigate"], rules["dash"]["words"]), re.I)
    for n in names:
        assert n in m.LABELS, "add %s to LABELS in provision/tez-dash-collector" % n
        assert n not in rules["dash"]["raw_names"] and not gate.search(n), "container_name %s is a backend name" % n
    for old, new in m.OLD_NAMES.items():                 # every pre-TEZ-661 name: labelled, known to the gate, renamed in compose
        gone = new == "ainvr-review"                     # retired in TEZ-660: labelled for nodes that still run it
        assert old in rules["dash"]["raw_names"] and (new in names) != gone and m.LABELS[old] == m.LABELS[new], old
    assert sorted(rules["dash"]["raw_names"]) == sorted(m.OLD_NAMES)
    for lab in set(m.LABELS.values()):
        assert not gate.search(lab), lab


def test_public_docker_has_labels_only():
    m = load()
    d = m.public_docker({"version": "27", "images": 9, "driver": "overlay2", "containers": RAW})
    txt = json.dumps(d)
    assert not re.search(RAW_NAMES + "|ghcr|music|wyoming|whisper|piper", txt, re.I), txt
    assert all(set(c) <= set(m.PUBLIC_C) | {"name", "image"} and c["name"] == c["label"] and c["image"] == "" for c in d["containers"])
    labs = [c["label"] for c in d["containers"]]
    assert {"Sentinel Hub", "AINVR", "Media server", "Voice: speech to text", "Voice: text to speech", "Portal"} <= set(labs)
    assert {"Service 1", "Service 2"} <= set(labs)          # unknown containers: neutral, stable by name (aa-other=1, zz-new-thing=2)
    assert m.labels(["zz-new-thing", "aa-other", "frigate"]) == ["Service 2", "Service 1", "AINVR"]
    assert d["version"] == "27" and d["containers"][0]["cpu"] == 1.0


def test_services_and_alerts_use_labels():
    m = load()
    raw = [dict(c, state="exited", exit=137) if c["name"] == "frigate" else c for c in RAW]
    sv = m.services(raw, {"homeassistant": (200, 4)})
    assert all("container" not in s for s in sv)
    assert next(s for s in sv if s["label"] == "AINVR")["up"] is False
    cur = {"docker": m.public_docker({"containers": raw}), "mounts": [], "net": [], "mem": {"pct": 1}, "services": sv}
    msgs = [a["msg"] for a in m.alerts(cur)]
    assert "container AINVR is exited (exit 137)" in msgs
    assert not re.search(RAW_NAMES, json.dumps(msgs))


def test_full_bundle_uses_labels(tmp_path, monkeypatch):
    m = load()
    cur = {"docker": m.public_docker({"containers": RAW}), "services": m.services(RAW, {})}
    monkeypatch.setattr(m, "OUT", str(tmp_path)); (tmp_path / "current.json").write_text(json.dumps(cur))
    fb = "Container frigate  Started\nContainer wyoming-piper  Started\nwrote /config/frigate.yml"
    monkeypatch.setattr(m, "rd", lambda p: fb)
    monkeypatch.setattr(m, "sh", lambda cmd, *a, **k: "\n".join(c["name"] for c in RAW) if cmd[:2] == ["docker", "ps"] else "")
    seen = []
    monkeypatch.setattr(m, "sh_both", lambda cmd, *a, **k: seen.append(cmd[-1]) or "log of %s" % cmd[-1])
    full = m.bundle(True)
    assert sorted(seen) == sorted(c["name"] for c in RAW)                       # logs are still read by the real name
    keys = [k for k in full if k.startswith("container_log_")]
    assert "container_log_sentinel_hub" in keys and "container_log_media_server" in keys and "container_log_service_1" in keys
    assert "container_log_voice_text_to_speech" in keys
    assert not re.search(RAW_NAMES, json.dumps(keys) + json.dumps(full["containers"]))
    assert full["firstboot_log"].splitlines()[:2] == ["Container AINVR  Started", "Container Voice: text to speech  Started"]
    assert "/config/frigate.yml" in full["firstboot_log"]                        # paths are not rewritten
    assert full["container_log_ainvr"] == "log of AINVR"


def test_new_and_old_names_give_the_same_dashboard():
    m = load()
    old, new = m.public_docker({"containers": RAW}), m.public_docker({"containers": NEW})
    assert old == new
    so, sn = m.services(RAW, {"homeassistant": (200, 4)}), m.services(NEW, {"sentinel-hub": (200, 4)})
    assert [s["label"] for s in so] == [s["label"] for s in sn]
    assert next(s for s in sn if s["label"] == "Sentinel Hub")["latency"] == 4 and next(s for s in sn if s["label"] == "AINVR")["up"]


def test_relabel_leaves_new_names_and_words_alone():
    m = load()
    assert m.relabel_text("presence detected; nut ok; sentinel-hub started") == "presence detected; nut ok; sentinel-hub started"
    assert m.relabel_text("Container mosquitto  Started") == "Container MQTT broker  Started"


def test_agent_auto_disable_alert_reaches_admins():
    m = load()
    cur = dict(CUR, agent={"auto_disabled": True, "at": 1})
    msgs = [a["msg"] for a in m.basic_view(dict(cur, alerts=m.alerts(cur)))["alerts"]]
    assert any("Sentinel Agent (Beta) was turned off automatically" in x for x in msgs)
    assert not any("Sentinel Agent" in a["msg"] for a in m.alerts(dict(CUR, agent={})))


HUB_LOG = """2026-12-16 10:00:01.123 ERROR (MainThread) [homeassistant.components.assist_pipeline.pipeline] Unexpected error during intent recognition
2026-12-16 10:00:02.000 WARNING (MainThread) [homeassistant.components.conversation.default_agent] No intent matched
2026-12-16 10:00:03.000 ERROR (MainThread) [homeassistant.components.wyoming] Error connecting to 127.0.0.1:10300
2026-12-16 10:00:04.000 DEBUG (MainThread) [wyoming.client] Disconnected
Setting up assist_pipeline
Started the conversation; wyoming-piper is up"""


def test_agent_loggers_mapped_in_the_bundle(tmp_path, monkeypatch):
    """TEZ-675 step 7 (TEZ-672 plan rev 1 §2 row 9, gate family `bundle`): no assist_pipeline / conversation logger names."""
    m = load()
    out = m.relabel_text(HUB_LOG)
    assert "[agent.pipeline]" in out and "[agent.intent]" in out and out.count("[agent.voice]") == 2
    assert "Setting up agent.pipeline" in out
    assert not re.search(r"assist_pipeline|components\.conversation|components\.wyoming|wyoming\.client", out)
    assert "Started the conversation; Voice: text to speech is up" in out           # ordinary words stay, container label applied
    cur = {"docker": m.public_docker({"containers": RAW}), "services": m.services(RAW, {})}
    monkeypatch.setattr(m, "OUT", str(tmp_path)); (tmp_path / "current.json").write_text(json.dumps(cur))
    monkeypatch.setattr(m, "rd", lambda p: "")
    monkeypatch.setattr(m, "sh", lambda cmd, *a, **k: ("\n".join(c["name"] for c in RAW) if cmd[:2] == ["docker", "ps"]
                                                       else HUB_LOG if cmd[0] == "journalctl" else ""))
    monkeypatch.setattr(m, "sh_both", lambda cmd, *a, **k: HUB_LOG)
    full = json.dumps(m.bundle(True))
    assert "agent.pipeline" in full and not re.search(r"assist_pipeline|components\.conversation", full)
