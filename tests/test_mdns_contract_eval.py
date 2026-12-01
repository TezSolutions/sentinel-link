"""Unit tests for tests/contract/mdns/contract.py (the mDNS contract-test evaluator). TEZ-669."""
import importlib.util
import json
import pathlib

import pytest

SRC = pathlib.Path(__file__).resolve().parent / "contract" / "mdns" / "contract.py"
if not SRC.exists():     # the image ships tests/ without tests/contract (build-host only)
    pytest.skip("contract kit not present", allow_module_level=True)
spec = importlib.util.spec_from_file_location("contract_t", SRC)
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

HA = c.HA_TYPE
SL = c.SL_TYPE
NODE = "Sentinel box"
OWN_HA = f"TEZ669 contract.{HA}"
PIN = "sha256/" + "B" * 43 + "="
V4 = "192.168.0.186"


def resp(t, rrs, d="out"):
    return {"t": t, "dir": d, "msg": {"qr": True, "q": [], "rr": rrs}}


def query(t, names, rrs=(), d="out"):
    return {"t": t, "dir": d, "msg": {"qr": False, "q": [{"name": n, "type": "PTR"} for n in names], "rr": list(rrs)}}


def rr(name, typ, data, ttl=120):
    return {"sec": "an", "name": name, "type": typ, "ttl": ttl, "data": data}


def sl_announce(t, fp=PIN, addrs=(V4,)):
    inst = f"{NODE}.{SL}"
    txt = ["api=/api/sentinel_link/v1", "ver=1.9.2", "id=box", "proto=https"] + ([f"fp={fp}"] if fp else [])
    return resp(t, [rr(SL, "PTR", inst, 4500), rr(inst, "SRV", {"port": 443, "target": "box.local."}),
                    rr(inst, "TXT", txt)] + [rr("box.local.", "AAAA" if ":" in a else "A", a) for a in addrs])


def write_run(tmp, name, rows, log="", shim=None, browses=None):
    with open(tmp / f"sniff-{name}.jsonl", "w") as f:
        f.write(json.dumps({"t": 0, "event": "listen-start"}) + "\n")
        for r in rows:
            f.write(json.dumps(r) + "\n")
    (tmp / f"run-{name}.txt").write_text(log + f"\nEXPECTED_PIN {PIN}\nNODE_ADDR {V4} fe80::1\n"
                                         'ZC {"services": 9, "types": {}, "fakes": {"a": true, "b": true, "c": true}, "own": []}\n')
    (tmp / f"shim-{name}.txt").write_text("SHIMCHECK " + json.dumps(shim or {"ok": True, "present": True, "call_site": True}))
    for i, b in enumerate(browses if browses is not None else [{"instances": [], "ha_from_node": [],
                          "sentinel": {"seen": True, "txt": {"fp": PIN}, "addresses": [V4]}}]):
        (tmp / f"browse-{name}-{i}.txt").write_text("BROWSE " + json.dumps(b))


GOOD_LOG = ("route B: shim loaded, patched=True\nSentinel Link discovery advertised as Sentinel box on port 443\n")


def periodic_rows():
    return [sl_announce(t) for t in (10, 10.3, 10.9, 70, 70.2, 130, 130.4, 190)]


def test_all_pass(tmp_path):
    write_run(tmp_path, "ok", periodic_rows() + [query(20, [HA])], GOOD_LOG)      # browsing HA's type is fine
    r = c.evaluate(str(tmp_path), "ok")
    assert r["all_pass"], r
    assert r["periodic"]["unsolicited_bursts_at_s"] == [10, 70, 130, 190]


def test_ha_advertised_fails_t1(tmp_path):
    rows = periodic_rows() + [resp(6, [rr(HA, "PTR", OWN_HA, 4500)])]
    write_run(tmp_path, "adv", rows, GOOD_LOG)
    assert not c.evaluate(str(tmp_path), "adv")["t1_no_ha_service"]["pass"]


def test_own_instance_in_known_answers_fails_t1(tmp_path):
    write_run(tmp_path, "ka", periodic_rows() + [query(6, [HA], [rr(HA, "PTR", OWN_HA)])], GOOD_LOG)
    assert c.evaluate(str(tmp_path), "ka")["t1_no_ha_service"]["wire_ha_probes"] == 1


def test_other_hub_in_known_answers_is_browsing(tmp_path):
    write_run(tmp_path, "other", periodic_rows() + [query(6, [HA], [rr(HA, "PTR", f"Demo.{HA}")])], GOOD_LOG)
    assert c.evaluate(str(tmp_path), "other")["t1_no_ha_service"]["pass"]


def test_route_a_withdrawal_fails_t1(tmp_path):
    write_run(tmp_path, "ra", periodic_rows(), GOOD_LOG + "route A: X was registered (patched=True); withdrawn\n")
    assert not c.evaluate(str(tmp_path), "ra")["t1_no_ha_service"]["pass"]


def test_docker_bridge_address_fails_t2(tmp_path):
    rows = [sl_announce(t, addrs=(V4, "172.17.0.1")) for t in (10, 70, 130, 190)]
    write_run(tmp_path, "br", rows, GOOD_LOG)
    r = c.evaluate(str(tmp_path), "br")["t2_sentinel_seen"]
    assert not r["pass"] and r["non_lan_addresses"] == ["172.17.0.1"]


def test_missing_or_wrong_pin_fails_t2(tmp_path):
    write_run(tmp_path, "nofp", [sl_announce(t, fp=None) for t in (10, 70, 130, 190)], GOOD_LOG)
    assert not c.evaluate(str(tmp_path), "nofp")["t2_sentinel_seen"]["fp_matches_tls"]


def test_answers_to_queries_are_not_periodic(tmp_path):
    rows = [sl_announce(10)]
    for t in (70, 130, 190):
        rows += [query(t - 0.1, [SL], d="in"), sl_announce(t)]
    write_run(tmp_path, "ans", rows, GOOD_LOG)
    assert not c.evaluate(str(tmp_path), "ans")["periodic"]["pass"]


def test_fake_missing_and_shim_fail(tmp_path):
    write_run(tmp_path, "f", periodic_rows(), GOOD_LOG, shim={"ok": False, "present": False})
    (tmp_path / "run-f.txt").write_text(GOOD_LOG + f"EXPECTED_PIN {PIN}\nNODE_ADDR {V4}\n"
                                        'ZC {"fakes": {"a": true, "b": false}}\n')
    r = c.evaluate(str(tmp_path), "f")
    assert not r["t3_discovery"]["pass"] and not r["t4_shim_call_site"]["pass"] and not r["all_pass"]
