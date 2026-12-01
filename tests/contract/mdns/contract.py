"""TEZ-669 mDNS contract tests: evaluate one capture run. Standard library only.

  python3 -I contract.py <results dir> <run name>

Reads, from <results dir>:
  sniff-<run>.jsonl      wire view inside the test container (every UDP 5353 frame on its LAN NIC,
                         both directions, from before HA starts until after the window)
  run-<run>.txt          the p1mdns-run job log (HA's own view, log lines, EXPECTED_PIN, NODE_ADDR)
  shim-<run>.txt         the p1mdns-run shimcheck job log (SHIMCHECK line)
  browse-<run>-*.txt     phone-style DNS-SD browses from a LAN host (BROWSE lines)

The four contract tests (plan P1-2, S2 F3):
  1 no_ha_service      zero _home-assistant._tcp records sent by the node, from start-up (no probes,
                       announcements or goodbyes); no browse sees it from the node; shim log patched=True
                       and no route A withdrawal
  2 sentinel_seen      _sentinel._tcp announced on the wire and seen by every browse, TXT carries the
                       expected TLS pin (fp) and only the allowed keys, addresses are the node's LAN
                       addresses only (never a Docker bridge)
  3 discovery          HA's own zeroconf view sees all three unicast fakes (ESPHome, Shelly, Cast)
  4 shim_call_site     the shim's target is present in the candidate image and still reached from the
                       built-in setup by a global lookup
Also reported (pass rule item 5): periodic announcements of _sentinel._tcp.

Prints a table and one "CONTRACT {json}" line. Exit 0 only when all four pass and the periodic check
passes.
"""
from __future__ import annotations

import glob
import ipaddress
import json
import os
import re
import sys

HA_TYPE = "_home-assistant._tcp.local."
SL_TYPE = "_sentinel._tcp.local."
TXT_ALLOWED = {"api", "ver", "id", "proto", "fp"}
PIN_RE = re.compile(r"^sha256/[A-Za-z0-9+/]{43}=$")
ANNOUNCE_EVERY = 60.0


def _rows(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    out = []
    for line in open(path):
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def _lines(path: str) -> str:
    return open(path, errors="replace").read() if os.path.exists(path) else ""


def _tagged(text: str, tag: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        i = line.find(tag + " {")
        if i >= 0:
            try:
                out.append(json.loads(line[i + len(tag) + 1:]))
            except ValueError:
                pass
    return out


def _mentions_ha(rr: dict) -> bool:
    return rr["name"] == HA_TYPE or rr["name"].endswith("." + HA_TYPE) or (
        rr["type"] == "PTR" and isinstance(rr["data"], str) and rr["data"].endswith("." + HA_TYPE))


def _is_bad_addr(a: str) -> bool:
    ip = ipaddress.ip_address(a.split("%")[0])
    return ip.is_loopback or (ip.version == 4 and ip in ipaddress.ip_network("172.16.0.0/12")) or ip.is_unspecified


def wire(rows: list[dict], node_label: str, ha_label: str = "TEZ669 contract") -> dict:
    """What the node sent, from the in-container capture."""
    sl_inst = f"{node_label}.{SL_TYPE}"
    out = {"ha_records": 0, "ha_probes": 0, "sl_announce_times": [], "sl_txt": None, "sl_addresses": set(),
           "sl_goodbyes": 0, "frames_out": 0}
    start = next((r["t"] for r in rows if r.get("event") == "listen-start"), rows[0]["t"] if rows else 0)
    last_query = -1e9
    for r in rows:
        m = r.get("msg")
        if not m or "rr" not in m:
            continue
        if r.get("dir") == "in" and not m.get("qr") and any(SL_TYPE.rstrip(".") in q["name"] for q in m.get("q", [])):
            last_query = r["t"]
        if r.get("dir") != "out":
            continue
        out["frames_out"] += 1
        if not m.get("qr"):
            # a query from the node: browsing HA's type is fine (known answers may list other hubs), but any
            # mention of the node's OWN HA instance (probe question, authority or known answer) discloses it
            own = f"{ha_label}.{HA_TYPE}"
            if any(q["name"] == own for q in m.get("q", [])) or any(
                    rr["name"] == own or (rr["type"] == "PTR" and rr["data"] == own) for rr in m["rr"]):
                out["ha_probes"] += 1
        else:
            out["ha_records"] += sum(1 for rr in m["rr"] if _mentions_ha(rr))
        if not m.get("qr"):
            continue
        targets = set()
        for rr in m["rr"]:
            if rr["type"] == "PTR" and rr["name"] == SL_TYPE and rr["data"] == sl_inst:
                if rr["ttl"] == 0:
                    out["sl_goodbyes"] += 1
                else:
                    unsolicited = (r["t"] - last_query) > 1.0
                    out["sl_announce_times"].append((round(r["t"] - start, 2), unsolicited))
            if rr["name"] == sl_inst and rr["type"] == "TXT" and rr["ttl"] > 0:
                out["sl_txt"] = dict(x.split("=", 1) if "=" in x else (x, "") for x in rr["data"])
            if rr["name"] == sl_inst and rr["type"] == "SRV":
                targets.add(rr["data"]["target"])
        for rr in m["rr"]:
            if rr["type"] in ("A", "AAAA") and rr["name"] in targets and rr["ttl"] > 0:
                out["sl_addresses"].add(rr["data"])
    out["sl_addresses"] = sorted(out["sl_addresses"])
    return out


def bursts(times: list[float], gap: float = 5.0) -> list[float]:
    """Start times of announcement bursts (a burst = sends less than <gap> s apart)."""
    starts: list[float] = []
    last = None
    for t in sorted(times):
        if last is None or t - last > gap:
            starts.append(t)
        last = t
    return starts


def evaluate(res: str, run: str, node_label: str | None = None, ha_label: str = "TEZ669 contract") -> dict:
    log = _lines(os.path.join(res, f"run-{run}.txt"))
    shim = _tagged(_lines(os.path.join(res, f"shim-{run}.txt")), "SHIMCHECK")
    zc = _tagged(log, "ZC")
    browses = []
    for p in sorted(glob.glob(os.path.join(res, f"browse-{run}-*.txt"))):
        browses += _tagged(_lines(p), "BROWSE")
    m = re.search(r"EXPECTED_PIN (\S+)", log)
    expected_pin = m.group(1) if m else None
    m = re.search(r"NODE_ADDR (\S+)(?: (\S+))?", log)
    node_v4 = m.group(1) if m else None
    node_v6 = (m.group(2) if m and m.group(2) else None)
    if node_label is None:
        m = re.search(r"Sentinel Link discovery advertised as (Sentinel [a-z0-9-]+)", log)
        node_label = m.group(1) if m else "Sentinel"
    w = wire(_rows(os.path.join(res, f"sniff-{run}.jsonl")), node_label, ha_label)

    r: dict = {"run": run, "node_label": node_label, "expected_pin": expected_pin, "node_v4": node_v4}

    patched = "route B: shim loaded, patched=True" in log
    withdrawn = "was registered (patched=" in log
    ha_browse = [b for b in browses if b.get("ha_from_node")]
    r["t1_no_ha_service"] = {
        "pass": patched and not withdrawn and w["ha_records"] == 0 and w["ha_probes"] == 0 and not ha_browse and bool(browses),
        "wire_ha_records": w["ha_records"], "wire_ha_probes": w["ha_probes"], "shim_patched_log": patched,
        "route_a_withdrawals": withdrawn, "browses_seeing_ha_from_node": len(ha_browse), "browses": len(browses)}

    txt = w["sl_txt"] or {}
    seen_all = bool(browses) and all(b["sentinel"]["seen"] for b in browses)
    b_txt = [b["sentinel"].get("txt") or {} for b in browses]
    b_addrs = sorted({a for b in browses for a in b["sentinel"].get("addresses", [])})
    addrs = sorted(set(w["sl_addresses"]) | set(b_addrs))
    bad = [a for a in addrs if _is_bad_addr(a)]
    lan_ok = bool(node_v4) and node_v4 in addrs and not bad and all(
        a == node_v4 or ipaddress.ip_address(a.split("%")[0]).version == 6 for a in addrs)
    fp_ok = bool(expected_pin) and txt.get("fp") == expected_pin and all(t.get("fp") == expected_pin for t in b_txt)
    keys_ok = bool(txt) and set(txt) <= TXT_ALLOWED and {"api", "ver", "id", "proto"} <= set(txt)
    r["t2_sentinel_seen"] = {
        "pass": bool(w["sl_announce_times"]) and seen_all and fp_ok and keys_ok and lan_ok,
        "wire_announcements": len(w["sl_announce_times"]), "browses_seeing_it": sum(b["sentinel"]["seen"] for b in browses),
        "txt": txt, "fp_matches_tls": fp_ok, "pin_shape_ok": bool(PIN_RE.match(txt.get("fp", ""))),
        "txt_keys_ok": keys_ok, "addresses": addrs, "non_lan_addresses": bad, "lan_only": lan_ok}

    z = zc[-1] if zc else {}
    fakes = z.get("fakes", {})
    r["t3_discovery"] = {"pass": bool(fakes) and all(fakes.values()), "fakes": fakes,
                         "ha_view_services": z.get("services"), "ha_view_types": len(z.get("types", {}))}

    s = shim[-1] if shim else {}
    r["t4_shim_call_site"] = {"pass": bool(s.get("ok")), **{k: s.get(k) for k in (
        "ha", "zeroconf_lib", "present", "call_site", "defined_in_builtin", "calls_in_builtin")}}

    unsol = [t for t, u in w["sl_announce_times"] if u]
    starts = bursts(unsol)
    gaps = [round(b - a, 1) for a, b in zip(starts, starts[1:])]
    periodic = len(starts) >= 3 and all(ANNOUNCE_EVERY - 10 <= g <= ANNOUNCE_EVERY + 10 for g in gaps[1:])
    r["periodic"] = {"pass": periodic, "unsolicited_bursts_at_s": starts, "gaps_s": gaps}

    r["all_pass"] = all(r[k]["pass"] for k in ("t1_no_ha_service", "t2_sentinel_seen", "t3_discovery",
                                                 "t4_shim_call_site", "periodic"))
    return r


def main() -> None:
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    r = evaluate(sys.argv[1], sys.argv[2], *(sys.argv[3:4] or []))
    for k in ("t1_no_ha_service", "t2_sentinel_seen", "t3_discovery", "t4_shim_call_site", "periodic"):
        v = r[k]
        print(f"{'PASS' if v['pass'] else 'FAIL'}  {k:20} " + json.dumps({x: y for x, y in v.items() if x != 'pass'}))
    print("CONTRACT " + json.dumps(r))
    sys.exit(0 if r["all_pass"] else 1)


if __name__ == "__main__":
    main()
