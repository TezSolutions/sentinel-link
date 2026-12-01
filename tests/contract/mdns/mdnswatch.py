"""mDNS contract-test tool (TEZ-669, from the TEZ-640 S2 tool). Runs on a LAN host and inside the test container.

Standard library only; no root needed (binds UDP 5353 with SO_REUSEADDR/SO_REUSEPORT,
alongside whatever mDNS stack the host already runs).

  python3 -I mdnswatch.py listen <seconds> <out.jsonl> <label> [<label> ...]
      Passive capture of IPv4 and IPv6 mDNS on eth0. Keeps every packet that mentions
      _home-assistant._tcp, _sentinel._tcp or one of the labels, plus everything from
      the node addresses (MDNS_NODE_V4 / MDNS_NODE_V6). One JSON object per line.

  python3 -I mdnswatch.py sniff <iface> <seconds> <out.jsonl> <label> [<label> ...]
      Raw capture (AF_PACKET, needs root in its network namespace) of every UDP 5353
      frame on <iface>, both directions, IPv4 and IPv6. Run inside the spike container,
      it is the wire view of what the spike HA sends. Same JSON format as listen.

  python3 -I mdnswatch.py summary <in.jsonl> <ha-label> <sentinel-label>
      What a phone on the LAN would have seen: PTR answers with TTL > 0, goodbyes
      (TTL 0) and probes, per service type, for the given instance labels.

  python3 -I mdnswatch.py browse <ha-label> <sentinel-label> [secs]
      Active DNS-SD browse like a phone: PTR queries for _home-assistant._tcp and
      _sentinel._tcp (IPv4 and IPv6 multicast, legacy-unicast replies), 4 s window.
      Ends with one "BROWSE {json}" line: every instance of both types seen from anyone,
      and for the node's _sentinel._tcp instance its TXT, SRV port and A/AAAA addresses.

  python3 -I mdnswatch.py fake <spike-ipv4> <seconds>
      Announce three fake devices (ESPHome, Shelly, Google Cast) by UNICAST to the
      spike only, every 5 s, then send goodbyes. Other hosts on the LAN never see
      them. Addresses are TEST-NET (192.0.2.x), so nothing real is contacted.

No credentials are used or printed.
"""

from __future__ import annotations

import json
import os
import selectors
import socket
import struct
import sys
import time

GROUP4 = "224.0.0.251"
GROUP6 = "ff02::fb"
PORT = 5353
IFACE = os.environ.get("MDNS_IFACE", "eth0")
SPIKE_V4 = os.environ.get("MDNS_NODE_V4", "")
SPIKE_V6 = os.environ.get("MDNS_NODE_V6", "")
HA_TYPE = "_home-assistant._tcp.local."
SL_TYPE = "_sentinel._tcp.local."
T_A, T_PTR, T_TXT, T_AAAA, T_SRV, T_NSEC, T_ANY = 1, 12, 16, 28, 33, 47, 255
TNAME = {1: "A", 12: "PTR", 16: "TXT", 28: "AAAA", 33: "SRV", 47: "NSEC", 255: "ANY"}


# ---------------------------------------------------------------- DNS wire format
def _read_name(buf: bytes, off: int) -> tuple[str, int]:
    labels, jumped, end, hops = [], False, off, 0
    while True:
        if off >= len(buf):
            raise ValueError("name runs past packet")
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end = off + 2
            jumped, off, hops = True, ptr, hops + 1
            if hops > 30:
                raise ValueError("compression loop")
            continue
        off += 1
        labels.append(buf[off:off + ln].decode("utf-8", "replace"))
        off += ln
    return ".".join(labels) + ".", (end if jumped else off)


def parse(buf: bytes) -> dict:
    tid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", buf[:12])
    off, out = 12, {"id": tid, "qr": bool(flags & 0x8000), "q": [], "rr": []}
    for _ in range(qd):
        name, off = _read_name(buf, off)
        qt, qc = struct.unpack("!HH", buf[off:off + 4])
        off += 4
        out["q"].append({"name": name, "type": TNAME.get(qt, qt), "qu": bool(qc & 0x8000)})
    for sec, n in (("an", an), ("ns", ns), ("ar", ar)):
        for _ in range(n):
            name, off = _read_name(buf, off)
            rt, rc, ttl, rdl = struct.unpack("!HHIH", buf[off:off + 10])
            off += 10
            rd = buf[off:off + rdl]
            data: object
            if rt == T_PTR:
                data = _read_name(buf, off)[0]
            elif rt == T_SRV:
                pr, wt, port = struct.unpack("!HHH", rd[:6])
                data = {"port": port, "target": _read_name(buf, off + 6)[0]}
            elif rt == T_TXT:
                items, i = [], 0
                while i < len(rd):
                    ln = rd[i]
                    items.append(rd[i + 1:i + 1 + ln].decode("utf-8", "replace"))
                    i += 1 + ln
                data = items
            elif rt == T_A and rdl == 4:
                data = socket.inet_ntop(socket.AF_INET, rd)
            elif rt == T_AAAA and rdl == 16:
                data = socket.inet_ntop(socket.AF_INET6, rd)
            else:
                data = f"<{rdl} bytes>"
            off += rdl
            out["rr"].append({"sec": sec, "name": name, "type": TNAME.get(rt, rt), "ttl": ttl, "data": data})
    return out


def _name(n: str) -> bytes:
    out = b""
    for lab in n.rstrip(".").split("."):
        b = lab.encode()
        out += bytes([len(b)]) + b
    return out + b"\0"


def _rr(name: str, rtype: int, ttl: int, rdata: bytes, flush: bool) -> bytes:
    cls = 0x8001 if flush else 0x0001
    return _name(name) + struct.pack("!HHIH", rtype, cls, ttl, len(rdata)) + rdata


def build_query(names: list[str], qtype: int = T_PTR, tid: int = 0x5432) -> bytes:
    pkt = struct.pack("!HHHHHH", tid, 0, len(names), 0, 0, 0)
    for n in names:
        pkt += _name(n) + struct.pack("!HH", qtype, 1)
    return pkt


# ---------------------------------------------------------------- sockets
def _sock4(bind_port: int = PORT) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind(("0.0.0.0", bind_port))
    if bind_port == PORT:
        my4 = _my_ipv4()
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP4) + socket.inet_aton(my4))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(my4))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    return s


def _sock6(bind_port: int = PORT) -> socket.socket:
    idx = socket.if_nametoindex(IFACE)
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind(("::", bind_port))
    if bind_port == PORT:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, GROUP6) + struct.pack("@I", idx))
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    return s


def _my_ipv4() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((SPIKE_V4, 9))
        return s.getsockname()[0]
    finally:
        s.close()


# ---------------------------------------------------------------- commands
def listen(seconds: float, out: str, labels: list[str]) -> None:
    keys = [HA_TYPE.rstrip("."), SL_TYPE.rstrip(".")] + labels
    sel = selectors.DefaultSelector()
    socks = [_sock4(), _sock6()]
    for s in socks:
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ)
    end = time.time() + seconds
    kept = total = 0
    with open(out, "a") as f:
        f.write(json.dumps({"t": time.time(), "event": "listen-start", "labels": labels}) + "\n")
        f.flush()
        while time.time() < end:
            for key, _ in sel.select(timeout=0.5):
                data, addr = key.fileobj.recvfrom(9000)
                total += 1
                src = addr[0].split("%")[0]
                try:
                    msg = parse(data)
                except Exception as err:  # noqa: BLE001
                    msg = {"error": str(err)}
                blob = json.dumps(msg)
                if src in (SPIKE_V4, SPIKE_V6) or any(k in blob for k in keys):
                    kept += 1
                    f.write(json.dumps({"t": time.time(), "src": src, "msg": msg}) + "\n")
                    f.flush()
        f.write(json.dumps({"t": time.time(), "event": "listen-end", "packets": total, "kept": kept}) + "\n")
    print(f"listen: {total} mDNS packets on the LAN in {seconds:.0f}s, {kept} kept -> {out}")


def sniff(iface: str, seconds: float, out: str, labels: list[str]) -> None:
    keys = [HA_TYPE.rstrip("."), SL_TYPE.rstrip(".")] + labels
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    s.bind((iface, 0))
    s.settimeout(0.5)
    end = time.time() + seconds
    total = kept = sent = 0
    fam_out = {"v4": 0, "v6": 0}
    with open(out, "a") as f:
        f.write(json.dumps({"t": time.time(), "event": "listen-start", "labels": labels, "mode": "sniff", "iface": iface}) + "\n")
        while time.time() < end:
            try:
                fr, meta = s.recvfrom(65535)
            except socket.timeout:
                continue
            et, off = struct.unpack("!H", fr[12:14])[0], 14
            if et == 0x8100:
                et, off = struct.unpack("!H", fr[16:18])[0], 18
            if et == 0x0800:
                ihl = (fr[off] & 0x0F) * 4
                if fr[off + 9] != 17:
                    continue
                src, dst = socket.inet_ntop(socket.AF_INET, fr[off + 12:off + 16]), socket.inet_ntop(socket.AF_INET, fr[off + 16:off + 20])
                udp, fam = off + ihl, "v4"
            elif et == 0x86DD:
                if fr[off + 6] != 17:
                    continue
                src, dst = socket.inet_ntop(socket.AF_INET6, fr[off + 8:off + 24]), socket.inet_ntop(socket.AF_INET6, fr[off + 24:off + 40])
                udp, fam = off + 40, "v6"
            else:
                continue
            sport, dport = struct.unpack("!HH", fr[udp:udp + 4])
            if PORT not in (sport, dport):
                continue
            total += 1
            outgoing = meta[2] == 4  # PACKET_OUTGOING
            try:
                msg = parse(fr[udp + 8:])
            except Exception as err:  # noqa: BLE001
                msg = {"error": str(err)}
            if outgoing:
                sent += 1
                fam_out[fam] += 1
            blob = json.dumps(msg)
            if outgoing or any(k in blob for k in keys):
                kept += 1
                f.write(json.dumps({"t": time.time(), "src": src, "dst": dst, "fam": fam, "dir": "out" if outgoing else "in", "msg": msg}) + "\n")
        f.write(json.dumps({"t": time.time(), "event": "listen-end", "packets": total, "kept": kept}) + "\n")
    print(f"sniff {iface}: {total} mDNS frames in {seconds:.0f}s; sent by this host: {sent} (IPv4 {fam_out['v4']}, IPv6 {fam_out['v6']}); kept {kept} -> {out}")


def summary(path: str, ha_label: str, sl_label: str) -> None:
    rows = [json.loads(line) for line in open(path)]
    start = next((r["t"] for r in rows if r.get("event") == "listen-start"), rows[0]["t"])
    end = next((r["t"] for r in reversed(rows) if r.get("event") == "listen-end"), rows[-1]["t"])
    print(f"capture: {path}, {end - start:.0f}s")
    for typ, label in ((HA_TYPE, ha_label), (SL_TYPE, sl_label)):
        inst = f"{label}.{typ}"
        live, bye, probe, srcs = [], [], [], set()
        for r in rows:
            m = r.get("msg")
            if not m or "rr" not in m:
                continue
            for rr in m["rr"]:
                hit = (rr["type"] == "PTR" and rr["name"] == typ and rr["data"] == inst) or (
                    rr["type"] in ("SRV", "TXT") and rr["name"] == inst)
                if not hit:
                    continue
                if not m["qr"]:
                    probe.append(r["t"])
                elif rr["ttl"] == 0:
                    bye.append(r["t"])
                    srcs.add(r["src"])
                else:
                    live.append(r["t"])
                    srcs.add(r["src"])
        rel = lambda ts: f"{min(ts) - start:.1f}s..{max(ts) - start:.1f}s" if ts else "-"  # noqa: E731
        print(f"  {inst}")
        print(f"    announced/answered (TTL>0): {len(live)} records, {rel(live)} into the capture")
        print(f"    goodbyes (TTL 0):          {len(bye)} records, {rel(bye)}")
        print(f"    probes (queries):           {len(probe)} records, {rel(probe)}")
        if live and bye:
            print(f"    visible window: {min(bye) - min(live):.1f}s (first announcement to first goodbye)")
        print(f"    sources: {sorted(srcs) or '-'}")
        fams = sorted({r.get("fam") for r in rows if r.get("msg") and r.get("fam") and any(
            (rr["type"] == "PTR" and rr["name"] == typ and rr["data"] == inst and rr["ttl"] > 0) for rr in r["msg"].get("rr", []))})
        if fams:
            print(f"    address families carrying the announcement: {fams}")
    other = set()
    for r in rows:
        m = r.get("msg")
        if r.get("src") in (SPIKE_V4, SPIKE_V6) and m and m.get("qr"):
            for rr in m["rr"]:
                if rr["type"] == "PTR" and rr["name"].startswith("_") and rr["ttl"] > 0:
                    other.add(rr["name"])
    print(f"  service types the spike answered or announced: {sorted(other) or '-'}")


def browse(ha_label: str, sl_label: str, secs: float = 4.0) -> None:
    q = build_query([HA_TYPE, SL_TYPE])
    s4, s6 = _sock4(0), _sock6(0)
    s4.sendto(q, (GROUP4, PORT))
    if SPIKE_V4:
        s4.sendto(q, (SPIKE_V4, PORT))
    idx = socket.if_nametoindex(IFACE)
    s6.sendto(q, (GROUP6, PORT, 0, idx))
    if SPIKE_V6:
        s6.sendto(q, (SPIKE_V6, PORT, 0, idx))
    sel = selectors.DefaultSelector()
    for s in (s4, s6):
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ)
    seen: dict[tuple[str, str], set[str]] = {}
    sl_inst = f"{sl_label}.{SL_TYPE}"
    detail: dict = {"txt": None, "port": None, "target": None, "addresses": []}
    end = time.time() + secs
    while time.time() < end:
        for key, _ in sel.select(timeout=0.3):
            data, addr = key.fileobj.recvfrom(9000)
            try:
                m = parse(data)
            except Exception:  # noqa: BLE001
                continue
            for rr in m["rr"]:
                if rr["type"] == "PTR" and rr["name"] in (HA_TYPE, SL_TYPE) and rr["ttl"] > 0:
                    seen.setdefault((rr["name"], rr["data"]), set()).add(addr[0].split("%")[0])
                if rr["name"] == sl_inst and rr["ttl"] > 0:
                    if rr["type"] == "TXT":
                        detail["txt"] = dict(x.split("=", 1) if "=" in x else (x, "") for x in rr["data"])
                    elif rr["type"] == "SRV":
                        detail["port"], detail["target"] = rr["data"]["port"], rr["data"]["target"]
            for rr in m["rr"]:   # host records for the SRV target (same packet or a later one)
                if detail["target"] and rr["name"] == detail["target"] and rr["type"] in ("A", "AAAA") and rr["ttl"] > 0:
                    if rr["data"] not in detail["addresses"]:
                        detail["addresses"].append(rr["data"])
    for typ, label in ((HA_TYPE, ha_label), (SL_TYPE, sl_label)):
        inst = f"{label}.{typ}"
        others = sorted(k[1] for k in seen if k[0] == typ and k[1] != inst)
        mine = seen.get((typ, inst))
        print(f"browse {typ:30} node instance '{label}': {'SEEN from ' + ','.join(sorted(mine)) if mine else 'not seen'}"
              f"; other instances on the LAN: {len(others)}")
    node_srcs = {a for a in (SPIKE_V4, SPIKE_V6) if a}
    out = {"instances": [{"type": k[0], "name": k[1], "from": sorted(v)} for k, v in sorted(seen.items())],
           "ha_from_node": sorted({k[1] for k, v in seen.items() if k[0] == HA_TYPE and v & node_srcs}),
           "sentinel": {"seen": (SL_TYPE, sl_inst) in seen, **detail}}
    print("BROWSE " + json.dumps(out))


FAKES = [
    # (service type, instance, port, txt, address)
    ("_esphomelib._tcp.local.", "tez669-fake-esp", 6053,
     ["mac=02aabbccdd01", "version=2026.11.0", "platform=ESP32", "network=wifi", "friendly_name=TEZ669 fake ESP"], "192.0.2.50"),
    ("_http._tcp.local.", "shellyplus1-02aabbccdd69", 80, ["gen=2", "app=Plus1", "ver=1.4.4"], "192.0.2.51"),
    ("_googlecast._tcp.local.", "Chromecast-tez669fake", 8009,
     ["id=0123456789abcdef0123456789abcdef", "md=Chromecast", "fn=TEZ669 fake cast", "ca=4101", "st=0", "ve=05"], "192.0.2.52"),
]


def _fake_packet(ttl: int) -> bytes:
    rrs = []
    for typ, inst, port, txt, addr in FAKES:
        full = f"{inst}.{typ}"
        host = f"{inst}.local."
        rrs.append(_rr(typ, T_PTR, ttl, _name(full), False))
        rrs.append(_rr(full, T_SRV, ttl, struct.pack("!HHH", 0, 0, port) + _name(host), True))
        rrs.append(_rr(full, T_TXT, ttl, b"".join(bytes([len(x)]) + x.encode() for x in txt), True))
        rrs.append(_rr(host, T_A, ttl, socket.inet_aton(addr), True))
    return struct.pack("!HHHHHH", 0, 0x8400, 0, len(rrs), 0, 0) + b"".join(rrs)


def fake(target: str, seconds: float) -> None:
    s = _sock4()
    live, bye = _fake_packet(120), _fake_packet(0)
    end, n = time.time() + seconds, 0
    while time.time() < end:
        s.sendto(live, (target, PORT))
        n += 1
        time.sleep(5)
    for _ in range(2):
        s.sendto(bye, (target, PORT))
        time.sleep(0.5)
    print(f"fake: {n} unicast announcements of {len(FAKES)} fake devices to {target}:5353, then goodbyes")


def main() -> None:
    a = sys.argv[1:]
    if a[:1] == ["listen"]:
        listen(float(a[1]), a[2], a[3:])
    elif a[:1] == ["sniff"]:
        sniff(a[1], float(a[2]), a[3], a[4:])
    elif a[:1] == ["summary"]:
        summary(a[1], a[2], a[3])
    elif a[:1] == ["browse"]:
        browse(a[1], a[2], float(a[3]) if len(a) > 3 else 4.0)
    elif a[:1] == ["fake"]:
        fake(a[1], float(a[2]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
