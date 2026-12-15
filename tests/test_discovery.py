"""Unit tests for sentinel_link/api/discovery.py (fake zeroconf, no hub). TEZ-669: fp pin, LAN-only addresses, re-announce."""
import asyncio
import importlib.util
import pathlib
import sys
import types

import pytest

spec = importlib.util.spec_from_file_location("discovery_t", pathlib.Path(__file__).resolve().parents[1] / "custom_components" / "sentinel_link" / "api" / "discovery.py")
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


@pytest.mark.parametrize("host,expected", [
    ("sentinel-fedeyn", "fedeyn"), ("sentinel-1320b7", "1320b7"), ("Sentinel-ABC", "abc"),
    ("sentinel-fedeyn.local", "fedeyn"), ("mybox", "mybox"), ("My_Box.lan", "mybox"),
    ("a" * 40, "a" * 20), ("sentinel-" + "b" * 40, "b" * 20), ("sentinel-", "sentinel"),
    ("", "node"), (None, "node"), ("___", "node"),
])
def test_node_id(host, expected):
    assert d.node_id_from_hostname(host) == expected


def test_names():
    assert d.instance_name("fedeyn") == "Sentinel fedeyn"
    assert d.service_name("fedeyn") == "Sentinel fedeyn._sentinel._tcp.local."
    assert d.server_name("sentinel-fedeyn") == "sentinel-fedeyn.local."
    assert d.server_name("Bad Host!.lan") == "badhost.local."
    assert d.server_name(None) == "sentinel.local."


def test_txt_content():
    t = d.build_txt("fedeyn", "1.9.0")
    assert t == {"api": "/api/sentinel_link/v1", "ver": "1.9.0", "id": "fedeyn", "proto": "https"}
    assert d.validate_txt(t) == []
    blob = " ".join(list(t) + list(t.values())).lower()
    for w in ("home assistant", "homeassistant", "frigate", "token", "password", "secret"):
        assert w not in blob
    assert " ha " not in f" {blob} "


PIN = "sha256/" + "A" * 43 + "="


def test_txt_with_pin():
    t = d.build_txt("fedeyn", "1.9.2", PIN)
    assert t == {"api": "/api/sentinel_link/v1", "ver": "1.9.2", "id": "fedeyn", "proto": "https", "fp": PIN}
    assert d.validate_txt(t) == []
    assert d.build_txt("fedeyn", "1", None) == d.build_txt("fedeyn", "1")       # no pin yet: key left out


@pytest.mark.parametrize("fp", ["sha1/abc", "sha256/short=", "sha256/" + "A" * 44, "", "sha256/" + "A" * 42 + "==",
                                "SHA256/" + "A" * 43 + "="])
def test_validate_rejects_bad_pin(fp):
    assert d.validate_txt({**d.build_txt("a", "1"), "fp": fp})


def test_pin_value_skips_word_lists():
    # a real base64 pin can contain any letters; only its exact shape is checked
    fp = "sha256/TokenSecretPasswordFrigateHomeassistant0000="
    assert len(fp) == len(PIN) and d.validate_txt({**d.build_txt("a", "1"), "fp": fp}) == []


def test_validate_rejects():
    assert d.validate_txt({"api": "x", "ver": "1", "id": "frigate-1", "proto": "https"})
    assert d.validate_txt({"api": "x", "ver": "1", "id": "a", "proto": "https", "extra": "1"})
    assert d.validate_txt({"api": "x", "ver": "1", "id": "a", "proto": "y" * 300})
    assert d.validate_txt({"api": "x", "ver": "1", "id": "a"})                       # required key missing


def _self_signed():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sentinel-test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    return key, cert


def test_spki_pin_matches_okhttp_form():
    import base64, hashlib
    from cryptography.hazmat.primitives import serialization
    key, cert = _self_signed()
    der = cert.public_bytes(serialization.Encoding.DER)
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pin = d.spki_pin(der)
    assert pin == "sha256/" + base64.b64encode(hashlib.sha256(spki).digest()).decode()
    assert d.PIN_RE.match(pin)


def test_local_tls_pin_reads_listener(tmp_path):
    import ssl, socket, threading
    from cryptography.hazmat.primitives import serialization
    key, cert = _self_signed()
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1); port = srv.getsockname()[1]

    def serve():
        c, _ = srv.accept()
        try:
            ctx.wrap_socket(c, server_side=True).close()
        except OSError:
            pass
    t = threading.Thread(target=serve, daemon=True); t.start()
    assert d.local_tls_pin("127.0.0.1", port) == d.spki_pin(cert.public_bytes(serialization.Encoding.DER))
    t.join(5); srv.close()
    assert d.local_tls_pin("127.0.0.1", port) is None                                # nothing listening


def _ad(name, enabled=True, default=False, v4=(), v6=()):
    return {"name": name, "enabled": enabled, "default": default, "auto": default,
            "ipv4": [{"address": a, "network_prefix": 24} for a in v4],
            "ipv6": [{"address": a, "network_prefix": 64, "flowinfo": 0, "scope_id": 2} for a in v6]}


def test_lan_addresses_drop_docker_and_vpn():
    adapters = [_ad("docker0", v4=["172.17.0.1"]), _ad("br-0a1b2c3d4e5f", v4=["172.18.0.1"]),
                _ad("veth12ab", v6=["fe80::1"]), _ad("tailscale0", v4=["100.101.102.103"]),
                _ad("enp1s0", default=True, v4=["192.168.0.10"], v6=["fe80::216:3eff:fe00:1", "fd00::10"]),
                _ad("lo", v4=["127.0.0.1"], v6=["::1"])]
    assert d.lan_addresses(adapters, "192.168.0.10") == ["192.168.0.10", "fe80::216:3eff:fe00:1", "fd00::10"]


def test_lan_addresses_source_first_and_fallback_to_default():
    adapters = [_ad("eth1", v4=["10.0.0.5"]), _ad("eth0", default=True, v4=["192.168.1.2"])]
    assert d.lan_addresses(adapters, "192.168.1.2") == ["192.168.1.2", "10.0.0.5"]
    off = [_ad("docker0", v4=["172.17.0.1"]), _ad("eth0", enabled=False, default=True, v4=["192.168.1.2", "169.254.3.4"])]
    assert d.lan_addresses(off, None) == ["192.168.1.2"]                               # only docker0 enabled
    assert d.lan_addresses([_ad("docker0", v4=["172.17.0.1"])], "172.17.0.1") == []    # never the bridge
    assert d.lan_addresses([_ad("br0", v4=["192.168.5.5"])], None) == ["192.168.5.5"]  # a LAN bridge is fine


class FakeZc:
    def __init__(self, fail=False):
        self.fail, self.reg, self.unreg, self.kw, self.upd = fail, [], [], [], []

    async def async_register_service(self, info, **kw):
        if self.fail:
            raise RuntimeError("boom")
        self.reg.append(info); self.kw.append(kw)

    async def async_update_service(self, info):
        self.upd.append(info)

    async def async_unregister_service(self, info):
        self.unreg.append(info)


class FakeInfo:
    def __init__(self, type_, name, **kw):
        self.type, self.name, self.kw = type_, name, kw


class Hass:
    def __init__(self):
        self.data = {}
        self.tasks = []

    async def async_add_executor_job(self, fn, *a):
        return fn(*a)

    def async_create_background_task(self, coro, name):
        t = asyncio.get_event_loop().create_task(coro); self.tasks.append(t); return t


class Net:
    adapters = [_ad("docker0", v4=["172.17.0.1"]), _ad("eno1", default=True, v4=["192.168.1.101"])]
    source = "192.168.1.101"


@pytest.fixture
def fake_hub(monkeypatch):
    zc = FakeZc()
    ha = types.ModuleType("homeassistant"); comps = types.ModuleType("homeassistant.components")
    net = types.ModuleType("homeassistant.components.network"); zer = types.ModuleType("homeassistant.components.zeroconf")

    async def adapters(hass): return Net.adapters
    async def source(hass, target_ip=None): return Net.source
    async def inst(hass): return zc
    net.async_get_adapters = adapters; net.async_get_source_ip = source; net.MDNS_TARGET_IP = "224.0.0.251"
    zer.async_get_async_instance = inst
    comps.network = net; comps.zeroconf = zer
    zpkg = types.ModuleType("zeroconf"); zasync = types.ModuleType("zeroconf.asyncio"); zasync.AsyncServiceInfo = FakeInfo
    for n, m in {"homeassistant": ha, "homeassistant.components": comps, "homeassistant.components.network": net,
                 "homeassistant.components.zeroconf": zer, "zeroconf": zpkg, "zeroconf.asyncio": zasync}.items():
        monkeypatch.setitem(sys.modules, n, m)
    monkeypatch.setattr(d, "local_tls_pin", lambda *a: PIN)
    monkeypatch.setattr(Net, "adapters", list(Net.adapters))
    return zc


def run(c):
    return asyncio.new_event_loop().run_until_complete(c)


def test_register_unregister_cycle(fake_hub):
    async def go():
        h = Hass()
        assert await d.async_register(h, "1.9.0", "sentinel-fedeyn") is True
        info = fake_hub.reg[0]
        assert info.name == "Sentinel fedeyn._sentinel._tcp.local." and info.type == d.SERVICE_TYPE
        assert info.kw["port"] == 443 and info.kw["server"] == "sentinel-fedeyn.local."
        assert info.kw["parsed_addresses"] == ["192.168.1.101"]                       # not the docker bridge
        assert info.kw["properties"] == {"api": "/api/sentinel_link/v1", "ver": "1.9.0", "id": "fedeyn",
                                         "proto": "https", "fp": PIN}
        assert fake_hub.kw[0] == {"allow_name_change": True}
        await d.async_register(h, "1.9.0", "sentinel-fedeyn")          # idempotent
        assert len(fake_hub.reg) == 1
        task = h.tasks[0]
        await d.async_unregister(h); assert fake_hub.unreg == [info] and not h.data
        await asyncio.sleep(0); assert task.cancelled() or task.done()
        await d.async_unregister(h); assert len(fake_hub.unreg) == 1     # no-op when not registered
        assert await d.async_register(h, "1.9.0", "sentinel-fedeyn") is True and len(fake_hub.reg) == 2   # re-enable
        await d.async_unregister(h)
    run(go())


def test_periodic_reannounce_and_refresh(fake_hub, monkeypatch):
    pins = [None]
    monkeypatch.setattr(d, "local_tls_pin", lambda *a: pins[0])

    async def go():
        h = Hass()
        assert await d.async_register(h, "1.9.2", "sentinel-x", announce_every=0.01) is True
        first = fake_hub.reg[0]
        assert "fp" not in first.kw["properties"]                                        # listener not up yet
        await asyncio.sleep(0.05)
        assert fake_hub.upd and all(u is first for u in fake_hub.upd)                     # plain re-announce
        pins[0] = PIN; Net.adapters.append(_ad("wlan0", v4=["192.168.1.150"]))
        await asyncio.sleep(0.05)
        last = fake_hub.upd[-1]
        assert last is not first and last.kw["properties"]["fp"] == PIN
        assert last.kw["parsed_addresses"] == ["192.168.1.101", "192.168.1.150"] and last.name == first.name
        pins[0] = None                                                                    # listener briefly down
        await asyncio.sleep(0.05)
        assert fake_hub.upd[-1].kw["properties"]["fp"] == PIN                             # keeps the last pin
        await d.async_unregister(h)
        assert fake_hub.unreg == [fake_hub.upd[-1]]                                       # withdraws what is live
    run(go())


def test_refresh_errors_do_not_stop_announcing(fake_hub):
    async def go():
        h = Hass()
        await d.async_register(h, "1", "sentinel-x", announce_every=0.01)
        calls = {"n": 0}
        orig = fake_hub.async_update_service

        async def flaky(info):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("send failed")
            await orig(info)
        fake_hub.async_update_service = flaky
        await asyncio.sleep(0.06)
        assert calls["n"] >= 2 and fake_hub.upd
        await d.async_unregister(h)
    run(go())


def test_no_lan_address_not_advertised(fake_hub):
    Net.adapters[:] = [_ad("docker0", v4=["172.17.0.1"])]
    h = Hass()
    assert run(d.async_register(h, "1", "sentinel-x")) is False and not fake_hub.reg and not h.data


def test_registration_failure_is_swallowed(fake_hub):
    fake_hub.fail = True
    h = Hass()
    assert run(d.async_register(h, "1.9.0", "sentinel-x")) is False
    assert not h.data
    run(d.async_unregister(h))


def test_unavailable_hub_is_swallowed(monkeypatch):
    monkeypatch.setitem(sys.modules, "homeassistant.components", None)
    assert run(d.async_register(Hass(), "1", "sentinel-x")) is False


def test_unregister_failure_is_swallowed(fake_hub):
    async def go():
        h = Hass(); await d.async_register(h, "1", "sentinel-x")
        async def bad(info): raise RuntimeError("x")
        fake_hub.async_unregister_service = bad
        await d.async_unregister(h); assert not h.data
    run(go())


# ---------------------------------------------------------------- TEZ-671: next-key pin (fp2) and short pin

PIN_B = "sha256/" + "B" * 43 + "="


def test_fp2_only_with_fp_and_different():
    assert d.build_txt("a", "1", None, PIN_B) == d.build_txt("a", "1")             # never without fp
    assert "fp2" not in d.build_txt("a", "1", PIN, PIN)                            # same key: left out
    t = d.build_txt("a", "1", PIN, PIN_B)
    assert t["fp2"] == PIN_B and d.validate_txt(t) == []
    assert d.validate_txt({**d.build_txt("a", "1"), "fp2": PIN_B})                  # fp2 alone is invalid
    assert d.validate_txt({**t, "fp2": "sha256/short"})                             # bad shape


def test_read_next_pin(tmp_path):
    f = tmp_path / "next_pin"
    assert d.read_next_pin(str(f)) is None                                          # missing
    f.write_text(PIN_B + "\n"); assert d.read_next_pin(str(f)) == PIN_B
    f.write_text("not a pin"); assert d.read_next_pin(str(f)) is None


def test_short_pin_matches_the_app_vector():
    # Same vector as Home Sentinel CoreTest.shortPinMatchesAnIndependentVector
    p = "sha256/XPUrw75McGV2cZLz1A3IaBjOwWp6+jlwTteN8jvF5uI="
    assert d.short_pin(p) == "LT2S-XQ56-JRYG-K5TR-SLZ5-IDOI"
    with pytest.raises(ValueError):
        d.short_pin("sha1/abc")


def test_register_advertises_and_refreshes_fp2(fake_hub, tmp_path):
    nxt = tmp_path / ".sentinel" / "next_pin"

    class Cfg:
        def path(self, *parts): return str(tmp_path.joinpath(*parts))

    async def go():
        h = Hass(); h.config = Cfg()
        assert await d.async_register(h, "1.9.2", "sentinel-x", announce_every=0.01) is True
        assert "fp2" not in fake_hub.reg[0].kw["properties"]                           # no next key yet
        nxt.parent.mkdir(); nxt.write_text(PIN_B)
        await asyncio.sleep(0.05)
        assert fake_hub.upd[-1].kw["properties"]["fp2"] == PIN_B                        # picked up on refresh
        await d.async_unregister(h)
    run(go())
