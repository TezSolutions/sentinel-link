"""LAN discovery (mDNS/DNS-SD) for the Sentinel Link API.

The helpers at the top are pure (no hub imports) so they can be unit-tested; the coroutines at the
bottom import the hub's shared zeroconf lazily. Registration is best effort and never raises.

TXT record (no secrets, no owner data):
  api    API path                       ver    sentinel_link version
  id     node id (from the host name)   proto  always "https"
  fp     TLS pin of the node's HTTPS endpoint: ``sha256/<base64 SHA-256 of the certificate's
         SubjectPublicKeyInfo DER>`` (the OkHttp CertificatePinner form). The app pins to it at pairing
         and refuses a later answer whose pin differs (rogue node on the LAN). Read from the node's own
         TLS listener on loopback, so it is what a phone connecting by IP is shown. Left out while that
         listener is not up yet; the periodic refresh adds it as soon as it is.
  fp2    the pin of the node's NEXT key, same form (TEZ-671 plan section 5.2). The image's certificate
         tool keeps the next key ready and writes its pin to ``<config>/.sentinel/next_pin``; phones
         paired before a key change trust it and move to it when the node switches. Left out when the
         file is missing, malformed or equal to ``fp``, and never sent without ``fp``.

Addresses: only the node's LAN addresses. Docker bridges, veths, VPN and other virtual interfaces are
never advertised (a phone can't reach 172.17.0.1).

Announcements: besides answering queries, the record is re-announced every ``ANNOUNCE_EVERY_S``
seconds, because some Wi-Fi access points drop phones' multicast queries but pass announcements
(TEZ-644 S4). Each refresh also picks up a changed address or certificate.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import logging
import re
import socket
import ssl
from typing import Any, Iterable

_LOGGER = logging.getLogger(__name__)

SERVICE_TYPE = "_sentinel._tcp.local."
SERVICE_TYPE_SHORT = "_sentinel._tcp"
PORT = 443
API_PATH = "/api/sentinel_link/v1"
PREFIX = "sentinel-"
MAX_ID_LEN = 20
TXT_KEYS = ("api", "ver", "id", "proto")
OPTIONAL_TXT_KEYS = ("fp", "fp2")
NEXT_PIN_PARTS = (".sentinel", "next_pin")
BANNED_WORDS = ("home assistant", "homeassistant", "frigate")
PIN_RE = re.compile(r"^sha256/[A-Za-z0-9+/]{43}=$")
TLS_HOST = "127.0.0.1"
TLS_TIMEOUT_S = 5.0
ANNOUNCE_EVERY_S = 60.0
# Interfaces that are never the LAN: container bridges and veths, VPNs, tunnels, loopback.
VIRTUAL_IFACE_RE = re.compile(
    r"^(lo|docker\d*|br-[0-9a-f]{6,}|veth.*|virbr.*|lxdbr.*|lxcbr.*|incusbr.*|cni.*|flannel.*|cali.*|vxlan.*|"
    r"weave.*|kube.*|podman.*|hassio|tailscale.*|zt.*|wg.*|tun.*|tap.*|ppp.*)$")
_DATA_KEY = "sentinel_link_api_discovery"


def node_id_from_hostname(hostname: str | None) -> str:
    """'sentinel-fedeyn' -> 'fedeyn'; no prefix -> whole name; lower-case, [a-z0-9-], max 20 chars."""
    h = (hostname or "").strip().lower().split(".")[0]
    if h.startswith(PREFIX) and len(h) > len(PREFIX):
        h = h[len(PREFIX):]
    h = re.sub(r"[^a-z0-9-]", "", h).strip("-")[:MAX_ID_LEN].strip("-")
    return h or "node"


def instance_name(node_id: str) -> str:
    return f"Sentinel {node_id}"


def service_name(node_id: str) -> str:
    return f"{instance_name(node_id)}.{SERVICE_TYPE}"


def server_name(hostname: str | None) -> str:
    h = re.sub(r"[^a-z0-9-]", "", (hostname or "").strip().lower().split(".")[0]).strip("-")[:63]
    return f"{h or 'sentinel'}.local."


def spki_pin(cert_der: bytes) -> str:
    """``sha256/<base64>`` of the certificate's SubjectPublicKeyInfo (DER)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    spki = x509.load_der_x509_certificate(cert_der).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256/" + base64.b64encode(hashlib.sha256(spki).digest()).decode()


def fetch_cert_der(host: str = TLS_HOST, port: int = PORT, timeout: float = TLS_TIMEOUT_S) -> bytes | None:
    """The certificate the node's HTTPS listener presents (no SNI, as to a phone connecting by IP).

    Blocking; run it in an executor. Returns None when nothing answers."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # we only read the certificate to hash its key; nothing is trusted here
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=None) as tls:
                return tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError, ValueError):
        return None


def local_tls_pin(host: str = TLS_HOST, port: int = PORT) -> str | None:
    der = fetch_cert_der(host, port)
    if not der:
        return None
    try:
        return spki_pin(der)
    except Exception:  # noqa: BLE001 - a broken cert means "no pin", not a crash
        return None


def read_next_pin(path: str) -> str | None:
    """The next-key pin from the file the certificate tool writes; None when absent or malformed. Blocking."""
    try:
        with open(path, encoding="ascii") as f:
            v = f.read(200).strip()
    except (OSError, ValueError):
        return None
    return v if PIN_RE.match(v) else None


def short_pin(pin: str) -> str:
    """The pin as the portal shows it for manual pairing: first 15 bytes (120 bits) of the SPKI SHA-256,
    RFC 4648 base32 without padding, 6 groups of 4 (``LT2S-XQ56-...``). Home Sentinel computes the same
    (Pairing.shortPin); both sides test the same vector."""
    if not PIN_RE.match(pin):
        raise ValueError("not a sha256 SPKI pin")
    s = base64.b32encode(base64.b64decode(pin[len("sha256/"):])[:15]).decode()
    return "-".join(s[i:i + 4] for i in range(0, 24, 4))


def build_txt(node_id: str, version: str, fp: str | None = None, fp2: str | None = None) -> dict[str, str]:
    txt = {"api": API_PATH, "ver": str(version), "id": node_id, "proto": "https"}
    if fp:
        txt["fp"] = fp
        if fp2 and fp2 != fp:
            txt["fp2"] = fp2
    return txt


def validate_txt(txt: dict[str, str]) -> list[str]:
    """Return a list of problems (empty = fine)."""
    problems: list[str] = []
    keys = set(txt)
    if not set(TXT_KEYS) <= keys or keys - set(TXT_KEYS) - set(OPTIONAL_TXT_KEYS):
        problems.append(f"keys must be {TXT_KEYS} plus optionally {OPTIONAL_TXT_KEYS}")
    if "fp2" in txt and ("fp" not in txt or txt["fp2"] == txt["fp"]):
        problems.append("fp2: only with fp, and different from it")
    for k, v in txt.items():
        if not isinstance(v, str):
            problems.append(f"{k}: not a string")
            continue
        if len(k) + len(v) + 1 > 255:
            problems.append(f"{k}: too long")
        if k in ("fp", "fp2"):   # random base64: checked by its exact shape instead of the word lists
            if not PIN_RE.match(v):
                problems.append(f"{k}: not a sha256 SPKI pin")
            continue
        low = v.lower()
        for w in BANNED_WORDS:
            if w in low:
                problems.append(f"{k}: banned word {w!r}")
        if re.search(r"token|secret|password", k.lower() + low):
            problems.append(f"{k}: looks like a secret")
    return problems


def _usable_v4(a: str) -> bool:
    ip = ipaddress.ip_address(a)
    return not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast)


def _usable_v6(a: str) -> bool:
    ip = ipaddress.ip_address(a.split("%")[0])
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast)


def lan_addresses(adapters: Iterable[dict[str, Any]], source_ip: str | None = None) -> list[str]:
    """Addresses to advertise, from HA's network adapters: LAN interfaces only.

    Enabled, non-virtual adapters are used; if HA has none of those enabled, the default
    (non-virtual) adapter is used. The default route's IPv4 source address goes first, because
    some mDNS clients use only the first address."""
    adapters = [a for a in adapters if not VIRTUAL_IFACE_RE.match(str(a.get("name", "")))]
    chosen = [a for a in adapters if a.get("enabled")] or [a for a in adapters if a.get("default")]
    v4: list[str] = []
    v6: list[str] = []
    for a in chosen:
        for ip in a.get("ipv4") or []:
            s = str(ip.get("address", ""))
            if s and _usable_v4(s) and s not in v4:
                v4.append(s)
        for ip in a.get("ipv6") or []:
            s = str(ip.get("address", ""))
            if s and _usable_v6(s) and s not in v6:
                v6.append(s)
    if source_ip and source_ip in v4:
        v4.remove(source_ip)
        v4.insert(0, source_ip)
    return v4 + v6


# ---------------------------------------------------------------- hub side


class _Ad:
    """What is advertised now, and the refresh task."""

    def __init__(self, aiozc: Any, info: Any, node_id: str, host: str, version: str,
                 addrs: list[str], fp: str | None, fp2: str | None = None) -> None:
        self.aiozc, self.info, self.node_id, self.host, self.version = aiozc, info, node_id, host, version
        self.addrs, self.fp, self.fp2 = addrs, fp, fp2
        self.task: Any = None


async def _async_addresses(hass: Any) -> list[str]:
    from homeassistant.components import network

    adapters = await network.async_get_adapters(hass)
    try:
        src = await network.async_get_source_ip(hass, target_ip=getattr(network, "MDNS_TARGET_IP", "224.0.0.251"))
    except Exception:  # noqa: BLE001 - ordering only
        src = None
    return lan_addresses(adapters, src)


async def _async_pin(hass: Any) -> str | None:
    return await hass.async_add_executor_job(local_tls_pin)


async def _async_next_pin(hass: Any) -> str | None:
    try:
        path = hass.config.path(*NEXT_PIN_PARTS)
    except Exception:  # noqa: BLE001 - no config dir known: no next pin
        return None
    return await hass.async_add_executor_job(read_next_pin, path)


def _service_info(node_id: str, host: str, txt: dict[str, str], addrs: list[str]) -> Any:
    from zeroconf.asyncio import AsyncServiceInfo

    return AsyncServiceInfo(SERVICE_TYPE, service_name(node_id), server=server_name(host),
                            parsed_addresses=addrs, port=PORT, properties=txt)


async def _async_refresh(hass: Any, ad: _Ad) -> None:
    """Re-announce; rebuild the record first if the addresses or the TLS pin changed."""
    addrs = await _async_addresses(hass)
    fp = await _async_pin(hass) or ad.fp       # a listener that is briefly down keeps the last pin
    fp2 = await _async_next_pin(hass)
    if addrs and (addrs != ad.addrs or fp != ad.fp or fp2 != ad.fp2):
        txt = build_txt(ad.node_id, ad.version, fp, fp2)
        bad = validate_txt(txt)
        if bad:
            _LOGGER.warning("Sentinel Link discovery record not updated: %s", "; ".join(bad))
        else:
            ad.info = _service_info(ad.node_id, ad.host, txt, addrs)
            ad.addrs, ad.fp, ad.fp2 = addrs, fp, fp2
            _LOGGER.info("Sentinel Link discovery record updated (addresses %s, pin %s, next pin %s)",
                         ", ".join(addrs), "present" if fp else "missing", "present" if "fp2" in txt else "none")
    await ad.aiozc.async_update_service(ad.info)


async def _async_announce_loop(hass: Any, ad: _Ad, every: float) -> None:
    while True:
        await asyncio.sleep(every)
        try:
            await _async_refresh(hass, ad)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - keep announcing
            _LOGGER.warning("Sentinel Link discovery re-announce failed: %s", exc)


async def async_register(hass: Any, version: str, hostname: str | None = None,
                         announce_every: float = ANNOUNCE_EVERY_S) -> bool:
    """Advertise the API on the LAN. Returns True when registered. Never raises."""
    try:
        if hass.data.get(_DATA_KEY):
            return True
        from homeassistant.components import zeroconf

        host = hostname if hostname is not None else socket.gethostname()
        nid = node_id_from_hostname(host)
        fp = await _async_pin(hass)
        fp2 = await _async_next_pin(hass)
        txt = build_txt(nid, version, fp, fp2)
        bad = validate_txt(txt)
        if bad:
            _LOGGER.warning("Sentinel Link discovery not advertised: %s", "; ".join(bad))
            return False
        addrs = await _async_addresses(hass)
        if not addrs:
            _LOGGER.warning("Sentinel Link discovery not advertised: no LAN address")
            return False
        info = _service_info(nid, host, txt, addrs)
        aiozc = await zeroconf.async_get_async_instance(hass)
        await aiozc.async_register_service(info, allow_name_change=True)
        ad = _Ad(aiozc, info, nid, host, str(version), addrs, fp, fp2)
        hass.data[_DATA_KEY] = ad
        if announce_every and announce_every > 0:
            ad.task = hass.async_create_background_task(
                _async_announce_loop(hass, ad, announce_every), "sentinel_link_discovery_announce")
        _LOGGER.info("Sentinel Link discovery advertised as %s on port %s (addresses %s, pin %s)",
                     instance_name(nid), PORT, ", ".join(addrs), "present" if fp else "missing")
        return True
    except Exception as exc:  # noqa: BLE001 - discovery must never stop the API
        _LOGGER.warning("Sentinel Link discovery could not be advertised: %s", exc)
        return False


async def async_unregister(hass: Any) -> None:
    """Withdraw the advertisement (no-op when not registered). Never raises."""
    ad = hass.data.pop(_DATA_KEY, None)
    if not ad:
        return
    if getattr(ad, "task", None) is not None:
        ad.task.cancel()
    try:
        await ad.aiozc.async_unregister_service(ad.info)
    except Exception as exc:  # noqa: BLE001
        _LOGGER.warning("Sentinel Link discovery could not be withdrawn: %s", exc)
