"""Where does a sign-in come from: the site, or the internet?  Pure Python, no hub imports.  THE one place for this rule (TEZ-975).

A sign-in from the internet needs a second step; a sign-in on the site network or the tailnet stays as it is.  "Internet" is decided by the
visitor's real address, after the proxies in front of the hub have been resolved (nginx `real_ip`, the hub's trusted proxies), and never by the
name of the gateway, so replacing the gateway changes nothing here.

Fails closed: an address that is missing or cannot be read counts as the internet.
"""
from __future__ import annotations

import ipaddress
from typing import Any

NEEDS_2FA = "needs_2fa"          # sign-in history outcome, and the machine-readable code of the refusal
REFUSED_TEXT = ("Two-step sign-in is needed from outside the site. Turn it on under My account while on the site network, "
                "or ask your site admin.")

# Spelled out on purpose.  `ip.is_private` leaves out the tailnet range and includes ranges that are not a site network.
LOCAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "100.64.0.0/10",                                    # tailnet
    "::1/128", "fc00::/7", "fe80::/10",                 # loopback, private (the tailnet's IPv6 range is inside), link-local
))


def from_internet(addr: Any) -> bool:
    try:
        ip = ipaddress.ip_address(str(addr).strip())
    except ValueError:
        return True
    ip = getattr(ip, "ipv4_mapped", None) or ip         # ::ffff:192.168.1.5 is 192.168.1.5
    return not any(ip in net for net in LOCAL_NETS)
