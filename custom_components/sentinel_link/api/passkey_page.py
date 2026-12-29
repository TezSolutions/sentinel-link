"""The passkey button on the Link sign-in page (TEZ-1018): when it is offered, what the page needs for it, and the check of its answer.

The code stays on the page in every case.  Who has which passkey, and the check itself, belong to Hub Mgmt (hub_mgmt/passkeys.py)."""
from __future__ import annotations

import html
import json
import secrets
from typing import Any

from aiohttp import web
from homeassistant.core import HomeAssistant

FAILED_TEXT = "That passkey did not work. Try again, or use the code."
PHONE_APP = "in.tezsolutions.homesentinel"       # gateway/phones.py HS_CLIENT_ID: for the app the code stays first (TEZ-790)


def service(hass: HomeAssistant) -> Any:
    """Hub Mgmt's passkeys, or None on a hub without them."""
    return (hass.data.get("hub_mgmt") or {}).get("passkeys")


def offers(request: web.Request) -> bool:
    """Not inside an app's own web view: a passkey cannot be used there.  The system browser that a phone app opens is fine."""
    ua = request.headers.get("User-Agent", "")
    if "; wv)" in ua:
        return False
    return "Safari/" in ua or not any(n in ua for n in ("iPhone", "iPad"))


async def page_options(hass: HomeAssistant, request: web.Request, user: Any, ticket: str) -> dict[str, Any] | None:
    svc = service(hass)
    return await svc.ask("link", user, svc.address_of(request.host), "link:" + ticket) if svc is not None and offers(request) else None


async def page_check(hass: HomeAssistant, request: web.Request, user: Any, ticket: str, answer: Any) -> bool:
    svc = service(hass)
    try:
        data = json.loads(answer)
    except (TypeError, ValueError):
        return False
    return svc is not None and await svc.check(data, "link", user, svc.address_of(request.host), "link:" + ticket)


_SCRIPT = """
(function () {
  var box = document.getElementById("pk"), b = document.getElementById("pkb"), f = document.getElementById("pkf"), m = document.getElementById("pkm");
  if (!window.PublicKeyCredential || !navigator.credentials || !window.isSecureContext) return;
  var o = JSON.parse(document.getElementById("pko").textContent);
  function raw(s) { s = atob(s.replace(/-/g, "+").replace(/_/g, "/")); return Uint8Array.from(s, function (c) { return c.charCodeAt(0); }); }
  function txt(b) { var s = ""; new Uint8Array(b).forEach(function (x) { s += String.fromCharCode(x); }); return btoa(s).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, ""); }
  o.challenge = raw(o.challenge);
  o.allowCredentials.forEach(function (c) { c.id = raw(c.id); });
  box.hidden = false;
  b.addEventListener("click", function () {
    b.disabled = true; m.textContent = "";
    navigator.credentials.get({ publicKey: o }).then(function (c) {
      var r = c.response;
      f.elements.passkey.value = JSON.stringify({ id: c.id, response: { clientDataJSON: txt(r.clientDataJSON), authenticatorData: txt(r.authenticatorData),
        signature: txt(r.signature), userHandle: r.userHandle ? txt(r.userHandle) : null } });
      f.submit();
    }).catch(function () { b.disabled = false; m.textContent = "The passkey was not used. Try again, or enter the code."; });
  });
})();
"""


def page_parts(options: dict[str, Any], hidden: str, *, first: bool) -> tuple[str, str]:
    """(html, script nonce) of the passkey button.  It shows itself only when the browser can use a passkey."""
    nonce = secrets.token_urlsafe(16)
    data = json.dumps(options).replace("<", "\\u003c")
    return (f'<div id="pk" hidden><form method="post" id="pkf">{hidden}<input type="hidden" name="passkey" value="">'
            f'<button type="button" id="pkb"{"" if first else " class=g"}>Use your passkey</button></form>'
            f'<p class="s" id="pkm" role="status" style="margin:10px 0 0">{"Or enter the code:" if first else ""}</p></div>'
            f'<script type="application/json" id="pko">{data}</script><script nonce="{html.escape(nonce)}">{_SCRIPT}</script>'), nonce
