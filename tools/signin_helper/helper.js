/* Tez sign-in helper (TEZ-790 S2, D-G1). Static page on https://signin.tezsolutions.in/, opened as a pop-up by a Sentinel hub
   portal on its remote name. It runs Google's web sign-in with the hub's one-time nonce and posts the ID token back to the
   page that opened it, and only if that page is on an allowed Tez origin. It stores nothing, sets no cookies and never sees
   a password. The hub checks the token (signature, audience, nonce) and decides who signs in. */
(() => {
  "use strict";
  const CLIENT_ID = "@@GOOGLE_WEB_CLIENT_ID@@";            // filled in at deploy from the "home-sentinel" project (S3)
  const ALLOWED = /^https:\/\/[a-z0-9-]{1,63}\.portal\.tezsolutions\.in$/;
  const q = new URLSearchParams(location.search);
  const nonce = q.get("nonce") || "", origin = q.get("origin") || "", hub = (q.get("hub") || "").slice(0, 60);
  const $ = id => document.getElementById(id);
  const show = id => { for (const s of document.querySelectorAll("main > section")) s.hidden = s.id !== id; };
  const bye = () => window.close();
  for (const id of ["close1", "close2", "close3", "cancel"]) $(id).onclick = bye;

  if (!/^[A-Za-z0-9_-]{20,100}$/.test(nonce) || !ALLOWED.test(origin) || !window.opener) return show("s-bad");
  if (CLIENT_ID.startsWith("@@")) return show("s-unset");
  if (hub) $("hub").textContent = hub;
  show("s-ready");

  const send = msg => { try { window.opener.postMessage({ type: "tez-signin", ...msg }, origin); } catch (e) { /* opener gone */ } };
  let tries = 0;
  const start = () => {
    if (!(window.google && google.accounts && google.accounts.id)) {
      if (++tries > 50) return show("s-offline");
      return setTimeout(start, 100);
    }
    google.accounts.id.initialize({
      client_id: CLIENT_ID, nonce, auto_select: false, cancel_on_tap_outside: true, ux_mode: "popup", itp_support: true,
      callback: r => {
        if (!r || typeof r.credential !== "string") return;
        send({ id_token: r.credential });
        show("s-done");
        setTimeout(bye, 900);
      },
    });
    const dark = matchMedia("(prefers-color-scheme: dark)").matches;
    google.accounts.id.renderButton($("gbtn"), { type: "standard", theme: dark ? "filled_black" : "outline", size: "large",
      text: "continue_with", shape: "rectangular", logo_alignment: "left", width: 280 });
  };
  const s = document.createElement("script");
  s.src = "https://accounts.google.com/gsi/client"; s.async = true;
  s.onerror = () => show("s-offline");
  document.head.appendChild(s);
  start();
})();
