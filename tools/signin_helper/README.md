# Tez sign-in helper (TEZ-790 S2)

Static page for `https://signin.tezsolutions.in/` (board decision D-G1). A Sentinel hub portal opens it as a pop-up, on the
hub's remote name only (`https://<name>.portal.tezsolutions.in`), because Google runs its web sign-in only on registered
addresses and a hub's LAN address can't be registered.

Flow: the portal asks its hub for a one-time nonce (bound to a secret the portal keeps), opens
`/?nonce=…&origin=https://<name>.portal.tezsolutions.in&hub=<name>`, the page runs Google's sign-in with that nonce and posts
`{type: "tez-signin", id_token}` to `window.opener`, with the target origin set to `origin`. The page checks `origin` against
`^https://[a-z0-9-]{1,63}\.portal\.tezsolutions\.in$`, so a token is never posted to any other site; the browser also drops the
message if the opener is not really on that origin. The hub then checks the token (signature, audience, nonce) and decides
who signs in. The page stores nothing, sets no cookies and never sees a password.

Deploy (needs its own G6 card): replace `@@GOOGLE_WEB_CLIENT_ID@@` in `helper.js` with the Web client id from the
"home-sentinel" project (setup values, S3), add `https://signin.tezsolutions.in` as an authorised JavaScript origin of that
client, and serve the four files with:

* `Content-Security-Policy` as in the `<meta>` tag (header form preferred). Google's button needs `style-src 'unsafe-inline'` and `img-src data:` (found in the G3 run); scripts stay limited to `'self'` and Google's script. `Referrer-Policy: no-referrer`
* **no** `Cross-Origin-Opener-Policy: same-origin` (it would cut `window.opener`); `same-origin-allow-popups` is fine
* `X-Frame-Options: DENY`, `Cache-Control: no-cache` for `index.html`

Without a client id the page shows "Google sign-in isn't ready yet" and the portal keeps offering the password.
