# tez_idtoken: Google and Apple ID token check (TEZ-790 step S1)

One Python file that the hub (`sentinel_link`) and the client consoles use to check a Google or Apple
ID token. Sentinel Z gets a Kotlin port that runs the same `vectors.json`.

| File | What it is |
|---|---|
| `tez_idtoken.py` | The checker. Needs PyJWT 2.8+ and `cryptography` (both already on the hub through Home Assistant). |
| `tez_idtoken.sha256` | Pin of `tez_idtoken.py`. Console repos carry the file and the pin. |
| `check_copy.py` | Fails a build when a carried copy differs from the pin. `--write` updates the pin here. |
| `gen_vectors.py` | Makes `vectors.json`: test keys (test only), 36 signed good/bad tokens, 6 key-cache scenarios. |
| `vectors.json` | Shared test vectors for Python and Kotlin. |
| `test_tez_idtoken.py` | Runs the vectors, the disk cache and a local HTTPS key endpoint. |

## Use

```python
import tez_idtoken as t

google_keys = t.KeyCache(t.GOOGLE, cache_path="/config/.storage/sentinel_link.jwks.google.json")
try:
    who = t.verify("google", id_token, audiences=CLIENT_IDS, nonce=raw_nonce_issued_by_us,
                   keys=google_keys, require_verified_email=first_link)
except t.IdTokenError as e:
    log(outcome="wrong_provider_token" if e.code != "keys_unavailable" else "keys_unavailable")
    ...
person = links.lookup(("google", who.sub))   # match on (provider, sub) only
```

- Call `verify` from an executor thread in async code: a key refresh does a blocking HTTPS fetch (10 s timeout).
- `keys.status()["state"]` is `fresh`, `stale` (inside the 48 h grace) or `unavailable`; the hub warns the
  owner when it is not `fresh`.
- The caller owns the nonce: issue it, bind it to the PKCE challenge or browser cookie, consume it once
  (plan section 3.2). For Apple, the client passes `t.nonce_hash(raw)` to Apple; the server passes the raw nonce here.

## Rules it enforces

Signature with the provider's keys (Google RS256; Apple RS256/ES256; never `none` or HMAC; key type must match
`alg`), `iss`, `aud` in the configured list, `exp` (2 min skew), `iat` not in the future and at most 10 min old,
`nonce`, token at most 8 KB. Keys: refreshed on `max-age` (1 h default, 60 s to 7 days), on an unknown `kid`
at most once per 5 min, failed fetches retried at most once per 5 min, old keys used for 48 h when refresh fails.

## Test

```sh
python3 -m pytest -q tools/tez_idtoken/test_tez_idtoken.py
```

Change the vectors only with `gen_vectors.py`, then re-run the Kotlin port's tests too.
