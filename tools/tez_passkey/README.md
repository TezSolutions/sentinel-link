# tez_passkey: the passkey check (TEZ-1018)

One Python file that the hub (`hub_mgmt`) uses, and that the client consoles can use later, to make the questions for a passkey and to check
the answers. It knows nothing about the hub: no accounts, no storage, no web framework.

| File | What it is |
|---|---|
| `tez_passkey.py` | The check. Needs Yubico's `fido2` 2.2 or newer, below 3. The hub image has it (Home Assistant ships it for another integration). |
| `tez_passkey.sha256` | Pin of `tez_passkey.py`. Whoever carries the file carries the pin. |
| `check_copy.py` | Fails a build when a carried copy differs from the pin. `--write` updates the pin here. |
| `soft_key.py` | A passkey in software for tests. It can cheat: wrong address, no screen lock, old counter. Never ship it. |
| `test_tez_passkey.py` | The tests: `python3 -m pytest -q tools/tez_passkey/test_tez_passkey.py` |

After a change: `check_copy.py --write`, copy the file to `custom_components/hub_mgmt/`, run the tests.

## Library and licence

`fido2` (python-fido2, Yubico) is BSD-2-Clause, with parts under Apache-2.0 and the public suffix list under MPL-2.0. All three allow use in our
products; the notices are in the package. Its only dependency is `cryptography`. We do no cryptography of our own.

What the library leaves to the caller, and this file does: the exact address (the library also accepts names below it), the kinds of key, answers
from inside another page, the signature counter, and that a question works once, for one person, one purpose and one sign-in, for 5 minutes.

## Use

```python
import tez_passkey as t

checks = t.Passkeys()                                   # one per process; open questions live in memory
opts = checks.begin_add(user_id=uid, name="gina", display="Gina", rp_id="node.portal.tezsolutions.in", rp_name="Home", keys=mine, bound=session)
rec = checks.finish_add(answer, user_id=uid, rp_id=..., taken=all_ids, bound=session)        # store it with a name and a date
opts = checks.begin_use("signin", user_id=uid, rp_id=..., keys=mine, bound=signin_id)        # None: nothing to offer here
used = checks.finish_use(answer, "signin", user_id=uid, rp_id=..., keys=mine, bound=signin_id)   # store used["count"]
```

`PasskeyError.code`: `expired` (late, used or somebody else's question), `refused`, `copied` (the counter went back), `exists`.

The caller still has to: ask for the password first, keep another second step, count wrong tries, and decide who may add or remove.
