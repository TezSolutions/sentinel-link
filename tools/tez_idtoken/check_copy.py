#!/usr/bin/env python3
"""Fail when a carried copy of tez_idtoken.py differs from the pinned one (TEZ-790 plan 3.3).

Console repos carry ``tez_idtoken.py`` and ``tez_idtoken.sha256`` and run this in their build:

    python3 check_copy.py path/to/tez_idtoken.py path/to/tez_idtoken.sha256

In this repo, ``--write`` refreshes the pin after a deliberate change:

    python3 check_copy.py --write
"""

from __future__ import annotations

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def digest(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main(argv: list[str]) -> int:
    if argv[:1] == ["--write"]:
        src, pin = os.path.join(HERE, "tez_idtoken.py"), os.path.join(HERE, "tez_idtoken.sha256")
        with open(pin, "w", encoding="utf-8") as f:
            f.write(f"{digest(src)}  tez_idtoken.py\n")
        print(f"pinned {digest(src)}")
        return 0
    src = argv[0] if argv else os.path.join(HERE, "tez_idtoken.py")
    pin = argv[1] if len(argv) > 1 else os.path.join(HERE, "tez_idtoken.sha256")
    with open(pin, encoding="utf-8") as f:
        want = f.read().split()[0]
    got = digest(src)
    if got != want:
        print(f"tez_idtoken.py differs from the pinned copy: {got} != {want}. "
              "Copy the file from sentinel-link/tools/tez_idtoken/ instead of editing it here.", file=sys.stderr)
        return 1
    print("tez_idtoken.py matches the pin")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
