"""Contract test 4, inside a candidate HA image: is the route B target still there, and does the
built-in zeroconf setup still reach it by a module-global lookup (so the shim's replacement takes
effect)? Imports the shim from <config>/custom_components, as HA's loader would.
  python3 shimcheck.py <config dir>
Prints one "SHIMCHECK {json}" line; exit 0 when ok.
"""
import json
import sys

sys.path.insert(0, sys.argv[1])
import homeassistant.const as hc  # noqa: E402
import zeroconf  # noqa: E402

import custom_components.zeroconf as shim  # noqa: E402

r = {"ha": hc.__version__, "zeroconf_lib": zeroconf.__version__, **shim.shim_check()}
src = open(shim._core.__file__).read()
r["defined_in_builtin"] = f"def {shim.TARGET}(" in src or f"async def {shim.TARGET}(" in src
r["calls_in_builtin"] = src.count(f"await {shim.TARGET}(")
print("SHIMCHECK " + json.dumps(r))
sys.exit(0 if r["ok"] else 1)
