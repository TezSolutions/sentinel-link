"""Compare the WebSocket command schemas of two HA core trees for the commands in allowlist v1 (TEZ-587).

Usage: python3 diff_ha_ws_commands.py <old homeassistant/ dir> <new homeassistant/ dir> <allowlist_v1.json>

Reads the source only (no import). For each `websocket_command({...})` decorator and each
`async_register_command(hass, "type", handler, schema)` call it records the schema text. An allowlisted command
whose schema text changed, appeared, or went missing between the two trees is printed. Exit 0 = no change.
"""
import ast
import json
import pathlib
import sys


def _type_of(d: ast.Dict):
    for k, v in zip(d.keys, d.values):
        key = k.args[0] if isinstance(k, ast.Call) and k.args else k     # vol.Required("type") or "type"
        if isinstance(key, ast.Constant) and key.value == "type" and isinstance(v, ast.Constant):
            return v.value
    return None


def scan(root: pathlib.Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in sorted(root.rglob("*.py")):
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        rel = str(f.relative_to(root))
        for n in ast.walk(tree):
            if not isinstance(n, ast.Call):
                continue
            name = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            if name == "websocket_command" and n.args and isinstance(n.args[0], ast.Dict):
                t = _type_of(n.args[0])
                if t:
                    out.setdefault(t, []).append(f"{rel}: {ast.unparse(n.args[0])}")
            elif name == "async_register_command" and len(n.args) >= 2 and isinstance(n.args[1], ast.Constant) \
                    and isinstance(n.args[1].value, str):
                schema = ast.unparse(n.args[3]) if len(n.args) > 3 else "-"
                out.setdefault(n.args[1].value, []).append(f"{rel}: {schema}")
    return {t: sorted(v) for t, v in out.items()}


def main() -> int:
    old, new = scan(pathlib.Path(sys.argv[1])), scan(pathlib.Path(sys.argv[2]))
    al = json.load(open(sys.argv[3]))
    cmds = sorted(al["commands"])
    changed = 0
    for t in cmds:
        a, b = old.get(t), new.get(t)
        if a == b:
            continue
        changed += 1
        print(f"CHANGED {t}")
        for line in a or ["(missing)"]:
            print(f"  old {line}")
        for line in b or ["(missing)"]:
            print(f"  new {line}")
    missing = [t for t in cmds if t not in old]
    print(f"allowlisted commands: {len(cmds)}; found in old tree: {len(cmds) - len(missing)}; "
          f"not found by the scanner (registered another way): {', '.join(missing) or 'none'}")
    print(f"core commands: old {len(old)}, new {len(new)}; added in new: {', '.join(sorted(set(new) - set(old))) or 'none'}; "
          f"removed: {', '.join(sorted(set(old) - set(new))) or 'none'}")
    print(f"allowlisted commands with a changed schema: {changed}")
    return 1 if changed else 0


if __name__ == "__main__":
    sys.exit(main())
