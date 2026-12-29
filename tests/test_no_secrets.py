"""Secret scan: no key, token or password is written in the code that goes to a site (TEZ-1069).
Two rules on every text file of the integrations:
  1. a value with the form of a key (32 or more hex digits, or the known form of a provider's key);
  2. a fixed value given to a name that ends in key, token, secret or password.
A real exception goes into ALLOWED with its reason. Never put a working key there.
Run: python -m pytest tests/test_no_secrets.py"""
import ast, os, re

import pytest

CC = os.path.join(os.path.dirname(__file__), "..", "custom_components")
if not os.path.isdir(os.path.join(CC, "sentinel_link")):  # image copy: stack/regression -> stack/HA/config
    CC = os.path.join(os.path.dirname(__file__), "..", "HA", "config", "custom_components")
OURS = ("sentinel_link", "hub_mgmt", "zeroconf")
TEXT = (".py", ".json", ".js", ".mjs", ".yaml", ".yml", ".html", ".css", ".txt", ".md", ".sh", ".cfg", ".toml", ".ini", ".env", ".pem", ".key")
THIRD_PARTY = ("swagger-ui",)  # vendored files, not ours to scan for rule 1's plain hex form

FORMS = {
    "hex key": r"(?<![0-9A-Za-z])(?:[0-9a-f]{32,}|[0-9A-F]{32,})(?![0-9A-Za-z])",
    "private key": r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----",
    "AWS": r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])",
    "Google": r"AIza[0-9A-Za-z_-]{35}",
    "GitHub": r"gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40,}",
    "Slack": r"xox[abprs]-[0-9A-Za-z-]{10,}",
    "sk- key": r"(?<![A-Za-z0-9])sk-[0-9A-Za-z_-]{20,}",
    "DigitalOcean": r"do[opr]_v1_[0-9a-f]{64}",
    "Tailscale": r"tskey-[0-9A-Za-z-]{10,}",
    "JWT": r"eyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}",
    "password in a URL": r"[a-z][a-z0-9+.-]*://[^/\s:@{}<>\"'$]+:[^/\s:@{}<>\"'$]{4,}@",
}
NAME = re.compile(r"(?:^|_)(?:api_?key|key|token|secret|password|passwd|pass|credential)$", re.I)
# (file, value): why it is not a secret
ALLOWED = {}


def looks_random(v):
    """A key or password, not a word, a path or the name of a field."""
    if len(v) < 8 or re.search(r"\s|[{}<>]", v) or "/" in v or re.fullmatch(r"[a-z]+(?:[_.:-][a-z0-9]+)*", v):
        return False
    return bool(re.search(r"\d", v)) + bool(re.search(r"[a-z]", v)) + bool(re.search(r"[A-Z]", v)) + bool(re.search(r"[^A-Za-z0-9]", v)) >= 2


def by_form(src):
    return [(n, m.group(0)) for n, rx in FORMS.items() for m in re.finditer(rx, src)]


def by_name(src):
    """Fixed values that Python code gives to a name such as API_KEY: assignment, argument, default or dict entry."""
    out = []

    def check(name, node):
        if isinstance(name, str) and NAME.search(name) and isinstance(node, ast.Constant) and isinstance(node.value, str) and looks_random(node.value):
            out.append((name, node.value))

    for n in ast.walk(ast.parse(src)):
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                check(getattr(t, "id", getattr(t, "attr", None)), n.value)
        elif isinstance(n, ast.keyword):
            check(n.arg, n.value)
        elif isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                check(getattr(k, "value", None), v)
        elif isinstance(n, ast.arguments):
            a = n.posonlyargs + n.args
            for arg, d in list(zip(a[len(a) - len(n.defaults):], n.defaults)) + list(zip(n.kwonlyargs, n.kw_defaults)):
                check(arg.arg, d)
    return out


def files():
    for part in OURS:
        for d, _, names in os.walk(os.path.join(CC, part)):
            for f in names:
                if f.endswith(TEXT) and "__pycache__" not in d:
                    yield os.path.join(d, f)


def test_no_key_token_or_password_in_the_code():
    seen, bad = 0, []
    for p in files():
        seen += 1
        with open(p, encoding="utf-8", errors="replace") as fh:
            src = fh.read()
        rel = os.path.relpath(p, CC)
        found = by_form(src) + (by_name(src) if p.endswith(".py") else [])
        if any(t in p for t in THIRD_PARTY):
            found = [x for x in found if x[0] != "hex key"]
        # the value itself stays out of the test log
        bad += [f"{rel}: {what} ({v[:4]}..., {len(v)} characters)" for what, v in found if (rel, v) not in ALLOWED]
    assert seen > 50, "the integrations are not where this test looks"
    assert not bad, "\n".join(bad)


HEX = "0123456789ABCDEF" * 2


@pytest.mark.parametrize("src", [
    f'GEO_API_KEY = "{HEX}"', f'url = "https://x.example/?key={HEX}"', f'X = "{HEX.lower()}"',
    'DEFAULT_LOCAL_PASSWORD = "Exam' + 'ple#123"', 'connect(password="Exam' + 'ple#123")', 'c = {"api_key": "Exam' + 'ple#123"}',
    'def f(token="Exam' + 'ple123"): pass', 'x = "AKIA' + 'ABCDEFGHIJKLMNOP"', 'x = "gh' + 'p_' + "a1" * 18 + '"',
    'x = "mqtt://user:' + 'hunter22@broker"', 'x = "-----BEGIN EC ' + 'PRIVATE KEY-----"',
])
def test_the_scan_finds_a_key(src):
    assert by_form(src) + by_name(src)


@pytest.mark.parametrize("src", [
    'CONF_CLOUD_PASSWORD = "cloud_password"', 'DEFAULT_CLOUD_PASSWORD = ""', 'key = "sensor.kitchen"', 'token = make()',
    'x = "https://github.com/TezSolutions/sentinel-link"', 'f(translation_key="cpu_temperature")',
])
def test_the_scan_leaves_ordinary_code_alone(src):
    assert not by_form(src) + by_name(src)
