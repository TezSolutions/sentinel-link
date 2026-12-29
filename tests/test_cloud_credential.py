"""No cloud credential in code (TEZ-667): the flespi token is provisioned per node, never a code default.
Unset username = cloud link stays off with a clear log line, no thread, no crash.
Run: python -m pytest tests/test_cloud_credential.py   (needs paho-mqtt)"""
import asyncio, importlib, logging, os, re, socket, subprocess, sys, types

import pytest

pytest.importorskip("paho")

ROOT = os.path.join(os.path.dirname(__file__), "..")
PKG = os.path.join(ROOT, "custom_components", "sentinel_link")
if not os.path.isdir(PKG):  # image copy: stack/regression -> stack/HA/config
    PKG = os.path.join(ROOT, "HA", "config", "custom_components", "sentinel_link")
pkg = types.ModuleType("sl_cred_under_test"); pkg.__path__ = [PKG]; sys.modules["sl_cred_under_test"] = pkg
cc = importlib.import_module("sl_cred_under_test.cloud_client")
const = importlib.import_module("sl_cred_under_test.const")

# A flespi token is 64 alphanumerics; flag any long opaque alphanumeric literal in source.
# Only a container image digest (name@sha256:<hex>) is let through: it is public and has the same length.
# The one file with test keys on purpose: made by gen_vectors.py for the ID token checker, never shipped to a site (TEZ-790).
TEST_KEYS = os.path.join("tools", "tez_idtoken", "vectors.json")
TOKEN_SHAPE = re.compile(r"(?<!@sha256:)(?<![A-Za-z0-9_/.-])[A-Za-z0-9]{40,}(?![A-Za-z0-9_/.-])")


def _source_files():
    try:  # whole tracked tree when run from the git repo
        out = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True, check=True).stdout
        files = [os.path.join(ROOT, f) for f in out.splitlines()]
    except (OSError, subprocess.CalledProcessError):
        files = [os.path.join(d, f) for d, _, fs in os.walk(PKG) for f in fs]
    # Vendored minified Swagger UI (api/static/) carries the base64 alphabet and long identifiers.
    return [f for f in files if f.endswith((".py", ".json", ".yaml", ".yml", ".md", ".sh", ".txt", ".js"))
            and os.path.isfile(f) and f"{os.sep}api{os.sep}static{os.sep}" not in f and not f.endswith(TEST_KEYS)]


def test_no_default_cloud_username():
    assert const.DEFAULT_CLOUD_USERNAME == ""


def test_no_token_shaped_literal_in_tracked_files():
    hits = []
    for f in _source_files():
        for n, line in enumerate(open(f, encoding="utf-8", errors="ignore"), 1):
            if TOKEN_SHAPE.search(line):
                hits.append(f"{os.path.relpath(f, ROOT)}:{n}")  # location only, never the value
    assert not hits, f"token-shaped literal(s) found: {hits}"


def _client(loop, username, port=1):
    return cc.SentinelCloudClient(loop=loop, node_id="cred-test", host="127.0.0.1", port=port,
                                  username=username, password="", use_tls=False, ha_version="test")


def test_unset_username_keeps_cloud_off(caplog):
    loop = asyncio.new_event_loop()
    try:
        c = _client(loop, "")
        with caplog.at_level(logging.WARNING):
            c.start()
        assert c.is_configured is False
        assert c._thread is None and c.is_connected is False
        assert c.status_text == const.CLOUD_STATUS_NOT_CONFIGURED
        assert any("no cloud username provisioned" in r.getMessage() for r in caplog.records)
        c.publish_heartbeat(); c.publish_system_metrics({"cpu": 1}); c.disconnect()  # all no-ops, no crash
    finally:
        loop.close()


def test_configured_username_starts_thread():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()  # closed port: connect fails, retries
    loop = asyncio.new_event_loop()
    try:
        c = _client(loop, "fixture-user", port)
        c.start()
        assert c.is_configured is True and c._thread is not None and c._thread.is_alive()
        c.disconnect()
        assert not c._thread.is_alive()
    finally:
        loop.close()
