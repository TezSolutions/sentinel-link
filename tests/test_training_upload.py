"""TEZ-1205: a picture uploaded for training can't take gigabytes of the hub's memory.  Run: python3 -m pytest tests/test_training_upload.py
Needs Pillow, which the hub core has. The picture tests are skipped without it."""
import asyncio
import base64
import importlib.util
import io
import pathlib
import struct
import sys
import threading
import types
import zlib

import pytest

CC = pathlib.Path(__file__).resolve().parents[1] / "custom_components"
if not CC.exists():         # inside an image: stack/regression next to stack/HA
    CC = pathlib.Path(__file__).resolve().parents[1] / "HA/config/custom_components"


@pytest.fixture
def tr(tmp_path, monkeypatch):
    """training.py with a stand-in hub core and a clips folder with one model and one category."""
    def mod(name, **kw):
        m = types.ModuleType(name)
        m.__dict__.update(kw)
        monkeypatch.setitem(sys.modules, name, m)
        return m

    ws = mod("homeassistant.components.websocket_api", websocket_command=lambda schema: lambda f: f, async_response=lambda f: f)
    mod("homeassistant")
    mod("homeassistant.components", websocket_api=ws)
    mod("homeassistant.helpers")
    mod("homeassistant.helpers.aiohttp_client", async_get_clientsession=None)
    mod("voluptuous", Required=lambda k: k, Optional=lambda k: k, In=lambda v: v)
    sp = importlib.util.spec_from_file_location("training_under_test", CC / "hub_mgmt/training.py")
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    (tmp_path / "boxes/dataset/full").mkdir(parents=True)
    m.CLIPS = str(tmp_path)
    m.saved = lambda: sorted((tmp_path / "boxes/dataset/full").iterdir())
    return m


def png_header(w, h):
    """A PNG that says it is w x h and holds no picture: only code that reads the size first can judge it."""
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", b"")


def picture(fmt="JPEG", size=(300, 200), mode="RGB", **kw):
    from PIL import Image
    b = io.BytesIO()
    Image.new(mode, size).save(b, fmt, **kw)
    return b.getvalue()


# ---- size
@pytest.mark.parametrize("size", [(10000, 5001), (13300, 13300), (30000, 30000)])     # above ours, near and above Pillow's own limit
def test_too_many_pixels_is_refused_before_unpacking(tr, monkeypatch, size):
    pytest.importorskip("PIL")
    from PIL import ImageFile
    monkeypatch.setattr(ImageFile.ImageFile, "load", lambda self: pytest.fail("the picture was unpacked"))
    with pytest.raises(tr._Bad, match="File 1 has too many pixels .at most 50 million"):
        tr._save_images("boxes", "full", [png_header(*size)])
    assert tr.saved() == []


def test_exactly_the_limit_is_unpacked(tr, monkeypatch):
    pytest.importorskip("PIL")
    from PIL import PngImagePlugin
    seen = []

    def load(self):
        seen.append(self.size)
        raise OSError
    monkeypatch.setattr(PngImagePlugin.PngImageFile, "load", load)
    with pytest.raises(tr._Bad, match="not a valid image"):
        tr._save_images("boxes", "full", [png_header(10000, 5000)])
    assert seen == [(10000, 5000)]


def test_one_too_large_file_stops_the_whole_upload(tr):
    pytest.importorskip("PIL")
    with pytest.raises(tr._Bad, match="File 2 has too many pixels"):
        tr._save_images("boxes", "full", [picture(), png_header(9000, 9000)])
    assert tr.saved() == []


def test_other_formats_are_refused(tr):
    pytest.importorskip("PIL")
    inner = png_header(9000, 9000)
    ico = struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, len(inner), 22) + inner
    for raw in (ico, picture("WEBP"), picture("GIF"), picture("TIFF"), b"no picture"):
        with pytest.raises(tr._Bad, match="not a JPEG or PNG image"):
            tr._save_images("boxes", "full", [raw])
    assert tr.saved() == []


@pytest.mark.parametrize("fmt,mode", [("JPEG", "RGB"), ("JPEG", "L"), ("PNG", "RGBA"), ("PNG", "P"), ("PNG", "LA")])
def test_normal_pictures_are_stored(tr, fmt, mode):
    pytest.importorskip("PIL")
    from PIL import Image
    assert tr._save_images("boxes", "full", [picture(fmt, (3000, 1500), mode)]) == 1
    with Image.open(tr.saved()[0]) as im:
        assert (im.format, im.mode, im.size) == ("PNG", "RGB", (1024, 512))


def test_a_turned_phone_photo_is_stored_upright(tr):
    pytest.importorskip("PIL")
    from PIL import Image
    im, exif, b = Image.new("RGB", (4000, 3000), "blue"), Image.Exif(), io.BytesIO()
    im.paste("red", (0, 0, 2000, 3000))         # the left half; upright it is the top
    exif[0x112] = 6
    im.save(b, "JPEG", exif=exif)
    tr._save_images("boxes", "full", [b.getvalue()])
    with Image.open(tr.saved()[0]) as out:
        assert out.size == (768, 1024) and not out.getexif()
        assert out.getpixel((384, 100))[0] > 200 and out.getpixel((384, 900))[2] > 200


# ---- one at a time
def upload(tr, monkeypatch, connection, store):
    """The real command and lock, with stand-ins for the NVR and for the work on the pictures."""
    async def cfg(hass):
        return {"boxes": {"object_config": {"objects": ["box"]}}}
    monkeypatch.setattr(tr, "_model_cfg", cfg)
    monkeypatch.setattr(tr, "_store_images", store)
    hass = types.SimpleNamespace(data={"hub_mgmt": {}},
                                 async_add_executor_job=lambda f, *a: asyncio.get_running_loop().run_in_executor(None, f, *a))
    msg = {"id": 1, "model": "boxes", "category": "full", "images": [base64.b64encode(b"x").decode()]}
    return tr.ws_train_upload(hass, connection, msg)


class Connection:
    def __init__(self, admin=True):
        self.user, self.sent = types.SimpleNamespace(id="u", name="u", is_admin=admin), []

    def send_result(self, _id, result):
        self.sent.append(result)

    def send_error(self, _id, code, text):
        self.sent.append((code, text))


def test_a_second_upload_is_refused_while_one_runs(tr, monkeypatch):
    started, go, calls = threading.Event(), threading.Event(), []

    def store(*a):
        calls.append(a)
        started.set()
        assert go.wait(10)
        return 1

    async def run():
        a, b, c, d = (Connection() for _ in range(4))
        first = asyncio.create_task(upload(tr, monkeypatch, a, store))
        try:
            assert await asyncio.to_thread(started.wait, 10)
            await asyncio.gather(upload(tr, monkeypatch, b, store), upload(tr, monkeypatch, c, store))
            for x in (b, c):
                assert x.sent == [("invalid", "Another upload is in progress. Try again in a moment")]
            assert len(calls) == 1
        finally:
            go.set()
        await first
        assert a.sent == [{"ok": True, "saved": 1}]
        await upload(tr, monkeypatch, d, store)
        assert d.sent == [{"ok": True, "saved": 1}]
    asyncio.run(run())


def test_a_trainer_who_disconnects_does_not_open_the_way_for_a_second_upload(tr, monkeypatch):
    started, go = threading.Event(), threading.Event()

    def store(*a):
        started.set()
        assert go.wait(10)
        return 1

    async def run():
        first, b = asyncio.create_task(upload(tr, monkeypatch, Connection(), store)), Connection()
        try:
            assert await asyncio.to_thread(started.wait, 10)
            first.cancel()
            await asyncio.gather(first, return_exceptions=True)
            await upload(tr, monkeypatch, b, store)         # the first one's thread still works on its pictures
            assert b.sent[0][0] == "invalid"
        finally:
            go.set()
    asyncio.run(run())


def test_a_failed_upload_does_not_block_the_next(tr, monkeypatch):
    def fail(*a):
        raise RuntimeError("disk full")
    a, b = Connection(), Connection()
    asyncio.run(upload(tr, monkeypatch, a, fail))
    asyncio.run(upload(tr, monkeypatch, b, lambda *a: 1))
    assert a.sent == [("training_failed", "disk full")] and b.sent == [{"ok": True, "saved": 1}]
