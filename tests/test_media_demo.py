"""Media fixtures must be deterministic and valid without sensor access."""

import struct
import wave
import zlib

import pytest

from admin_lab.media_demo import HEIGHT, RATE, WIDTH, generate_examples


def read_png(path):
    data = path.read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    position = 8
    chunks = {}
    while position < len(data):
        size = struct.unpack_from(">I", data, position)[0]
        kind = data[position + 4 : position + 8]
        payload = data[position + 8 : position + 8 + size]
        crc = struct.unpack_from(">I", data, position + 8 + size)[0]
        assert zlib.crc32(kind + payload) == crc
        chunks[kind] = payload
        position += size + 12
    assert b"IEND" in chunks
    assert b"Synthetic DEMO" in chunks[b"tEXt"]
    assert struct.unpack_from(">II", chunks[b"IHDR"]) == (WIDTH, HEIGHT)
    raw = zlib.decompress(chunks[b"IDAT"])
    assert len(raw) == HEIGHT * (WIDTH * 3 + 1)
    return raw


def test_two_distinct_demo_images(tmp_path):
    screen, camera, _ = generate_examples(tmp_path / "media")
    assert read_png(screen) != read_png(camera)


def test_audio_wave_format(tmp_path):
    _, _, audio = generate_examples(tmp_path / "media")
    with wave.open(str(audio), "rb") as stream:
        assert stream.getnchannels() == 1
        assert stream.getsampwidth() == 2
        assert stream.getframerate() == RATE
        assert stream.getnframes() == RATE
        samples = struct.unpack(f"<{RATE}h", stream.readframes(RATE))
    assert 0 < max(samples) <= 2500
    assert samples[0] == samples[-1] == 0


def test_repeatable_fixtures(tmp_path):
    first = generate_examples(tmp_path / "one")
    second = generate_examples(tmp_path / "two")
    assert [path.read_bytes() for path in first] == [path.read_bytes() for path in second]


def test_refuse_overwrite(tmp_path):
    folder = tmp_path / "media"
    folder.mkdir()
    original = folder / "screen-demo.png"
    original.write_bytes(b"existing file")
    with pytest.raises(FileExistsError):
        generate_examples(folder)
    assert original.read_bytes() == b"existing file"
