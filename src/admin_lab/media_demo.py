"""Generate fictional media fixtures; never read screen, camera or microphone."""

import argparse
import logging
import math
import struct
import wave
import zlib
from io import BytesIO
from pathlib import Path

logger = logging.getLogger(__name__)

WIDTH = 320
HEIGHT = 180
RATE = 16000
FONT = {
    "D": ("1110", "1001", "1001", "1001", "1110"),
    "E": ("1111", "1000", "1110", "1000", "1111"),
    "M": ("10001", "11011", "10101", "10001", "10001"),
    "O": ("0110", "1001", "1001", "1001", "0110"),
}
BARS = (
    (235, 235, 235),
    (220, 210, 45),
    (45, 205, 210),
    (55, 190, 90),
    (200, 65, 185),
    (210, 65, 65),
    (60, 85, 205),
)


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def _demo_mark(x: int, y: int) -> bool:
    """Visible DEMO marking, in a tiny built-in bitmap font."""
    if not 6 <= y < 26:
        return False
    column = (x - 8) // 4
    if x < 8:
        return False
    row = (y - 6) // 4
    for glyph in FONT.values():
        width = len(glyph[0])
        if 0 <= column < width:
            return glyph[row][column] == "1"
        column -= width + 1
    return False


def _pixel(pattern: str, x: int, y: int) -> tuple[int, int, int]:
    if y < 32:
        return (255, 255, 255) if _demo_mark(x, y) else (22, 32, 54)
    if pattern == "color-bars":
        return BARS[min(x * len(BARS) // WIDTH, len(BARS) - 1)]
    if 18 <= x < 302 and 45 <= y < 157:
        if y < 58:
            return (126, 158, 194)
        if 30 <= x < 95 and 70 <= y < 145:
            return (198, 211, 227)
        if 110 <= x < 284 and (y - 70) % 18 < 5:
            return (106, 130, 163)
        return (232, 239, 248)
    return (46, 65, 92)


def _png(pattern: str) -> bytes:
    rows = bytearray()
    for y in range(HEIGHT):
        rows.append(0)
        for x in range(WIDTH):
            rows.extend(_pixel(pattern, x, y))
    header = struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 2, 0, 0, 0)
    label = b"Description\x00Synthetic DEMO - no real capture"
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", header)
        + _chunk(b"tEXt", label)
        + _chunk(b"IDAT", zlib.compress(bytes(rows)))
        + _chunk(b"IEND", b"")
    )


def _test_tone() -> bytes:
    """One second of a quiet synthetic 440 Hz calibration tone; no recording."""
    frames = bytearray()
    for index in range(RATE):
        envelope = min(1.0, index / 160, (RATE - 1 - index) / 160)
        sample = round(2500 * envelope * math.sin(2 * math.pi * 440 * index / RATE))
        frames.extend(struct.pack("<h", sample))
    buffer = BytesIO()
    with wave.open(buffer, "wb") as stream:
        stream.setnchannels(1)
        stream.setsampwidth(2)
        stream.setframerate(RATE)
        stream.writeframes(bytes(frames))
    return buffer.getvalue()


def generate_examples(destination: Path) -> tuple[Path, ...]:
    """Create a new folder for three explicitly synthetic, fixed media files."""
    destination.mkdir(parents=False, exist_ok=False)
    files = {
        "screen-demo.png": _png("mock-screen"),
        "camera-test-pattern.png": _png("color-bars"),
        "audio-test-tone.wav": _test_tone(),
    }
    paths = []
    for name, content in files.items():
        path = destination / name
        with path.open("xb") as stream:
            stream.write(content)
        paths.append(path)
    return tuple(paths)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    parser = argparse.ArgumentParser(description="Génération locale de médias fictifs")
    parser.add_argument("--output", type=Path, default=Path("demo-media"))
    args = parser.parse_args()
    try:
        paths = generate_examples(args.output)
    except FileExistsError:
        parser.error("Le dossier existe déjà ; choisir un nouveau dossier.")
    logger.info("Médias synthétiques créés, sans capture réelle :")
    for path in paths:
        logger.info("%s", path)


if __name__ == "__main__":
    main()
