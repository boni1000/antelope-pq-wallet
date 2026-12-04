#!/usr/bin/env python3
"""Draw the extension icons (no dependencies): a blue rounded square with a white key. Writes static/icons/*.png."""
import math
import os
import struct
import zlib

BLUE = (31, 63, 143)
WHITE = (255, 255, 255)


def inside(x, y):
    """Shape in a 64x64 design space: 0 = outside, 1 = blue, 2 = white."""
    r = 14
    cx, cy = min(max(x, r), 64 - r), min(max(y, r), 64 - r)
    if math.hypot(x - cx, y - cy) > r:
        return 0
    d = math.hypot(x - 24, y - 32)
    if 8 <= d <= 14:  # ring
        return 2
    if 35 <= x <= 55 and 29 <= y <= 35:  # shaft
        return 2
    if (44 <= x <= 50 and 32 <= y <= 44) or (50 <= x <= 56 and 32 <= y <= 41):  # teeth
        return 2
    return 1


def png(size):
    rows = []
    ss = 4  # supersampling
    for py in range(size):
        row = bytearray([0])
        for px in range(size):
            acc = [0, 0, 0, 0]
            for sy in range(ss):
                for sx in range(ss):
                    x = (px + (sx + 0.5) / ss) * 64 / size
                    y = (py + (sy + 0.5) / ss) * 64 / size
                    k = inside(x, y)
                    if k:
                        c = WHITE if k == 2 else BLUE
                        acc[0] += c[0]; acc[1] += c[1]; acc[2] += c[2]; acc[3] += 255
            n = ss * ss
            a = acc[3] / n
            if a:
                row += bytes([round(acc[0] * 255 / acc[3]), round(acc[1] * 255 / acc[3]), round(acc[2] * 255 / acc[3]), round(a)])
            else:
                row += bytes([0, 0, 0, 0])
        rows.append(bytes(row))
    raw = b"".join(rows)
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


out = os.path.join(os.path.dirname(__file__), "..", "static", "icons")
os.makedirs(out, exist_ok=True)
for s in (16, 32, 48, 128):
    with open(os.path.join(out, f"{s}.png"), "wb") as f:
        f.write(png(s))
print("icons written to", os.path.normpath(out))
