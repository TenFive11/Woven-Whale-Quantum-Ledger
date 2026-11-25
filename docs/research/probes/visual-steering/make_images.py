"""Write 400x400 PNGs: a red heart and a blank white image. Usage: make_images.py <out_dir>"""
import struct, sys, zlib
from pathlib import Path

def png(path, pixel):
    w = h = 400
    rows = bytearray()
    for y in range(h):
        rows.append(0)
        for x in range(w):
            rows += bytes(pixel(x, y))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    data = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    data += chunk(b"IDAT", zlib.compress(bytes(rows), 9)) + chunk(b"IEND", b"")
    Path(path).write_bytes(data)

def heart(x, y):
    u, v = (x - 200) / 130.0, (215 - y) / 130.0   # centred, y up
    inside = (u * u + v * v - 1) ** 3 - u * u * v ** 3 <= 0
    return (220, 20, 60) if inside else (255, 255, 255)

out = Path(sys.argv[1])
png(out / "red_heart.png", heart)
png(out / "blank.png", lambda x, y: (255, 255, 255))
print("ok")
