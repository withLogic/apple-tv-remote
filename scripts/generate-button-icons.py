#!/usr/bin/env python3
"""Generate original, antialiased controller-symbol textures; no external artwork."""
from pathlib import Path
import math
import struct
import zlib

OUT = Path(__file__).resolve().parents[1] / "assets/ui"
SIZE = 64
SS = 4
# Familiar legacy controller colors, tuned for contrast against graphite.
COLORS = {
    "cross": (112, 174, 255),
    "circle": (255, 105, 111),
    "square": (246, 148, 205),
    "triangle": (91, 214, 160),
}
PATHS = {
    "cross": [((15, 15), (49, 49)), ((15, 49), (49, 15))],
    "square": [((13, 13), (51, 13)), ((51, 13), (51, 51)),
               ((51, 51), (13, 51)), ((13, 51), (13, 13))],
    "triangle": [((32, 10), (9, 51)), ((9, 51), (55, 51)), ((55, 51), (32, 10))],
}

def distance(x, y, a, b):
    dx, dy = b[0] - a[0], b[1] - a[1]
    t = max(0, min(1, ((x-a[0])*dx+(y-a[1])*dy)/(dx*dx+dy*dy)))
    return math.hypot(x-a[0]-t*dx, y-a[1]-t*dy)

def inside(name, x, y):
    if name == "circle":
        return abs(math.hypot(x-32, y-32)-23) <= 3.5
    return any(distance(x,y,a,b) <= 3.5 for a,b in PATHS[name])

def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag+data)&0xffffffff)

def make(name, color):
    raw = bytearray()
    for y in range(SIZE):
        raw.append(0)
        for x in range(SIZE):
            count = sum(inside(name, x+(i+.5)/SS, y+(j+.5)/SS)
                        for j in range(SS) for i in range(SS))
            # Keep straight-alpha RGB even in transparent texels for clean filtering.
            raw.extend((*color, round(count*255/(SS*SS))))
    return (b"\x89PNG\r\n\x1a\n" +
            chunk(b"IHDR", struct.pack(">IIBBBBB",SIZE,SIZE,8,6,0,0,0)) +
            chunk(b"IDAT", zlib.compress(raw,9)) + chunk(b"IEND",b""))

if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for name, color in COLORS.items():
        path = OUT / (name+".png")
        data = make(name,color)
        if not path.exists() or path.read_bytes() != data:
            path.write_bytes(data)
        print(f"{path.name}: {len(data)} bytes")
